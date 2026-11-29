"""Executor source migration and discovery for the private job socket route."""
import json
import re
import time

from job_app_executor import APP_CONTRACTS, app_source, loopback_app_source, loopback_catalog


def inventory(http):
    ctx, _ = http.request("GET", "/api/context")
    org = ctx.get("organization")
    if not isinstance(org, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", org):
        raise ValueError("Unrecognized Executor organization")
    prefix = f"/api/organizations/{org}"
    document, _ = http.request("GET", prefix + "/inventory")
    apps = {}
    for key, spec in APP_CONTRACTS.items():
        rows = [row for row in document["apps"] if row.get("slug") == spec["slug"]]
        if (len(rows) != 1 or rows[0].get("name") != spec["name"]
                or not re.fullmatch(r"app_[A-Za-z0-9_-]{8,}", rows[0].get("id", ""))
                or not rows[0].get("activeDeployment")):
            raise ValueError("Job app identity is not uniquely registered")
        apps[key] = rows[0]
    return prefix, apps


def files_for(http, prefix, app_id):
    body, _ = http.request("GET", f"{prefix}/apps/{app_id}/source")
    files = [{"path": row["path"], "content": row["content"]} for row in body["files"]]
    if sorted(row["path"] for row in files) != ["index.ts", "package.json"]:
        raise ValueError("Unexpected job app source inventory")
    return files


def job_profile(http, prefix, app_id):
    rows, _ = http.request("GET", f"{prefix}/apps/{app_id}/profiles")
    if not isinstance(rows, list) or len(rows) != 1:
        raise ValueError("Job app profile is not unique")
    row = rows[0]
    if (not re.fullmatch(r"ins_[A-Za-z0-9_-]{8,}", row.get("id", ""))
            or row.get("app") != app_id or row.get("name") != "Private read-only"
            or row.get("accounts") != {} or row.get("webhookConfig") != {}
            or row.get("enabled") is not True
            or type(row.get("revision")) is not int or row["revision"] < 1):
        raise ValueError("Unexpected job profile configuration")
    return row


def reconcile_profile(http, prefix, app_id, profile_id, *, restore):
    def current():
        row = job_profile(http, prefix, app_id)
        if row["id"] != profile_id:
            raise ValueError("Existing job profile identity changed")
        return row

    app_path = f"{prefix}/apps/{app_id}"
    app, _ = http.request("GET", app_path)
    active = app["activeDeployment"]
    profile = current()
    if not restore and profile["status"] == "ready" and profile.get("reconciledDeployment") == active:
        return
    result, _ = http.request("PATCH", f"{app_path}/profiles/{profile_id}", {
        "expectedRevision": profile["revision"], "accounts": {},
    })
    if (result.get("id") != profile_id or result.get("accounts") != {}
            or type(result.get("revision")) is not int or result["revision"] <= profile["revision"]):
        raise ValueError("Job profile update was not acknowledged")
    deadline = time.monotonic() + 35
    while time.monotonic() < deadline:
        row = current()
        if row["revision"] != result["revision"]:
            raise ValueError("Concurrent job profile update")
        if restore and row["status"] in {"needs-setup", "ready"}:
            return
        if row["status"] == "ready" and row.get("reconciledDeployment") == active:
            return
        if row["status"] in {"failed", "disabled", "removing", "removed"}:
            break
        time.sleep(1)
    raise ValueError("Job profile reconciliation did not reach expected state")


def source_snapshot(http, gateway):
    prefix, apps = inventory(http)
    out = {}
    for key, row in apps.items():
        files = files_for(http, prefix, row["id"])
        current = next(file["content"] for file in files if file["path"] == "index.ts")
        expected = app_source(key, f"http://{gateway}:{APP_CONTRACTS[key]['port']}/mcp", gateway)
        if current.strip() != expected.strip():
            raise ValueError("Existing job app source differs from reviewed account adapter")
        profile = job_profile(http, prefix, row["id"])
        out[key] = {"id": row["id"], "files": files, "profile": profile["id"]}
    return out


def reconcile_sources(http, baseline, *, restore=False):
    prefix, apps = inventory(http)
    if set(baseline) != set(apps) or any(baseline[k]["id"] != apps[k]["id"] for k in apps):
        raise ValueError("Job app identity changed")
    for key, row in apps.items():
        old = baseline[key]["files"]
        new = [{"path": f["path"], "content": loopback_app_source(key) if f["path"] == "index.ts" else f["content"]}
               for f in old]
        desired, alternate = (old, new) if restore else (new, old)
        live = files_for(http, prefix, row["id"])
        normalize = lambda files: sorted(files, key=lambda f: f["path"])
        if normalize(live) != normalize(desired):
            if normalize(live) != normalize(alternate):
                raise ValueError("Refusing to overwrite unknown job application source")
            reply, _ = http.request("POST", f"{prefix}/apps/{row['id']}/deploy", {"files": desired})
            app = reply.get("app", {})
            if app.get("id") != row["id"] or not app.get("activeDeployment"):
                raise ValueError("Job deployment changed a registered identity")
            if normalize(files_for(http, prefix, row["id"])) != normalize(desired):
                raise ValueError("Job app source read-back differs")
        reconcile_profile(http, prefix, row["id"], baseline[key]["profile"], restore=restore)


def discover(session, baseline):
    from compose_control import execution

    counts = {}
    for key, spec in APP_CONTRACTS.items():
        slug = spec["slug"]
        code = "return (await tools.search(" + json.dumps({"namespace": slug, "limit": 50}) + ")).items.map(t => t.path);"
        reply = execution(session.call("tools/call", {"name": "execute", "arguments": {"code": code}}))
        run = reply.get("execution", {})
        common = f"tools.{slug}."
        qualified = f"{common}profiles[{json.dumps(baseline[key]['profile'])}]."
        expected = set(loopback_catalog(key))
        paths = run.get("value")
        if (reply.get("status") != "completed" or run.get("ok") is not True
                or not isinstance(paths, list) or len(paths) != len(expected)
                or not all(isinstance(path, str) and path.startswith(common) for path in paths)
                or {path.removeprefix(qualified).removeprefix(common) for path in paths} != expected):
            raise ValueError("Private job catalog differs from reviewed contract")
        counts[key] = len(paths)
    return counts
