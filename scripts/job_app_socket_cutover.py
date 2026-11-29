"""Executor source migration and discovery for the private job socket route."""
import json
import re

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


def source_snapshot(http, gateway):
    prefix, apps = inventory(http)
    out = {}
    for key, row in apps.items():
        files = files_for(http, prefix, row["id"])
        current = next(file["content"] for file in files if file["path"] == "index.ts")
        expected = app_source(key, f"http://{gateway}:{APP_CONTRACTS[key]['port']}/mcp", gateway)
        if current.strip() != expected.strip():
            raise ValueError("Existing job app source differs from reviewed account adapter")
        out[key] = {"id": row["id"], "files": files}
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
        if normalize(live) == normalize(desired):
            continue
        if normalize(live) != normalize(alternate):
            raise ValueError("Refusing to overwrite unknown job application source")
        reply, _ = http.request("POST", f"{prefix}/apps/{row['id']}/deploy", {"files": desired})
        app = reply.get("app", {})
        if app.get("id") != row["id"] or not app.get("activeDeployment"):
            raise ValueError("Job deployment changed a registered identity")
        if normalize(files_for(http, prefix, row["id"])) != normalize(desired):
            raise ValueError("Job app source read-back differs")


def discover(session):
    from compose_control import execution

    counts = {}
    for key, spec in APP_CONTRACTS.items():
        slug = spec["slug"]
        code = "return (await tools.search(" + json.dumps({"namespace": slug, "limit": 50}) + ")).items.map(t => t.path);"
        reply = execution(session.call("tools/call", {"name": "execute", "arguments": {"code": code}}))
        run = reply.get("execution", {})
        expected = {f"tools.{slug}.{name}" for name in loopback_catalog(key)}
        paths = run.get("value")
        if (reply.get("status") != "completed" or run.get("ok") is not True
                or not isinstance(paths, list) or len(paths) != len(expected) or set(paths) != expected):
            raise ValueError("Private job catalog differs from reviewed contract")
        counts[key] = len(paths)
    return counts
