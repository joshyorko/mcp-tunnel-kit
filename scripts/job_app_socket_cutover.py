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
    """Report actual catalog readiness without treating search formatting as deployment health."""
    from compose_control import execution

    counts, issues = {}, {}
    for key, spec in APP_CONTRACTS.items():
        slug = spec["slug"]
        expected = set(loopback_catalog(key))
        # Executor uses bracket notation for slugs that contain hyphens.
        common = (f"tools[{json.dumps(slug)}].", f"tools.{slug}.")
        profile = f"profiles[{json.dumps(baseline[key]['profile'])}]."
        prefixes = tuple(p + profile for p in common) + common
        code = (
            "let page = await tools.search(" + json.dumps({"namespace": slug, "limit": 50}) + ");"
            "const paths = page.items.map(t => t.path);"
            "for (let i = 0; page.next && i < 10; i++) {"
            "page = await tools.search(page.next);"
            "paths.push(...page.items.map(t => t.path));}"
            "return {paths, remaining: page.remaining, next: page.next};"
        )
        names = set()
        try:
            reply = execution(session.call("tools/call", {"name": "execute", "arguments": {"code": code}}))
            run = reply.get("execution", {})
            unavailable = [row for row in reply.get("unavailableApps", []) if row.get("app") == baseline[key]["id"]]
            if unavailable:
                try:
                    reason = json.loads(unavailable[0].get("reason", "{}")).get("code")
                except (TypeError, ValueError, AttributeError):
                    reason = None
                # Report only a bounded error code, never arbitrary provider text.
                issues[key] = reason if isinstance(reason, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,80}", reason) else "AppUnavailable"
            elif reply.get("status") != "completed" or run.get("ok") is not True:
                issues[key] = "ExecutorSearchFailed"
            else:
                value = run.get("value")
                if not isinstance(value, dict) or not isinstance(value.get("paths"), list):
                    issues[key] = "UnexpectedSearchResult"
                else:
                    for path in value["paths"]:
                        prefix = next((p for p in prefixes if isinstance(path, str) and path.startswith(p)), None)
                        if prefix:
                            names.add(path[len(prefix):])
                        else:
                            issues[key] = "UnexpectedToolPath"
                    if value.get("next") or value.get("remaining"):
                        issues[key] = "IncompleteSearch"
                    elif names != expected:
                        issues[key] = "CatalogMismatch"
        except Exception:
            issues[key] = "ExecutorSearchFailed"
        counts[key] = len(names & expected)
    return {"catalogs": counts, "discovery_issues": issues}
