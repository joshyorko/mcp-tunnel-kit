"""Executor app source and non-mutating acceptance for the two job services.

This module does not provision credentials, deploy apps, or contact LinkedIn.
Its output is deterministic source with per-app bearer accounts and narrowly
specified safe tool calls that the protected deployment coordinator can use.
"""

from __future__ import annotations

import ipaddress
import json
import re
from urllib.parse import urlsplit
from uuid import UUID, uuid4

APP_CONTRACTS = {
    "tracker": {
        "name": "Job Hunt Tracker",
        "slug": "job-hunt-tracker",
        "port": 8091,
        "account": "tracker",
        "provider_name": "Job Hunt Tracker private bridge capability",
        "allowed_tools": (
            "get_campaign_overview",
            "list_opportunities",
            "get_opportunity",
            "search_opportunities",
            "compare_opportunities",
            "get_source_status",
            "get_source_run",
        ),
        "readonly_tools": (
            "get_campaign_overview",
            "list_opportunities",
            "get_opportunity",
            "search_opportunities",
            "compare_opportunities",
            "get_source_status",
            "get_source_run",
        ),
    },
    "easy_apply": {
        "name": "LinkedIn Easy Apply",
        "slug": "linkedin-easy-apply",
        "port": 8092,
        "account": "easyApply",
        "provider_name": "LinkedIn Easy Apply private bridge capability",
        "readonly_tools": ("public_search_status", "public_search_results"),
        "allowed_tools": ("public_search_status", "public_search_results"),
    },
}


# Exact tool names from the deployed Actions runtime, including native canvas
# tools. Keep the allowlist fixed instead of forwarding future additions.
EASY_APPLY_FULL_CATALOG = (
    "apply_to_job_by_url", "apply_to_single_job", "batch_apply_by_run_id",
    "cancel_run", "canvas_apply", "canvas_create", "canvas_get",
    "canvas_inspect", "canvas_open", "canvas_preview", "canvas_release",
    "check_run_status", "check_which_jobs_ready", "download_generated_answers",
    "download_job_results", "enrich_and_generate_answers", "enrich_user_profile",
    "export_fit_analysis", "export_recorded_public_listings",
    "generate_answers_for_run", "get_action_run_logs", "get_action_run_logs_latest",
    "get_job_fit_analysis", "get_profile_history_list", "list_available_actions",
    "list_runs", "parallel_search_linkedin_easy_apply",
    "parse_resume_and_save_profile", "public_search_results",
    "public_search_status", "reenrich_jobs", "search_linkedin_easy_apply",
    "set_browser_context", "start_public_search", "update_job_fit_status",
    "update_profile_skills",
)


TRACKER_WRITE_TOOLS = (
    "refresh_source",
    "request_opportunity_approval",
    "request_opportunity_hold",
    "request_opportunity_pass",
)


def loopback_catalog(app: str) -> tuple[str, ...]:
    spec = contract(app)
    if app == "easy_apply":
        return EASY_APPLY_FULL_CATALOG
    return spec["readonly_tools"] + TRACKER_WRITE_TOOLS


def contract(app: str) -> dict:
    try:
        return APP_CONTRACTS[app]
    except (KeyError, TypeError):
        raise ValueError("Unknown job app") from None


def validate_app_endpoint(app: str, endpoint: str, gateway: str) -> str:
    """Accept only the exact IPv4 private VM gateway and app-specific route."""
    spec = contract(app)
    try:
        expected = ipaddress.ip_address(gateway)
        parsed = urlsplit(endpoint)
        address = ipaddress.ip_address(parsed.hostname) if parsed.hostname else None
        port = parsed.port
    except (ValueError, TypeError):
        raise ValueError("Invalid private MCP gateway endpoint") from None
    rfc1918 = any(
        expected in ipaddress.ip_network(cidr)
        for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
    )
    if (
        expected.version != 4
        or not rfc1918
        or str(expected) != gateway
        or address != expected
        or parsed.scheme != "http"
        or parsed.username
        or parsed.password
        or parsed.path != "/mcp"
        or parsed.query
        or parsed.fragment
        or port != spec["port"]
        or endpoint != f"http://{gateway}:{spec['port']}/mcp"
    ):
        raise ValueError("Endpoint must use the exact RFC1918 VM gateway and app port")
    return endpoint


def loopback_endpoint(app: str) -> str:
    """The only approved tokenless bridge destination for this app."""
    return f"http://127.0.0.1:{contract(app)['port']}/mcp"


def loopback_app_source(app: str) -> str:
    """Use Executor's native account-free MCP router for the fixed local bridge."""
    # Reuse the same approval wrapper as Devsy for actions that can mutate state.
    reads = json.dumps(list(contract(app)["readonly_tools"]))
    return f"""import {{ defineApp, withApprovals }} from "apps"
import {{ mcpRouter }} from "apps/mcp"
import {{ always, never }} from "apps/operations/approval"

const reads = new Set({reads})
export default defineApp({{ accounts: {{}} }}, async ({{ signal, cache }}) => ({{
  tools: withApprovals(await mcpRouter({{
    url: {json.dumps(loopback_endpoint(app))},
    cache,
    signal,
  }}), (tool, name) => reads.has(name) ? never() : always()),
}}))
"""


def app_source(app: str, endpoint: str, gateway: str) -> str:
    """Build app-owned MCP adapter source; no tokens are embedded in source."""
    spec = contract(app)
    validate_app_endpoint(app, endpoint, gateway)
    account = spec["account"]
    reads = json.dumps(list(spec["readonly_tools"]), separators=(",", ":"))
    # Each app receives its own Executor provider/account and its own bridge
    # ingress bearer key. Upstream JHT JWT / Easy Apply runtime key stays on
    # the private bridge host. This generation exposes read-only tools only.
    return f"""import {{ defineApp, defineProvider, secrets, object, string, withApprovals }} from "apps"
import {{ mcpRouter }} from "apps/mcp"
import {{ always, never }} from "apps/operations/approval"

const service = defineProvider({{
  name: {json.dumps(spec["provider_name"])},
  hosts: [{json.dumps(urlsplit(endpoint).netloc)}],
  auth: {{ apiKey: secrets({{
    label: {json.dumps(spec["provider_name"])},
    fields: object({{ token: string({{ minLength: 32 }}) }}),
  }}) }},
}})
const readonlyTools = new Set({reads})
export default defineApp({{ accounts: {{ {account}: service }} }}, async ({{ accounts, signal, cache }}) => ({{
  tools: withApprovals(await mcpRouter({{
    url: {json.dumps(endpoint)},
    account: accounts.{account},
    headers: {{ Authorization: "Bearer " + accounts.{account}.fields.token }},
    cache: cache.forAccount(accounts.{account}), signal,
  }}), (tool, name) => readonlyTools.has(name) ? never() : always()),
}}))
"""


def validate_catalog(app: str, tools: list[dict]) -> None:
    """Prove required no-mutation tools exist and are annotated read-only.

    Both bridge catalogs are exact read-only allowlists for this generation.
    Tracker exposes seven reads; Easy Apply exposes status/results only. Search
    and any apply operations remain disabled until a later reviewed generation.
    """
    spec = contract(app)
    if not isinstance(tools, list) or any(not isinstance(item, dict) for item in tools):
        raise ValueError("Invalid MCP tool catalog")
    names = [item.get("name") for item in tools]
    if any(not isinstance(name, str) for name in names) or len(names) != len(
        set(names)
    ):
        raise ValueError("Duplicate or invalid MCP tools")
    by_name = {item["name"]: item for item in tools}
    required = set(spec["readonly_tools"])
    expected = set(spec["allowed_tools"])
    if set(names) != expected:
        raise ValueError("MCP catalog differs from the exact app allowlist")
    for name in required:
        annotations = by_name[name].get("annotations", {})
        if (
            not isinstance(annotations, dict)
            or annotations.get("readOnlyHint") is not True
            or annotations.get("destructiveHint") is not False
        ):
            raise ValueError("Safe acceptance tool is not declared read-only")


def connection_status(response: dict, *, expected_provider: str) -> dict:
    """Reduce Executor secure-connect state to a non-sensitive readiness result."""
    if (
        not isinstance(response, dict)
        or not isinstance(expected_provider, str)
        or not re.fullmatch(r"prv_[A-Za-z0-9_-]{8,}", expected_provider)
    ):
        raise TypeError("Invalid Executor connection state")
    provider = response.get("provider")
    if not isinstance(provider, dict) or provider.get("id") != expected_provider:
        raise ValueError("Executor connection provider does not match this app")
    state = response.get("state")
    if isinstance(state, str):
        status = state
        account = None
    elif isinstance(state, dict):
        status = state.get("status")
        account = state.get("account")
    else:
        raise TypeError("Invalid Executor connection state")
    if status in {"pending", "expired", "cancelled"}:
        return {"status": "owner_action_required", "connected": False, "reason": status}
    if status != "completed" or not isinstance(account, dict):
        raise ValueError("Executor connection has an unknown state")
    account_id = account.get("id")
    if (
        not isinstance(account_id, str)
        or not re.fullmatch(r"acc_[A-Za-z0-9_-]{8,}", account_id)
        or account.get("provider") != expected_provider
    ):
        raise ValueError("Completed account binding does not match this app")
    return {"status": "connected", "connected": True}


def _slug(value: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(
        r"[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?", value
    ):
        raise ValueError("Invalid Executor app slug")
    return value


def _profile_id(value: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"ins_[A-Za-z0-9_-]{8,}", value):
        raise ValueError("Invalid Executor profile binding")
    return value


def _app_id(value: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"app_[A-Za-z0-9_-]{8,}", value):
        raise ValueError("Invalid Executor app binding")
    return value


def acceptance_code(
    app: str, *, slug: str, profile: str, synthetic_key: str | None = None
) -> str:
    """Return safe JS for one Executor code-mode call per app, no submissions.

    The Easy Apply request key is guaranteed to be a syntactically valid UUID
    and names a never-created probe. It calls only the two read endpoints.
    """
    spec = contract(app)
    slug = _slug(slug)
    profile = _profile_id(profile)
    if slug != spec["slug"]:
        raise ValueError("Executor app slug differs from the reviewed contract")
    namespace = json.dumps(slug)
    profile_key = json.dumps(profile)
    path_prefix = f"tools[{namespace}].profiles[{profile_key}]"
    if app == "tracker":
        method = "list_opportunities"
        path = f"tools[{namespace}].profiles[{profile_key}][{json.dumps(method)}]"
        return f"""const found = await tools.search({{namespace:{namespace},query:{json.dumps(method)},limit:10}})
if (!found.items.some(item => item.path === {json.dumps(f"{path_prefix}.{method}")})) throw new Error("Tracker read tool not discovered")
const result = await {path}({{limit:1}})
return {{discovered:true, safeCall:result?.isError!==true && Array.isArray(result?.content) && result.content.length>0}}
"""
    if synthetic_key is None:
        synthetic_key = "mcp-tunnel-kit-acceptance-never-created-" + str(uuid4())
    prefix = "mcp-tunnel-kit-acceptance-never-created-"
    try:
        suffix = synthetic_key.removeprefix(prefix)
        parsed_uuid = UUID(suffix)
        if str(parsed_uuid) != suffix:
            raise ValueError
    except (AttributeError, ValueError, TypeError):
        raise ValueError(
            "Easy Apply acceptance requires a never-created UUID request key"
        ) from None
    if not synthetic_key.startswith(prefix) or len(synthetic_key) > len(prefix) + 36:
        raise ValueError("Easy Apply acceptance request key is invalid")
    calls = [
        """function isExpectedMissing(result) {
  if (!result || result.isError === true) return false
  const payloads = result.structuredContent ? [result.structuredContent] : (result.content ?? []).map(block => {
    if (block.type !== "text") return null
    try { return JSON.parse(block.text) } catch { return null }
  })
  return payloads.length === 1 && (payloads[0]?.error_code === "SEARCH_NOT_FOUND" || payloads[0]?.result?.error_code === "SEARCH_NOT_FOUND")
}
"""
    ]
    for method in ("public_search_status", "public_search_results"):
        path = f"tools[{namespace}].profiles[{profile_key}][{json.dumps(method)}]"
        expected_path = f"{path_prefix}.{method}"
        calls.append(f"""const {"status" if method.endswith("status") else "results"}Found = await tools.search({{namespace:{namespace},query:{json.dumps(method)},limit:10}})
if (!{"status" if method.endswith("status") else "results"}Found.items.some(item => item.path === {json.dumps(expected_path)})) throw new Error("Easy Apply read tool not discovered")
const {"status" if method.endswith("status") else "results"}Result = await {path}({{request_key:{json.dumps(synthetic_key)}}})
if (!isExpectedMissing({"status" if method.endswith("status") else "results"}Result)) throw new Error("Expected synthetic SEARCH_NOT_FOUND")
""")
    return (
        "".join(calls)
        + """return {discovered:true, expectedNotFound:true}
"""
    )


def validate_bindings(bindings: dict, gateway: str) -> None:
    """Locally validate the exact private app identities and connected accounts."""
    if not isinstance(bindings, dict) or set(bindings) != {
        "control_profile",
        "tracker",
        "easy_apply",
    }:
        raise ValueError("Executor app acceptance bindings are incomplete")
    control_profile = _profile_id(bindings["control_profile"])
    profiles = {control_profile}
    apps, providers, accounts = set(), set(), set()
    for app in ("tracker", "easy_apply"):
        binding = bindings[app]
        required = {
            "app_id",
            "slug",
            "profile",
            "endpoint",
            "provider_id",
            "connection",
        }
        if not isinstance(binding, dict) or set(binding) != required:
            raise ValueError("Executor app acceptance binding is invalid")
        spec = contract(app)
        app_id = _app_id(binding["app_id"])
        slug = _slug(binding["slug"])
        profile = _profile_id(binding["profile"])
        if slug != spec["slug"]:
            raise ValueError("Executor app identity differs from the reviewed contract")
        validate_app_endpoint(app, binding["endpoint"], gateway)
        connection = binding["connection"]
        if not connection_status(connection, expected_provider=binding["provider_id"])[
            "connected"
        ]:
            raise ValueError("Executor app account is not connected")

        account_id = connection["state"]["account"]["id"]
        if (
            profile in profiles
            or app_id in apps
            or binding["provider_id"] in providers
            or account_id in accounts
        ):
            raise ValueError("Executor app bindings must be isolated")
        profiles.add(profile)
        apps.add(app_id)
        providers.add(binding["provider_id"])
        accounts.add(account_id)


def verify_executor(session, gateway: str, bindings: dict) -> dict:
    """Run bounded, read-only checks through an initialized beta.12 Executor MCP session.

    `bindings` is a private, protected workflow receipt, not user-facing output.
    It pins the two app identities, their matching connected profile/account, and
    the two exact private VM gateway origins. No raw result or identifier is
    returned. A mismatch fails closed with a sanitized exception.
    """
    import compose_control

    validate_bindings(bindings, gateway)
    control_profile = bindings["control_profile"]
    summaries = {}
    for app in ("tracker", "easy_apply"):
        binding = bindings[app]
        spec = contract(app)
        app_id = binding["app_id"]
        slug = binding["slug"]
        profile = binding["profile"]
        account_id = binding["connection"]["state"]["account"]["id"]

        # Verify the selected app profile is bound to the exact completed
        # account, then discover and call only its approved read-only methods.
        # All identifiers live only in this in-memory code-mode request.
        code = f"""const profile = await tools.executor.profiles[{json.dumps(control_profile)}].profiles.get({{path:{{app:{json.dumps(app_id)},profile:{json.dumps(profile)}}}}})
const accountKey = {json.dumps(spec["account"])}
const profileAccounts = profile?.accounts ?? {{}}
if (profile?.id !== {json.dumps(profile)} || profile?.app !== {json.dumps(app_id)} || profile?.enabled !== true || profile?.status !== "ready" || Object.keys(profileAccounts).length !== 1 || profileAccounts[accountKey] !== {json.dumps(account_id)}) throw new Error("App profile/account binding mismatch")
{acceptance_code(app, slug=slug, profile=profile)}"""
        try:
            result = session.call(
                "tools/call", {"name": "execute", "arguments": {"code": code}}
            )
            data = compose_control.execution(result)
            unavailable = data.get("unavailableApps", [])
            affected_app = not isinstance(unavailable, list) or any(
                not isinstance(entry, dict)
                or entry.get("app") == app_id
                or entry.get("name") == spec["name"]
                or entry.get("profile") in {profile, control_profile}
                for entry in unavailable
            )
            if (
                data.get("status") != "completed"
                or not data.get("execution", {}).get("ok")
                or affected_app
                or not isinstance(data.get("execution", {}).get("value"), dict)
            ):
                raise ValueError
            value = data["execution"]["value"]
            if value.get("discovered") is not True:
                raise ValueError
            if app == "tracker" and value.get("safeCall") is not True:
                raise ValueError
            if app == "easy_apply" and value.get("expectedNotFound") is not True:
                raise ValueError
            summaries[app] = {"discovered": True, "safe_call": True}
            if app == "easy_apply":
                summaries[app]["synthetic_not_found"] = True
        except Exception:  # noqa: BLE001 - never propagate upstream error contents
            raise ValueError("Executor safe app acceptance failed") from None
    return {"status": "accepted", "apps": summaries}


def _registration_call(session, control_profile: str, method: str, args: dict):
    """Invoke only known beta.12 Executor management operations."""
    import compose_control

    methods = {
        "context.get",
        "framework.release",
        "appManagement.list",
        "appManagement.source",
        "appManagement.create",
        "appManagement.deploy",
        "profiles.get",
        "accounts.connect",
        "accounts.connection",
    }
    if method not in methods:
        raise ValueError("Unsupported Executor registration operation")
    code = (
        f"return await tools.executor.profiles[{json.dumps(_profile_id(control_profile))}]"
        f".{method}({json.dumps(args, separators=(',', ':'))})"
    )
    try:
        data = compose_control.execution(
            session.call("tools/call", {"name": "execute", "arguments": {"code": code}})
        )
        if data.get("status") == "approval-required":
            raise PermissionError
        if data.get("status") != "completed" or data["execution"].get("ok") is not True:
            raise ValueError
        return data["execution"]["value"]
    except PermissionError:
        raise ValueError("Executor registration requires owner approval") from None
    except Exception:  # noqa: BLE001 - registration responses can contain private data
        raise ValueError(
            "Executor registration operation failed; inspect private journal"
        ) from None


def prepare_registration(
    session,
    gateway: str,
    control_profile: str,
    org: str,
    private_intent_read,
    private_intent_write,
) -> dict:
    """Stage only the two reviewed app sources; never connect or delete apps.

    Invoke under the protected operator lock. The callbacks read/write a private
    durable journal; successful writes must be atomic. A mutation with unknown
    outcome stays pending: it is never automatically replayed or adopted.
    """
    from copy import deepcopy
    from hashlib import sha256

    if not isinstance(org, str) or not re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}", org
    ):
        raise ValueError("Invalid Executor organization binding")
    _profile_id(control_profile)
    endpoints = {
        key: validate_app_endpoint(key, f"http://{gateway}:{item['port']}/mcp", gateway)
        for key, item in APP_CONTRACTS.items()
    }
    path = {"organization": org}

    def call(method, args):
        return _registration_call(session, control_profile, method, args)

    context = call("context.get", {})
    if not isinstance(context, dict) or context.get("organization") != org:
        raise ValueError("Executor organization differs from the reviewed binding")
    slug = context.get("slug")
    if not isinstance(slug, str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,79}", slug):
        raise ValueError("Invalid Executor organization package scope")
    release = call("framework.release", {"path": path})
    version = release.get("version") if isinstance(release, dict) else None
    if not isinstance(version, str) or not re.fullmatch(
        r"[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9][A-Za-z0-9.\-]*)?(?:\+[A-Za-z0-9][A-Za-z0-9.\-]*)?",
        version,
    ):
        raise ValueError("Executor did not return an exact framework release")
    files = {
        key: [
            {"path": "index.ts", "content": app_source(key, endpoints[key], gateway)},
            {
                "path": "package.json",
                "content": json.dumps(
                    {
                        "name": f"@{slug}/{item['slug']}",
                        "dependencies": {"apps": version},
                    },
                    sort_keys=True,
                    indent=2,
                )
                + "\n",
            },
        ]
        for key, item in APP_CONTRACTS.items()
    }
    source_hash = {
        key: sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()
        for key, value in files.items()
    }
    identity = {
        "schema": 1,
        "organization": org,
        "control_profile": control_profile,
        "gateway": gateway,
    }
    journal = private_intent_read()
    if journal is None:
        journal = {**identity, "apps": {}}
    if (
        not isinstance(journal, dict)
        or set(journal) != {*identity, "apps"}
        or any(journal[key] != value for key, value in identity.items())
        or not isinstance(journal["apps"], dict)
        or not set(journal["apps"]).issubset(APP_CONTRACTS)
    ):
        raise ValueError("Invalid Executor registration journal")
    journal = deepcopy(journal)

    def save(app, **record):
        journal["apps"][app] = {"source_sha256": source_hash[app], **record}
        private_intent_write(deepcopy(journal))

    def inventory():
        rows = call("appManagement.list", {"path": path})
        if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
            raise ValueError("Invalid Executor inventory")
        return rows

    def find(key, rows):
        spec = contract(key)
        matches = [
            row
            for row in rows
            if row.get("slug") == spec["slug"]
            or str(row.get("name", "")).casefold() == spec["name"].casefold()
        ]
        if len(matches) > 1:
            raise ValueError("Executor app identity collision")
        return matches[0] if matches else None

    def check_app(key, row, expected_id=None):
        spec = contract(key)
        if (
            not isinstance(row, dict)
            or row.get("name") != spec["name"]
            or row.get("slug") != spec["slug"]
            or (expected_id is not None and row.get("id") != expected_id)
        ):
            raise ValueError("Executor app identity collision")
        return _app_id(row.get("id"))

    def check_source(key, app_id, row):
        source = call("appManagement.source", {"path": {**path, "app": app_id}})
        if (
            not isinstance(source, dict)
            or not isinstance(source.get("revision"), dict)
            or not isinstance(row.get("code"), str)
            or source["revision"].get("code") != row["code"]
            or not isinstance(source.get("files"), list)
            or sorted(source["files"], key=lambda f: f["path"])
            != sorted(files[key], key=lambda f: f["path"])
        ):
            raise ValueError("Executor source differs from the reviewed files")

    def check_receipt(key, row, record):
        if (
            not isinstance(record, dict)
            or record.get("source_sha256") != source_hash[key]
            or record.get("phase") not in {"created", "deployed"}
            or set(record)
            != (
                {"source_sha256", "phase", "id"}
                if record.get("phase") == "created"
                else {"source_sha256", "phase", "id", "deployment", "provider_id"}
            )
        ):
            raise ValueError(
                "Executor registration has unresolved intent or changed source"
            )
        app_id = check_app(key, row, _app_id(record.get("id")))
        check_source(key, app_id, row)
        if record["phase"] == "created":
            if row.get("activeDeployment") is not None:
                raise ValueError(
                    "Executor source-only app has an unexpected deployment"
                )
        elif (
            row.get("activeDeployment") != record["deployment"]
            or provider_for(key, row) != record["provider_id"]
            or not isinstance(record["deployment"], str)
            or not re.fullmatch(r"dpl_[A-Za-z0-9_-]{8,}", record["deployment"])
        ):
            raise ValueError("Executor deployment identity drifted")
        return app_id

    def provider_for(key, row):
        requirements = row.get("requirements", {}).get("accounts", {})
        account = contract(key)["account"]
        requirement = requirements.get(account)
        if (
            set(requirements) != {account}
            or not isinstance(requirement, dict)
            or requirement.get("cardinality") != "one"
            or not isinstance(requirement.get("provider"), str)
            or not re.fullmatch(r"prv_[A-Za-z0-9_-]{8,}", requirement["provider"])
        ):
            raise ValueError(
                "Executor app does not require exactly its own bridge account"
            )
        return requirement["provider"]

    # Validate both identities/receipts before making any state change.
    rows = inventory()
    for key in APP_CONTRACTS:
        row = find(key, rows)
        record = journal["apps"].get(key)
        if record is None:
            if row is not None:
                raise ValueError(
                    "Executor app exists without an owner registration receipt"
                )
        else:
            check_receipt(key, row, record)

    for key, spec in APP_CONTRACTS.items():
        row = find(key, inventory())
        record = journal["apps"].get(key)
        if record is None:
            if row is not None:
                raise ValueError("Executor app identity appeared before creation")
            save(key, phase="create_pending")
            created = call(
                "appManagement.create",
                {
                    "path": path,
                    "body": {"name": spec["name"], "files": files[key]},
                },
            )
            app_id = check_app(key, created)
            row = find(key, inventory())
            check_app(key, row, app_id)
            check_source(key, app_id, row)
            if row.get("activeDeployment") is not None:
                raise ValueError("Executor create unexpectedly deployed an app")
            save(key, phase="created", id=app_id)
            record = journal["apps"][key]
        app_id = check_receipt(key, row, record)
        if record["phase"] == "deployed":
            continue
        save(key, phase="deploy_pending", id=app_id)
        deployment = call(
            "appManagement.deploy",
            {
                "path": {**path, "app": app_id},
                "body": {"files": files[key]},
            },
        )
        if not isinstance(deployment, dict):
            raise TypeError("Invalid Executor deployment response")
        deployed = deployment.get("app")
        check_app(key, deployed, app_id)
        active = deployed.get("activeDeployment")
        if (
            not isinstance(active, str)
            or not re.fullmatch(r"dpl_[A-Za-z0-9_-]{8,}", active)
            or not isinstance(deployment.get("deployment"), dict)
            or deployment["deployment"].get("id") != active
        ):
            raise ValueError(
                "Executor deploy did not return the active deployment identity"
            )
        row = find(key, inventory())
        check_app(key, row, app_id)
        check_source(key, app_id, row)
        provider = provider_for(key, row)
        if (
            row.get("activeDeployment") != active
            or provider_for(key, deployed) != provider
        ):
            raise ValueError("Executor deployment verification did not match inventory")
        save(key, phase="deployed", id=app_id, deployment=active, provider_id=provider)
    if len({record["provider_id"] for record in journal["apps"].values()}) != 2:
        raise ValueError("Executor registrations do not use separate providers")
    return {"status": "source_registered", "apps": {key: True for key in APP_CONTRACTS}}


def stage_account_connections(
    session,
    source_journal: dict,
    profiles: dict,
    secure_origin: str,
    private_connection_read,
    private_connection_write,
    *,
    authorized: bool = False,
) -> dict:
    """With explicit authorization, request personal browser setup on known profiles.

    The private callbacks persist each intent and secure URL. Deploy/recover
    never invokes this automatically. This only opens requests: the owner
    enters each bridge capability on the verified Executor browser origin.
    """
    from copy import deepcopy

    if authorized is not True:
        raise ValueError("Executor secure account setup has not been authorized")
    if not isinstance(profiles, dict) or set(profiles) != set(APP_CONTRACTS):
        raise ValueError("Executor secure setup requires both exact target profiles")
    control = _profile_id(source_journal["control_profile"])
    org = source_journal["organization"]
    gateway = source_journal["gateway"]
    if len({control, *(_profile_id(profile) for profile in profiles.values())}) != 3:
        raise ValueError("Executor secure setup requires isolated profiles")
    origin = urlsplit(secure_origin)
    if (
        origin.scheme != "https"
        or not origin.hostname
        or origin.username is not None
        or origin.password is not None
        or secure_origin != f"https://{origin.netloc}"
    ):
        raise ValueError(
            "Executor secure setup requires the exact HTTPS browser origin"
        )

    def no_writes(_):
        raise ValueError("Executor secure setup requires both apps to be registered")

    prepare_registration(
        session, gateway, control, org, lambda: source_journal, no_writes
    )
    apps = source_journal["apps"]
    identity = {
        "schema": 1,
        "organization": org,
        "secure_origin": secure_origin,
        "profiles": profiles,
    }
    journal = private_connection_read()
    if journal is None:
        journal = {**identity, "connections": {}}
    if (
        not isinstance(journal, dict)
        or set(journal)
        not in ({*identity, "connections"}, {*identity, "connections", "bindings"})
        or any(journal[key] != value for key, value in identity.items())
        or not isinstance(journal["connections"], dict)
        or not set(journal["connections"]).issubset(APP_CONTRACTS)
    ):
        raise ValueError("Invalid Executor secure connection journal")
    journal = deepcopy(journal)

    def check_profile(key):
        record = _registration_call(
            session,
            control,
            "profiles.get",
            {
                "path": {
                    "organization": org,
                    "app": apps[key]["id"],
                    "profile": profiles[key],
                },
            },
        )
        if (
            not isinstance(record, dict)
            or record.get("id") != profiles[key]
            or record.get("app") != apps[key]["id"]
            or record.get("enabled") is not True
        ):
            raise ValueError(
                "Executor secure setup profile does not match approved app"
            )
        return record

    for key in APP_CONTRACTS:
        profile = check_profile(key)
        existing = journal["connections"].get(key)
        if existing is None:
            if profile.get("accounts") != {}:
                raise ValueError(
                    "Executor setup would replace an existing profile account"
                )
        elif (
            not isinstance(existing, dict)
            or set(existing) != {"id", "url"}
            or not isinstance(existing["id"], str)
            or not re.fullmatch(r"con_[A-Za-z0-9_-]{8,}", existing["id"])
        ):
            raise ValueError("Executor secure setup has unresolved intent")

    summaries = {}
    bindings = {"control_profile": control}
    for key, spec in APP_CONTRACTS.items():
        provider_id = apps[key]["provider_id"]
        existing = journal["connections"].get(key)
        if existing is None:
            if check_profile(key).get("accounts") != {}:
                raise ValueError(
                    "Executor secure setup would replace an existing account"
                )
            journal["connections"][key] = {"phase": "pending"}
            private_connection_write(deepcopy(journal))
            connection = _registration_call(
                session,
                control,
                "accounts.connect",
                {
                    "path": {"organization": org, "app": apps[key]["id"]},
                    "body": {
                        "profile": profiles[key],
                        "requirement": spec["account"],
                        "destination": {"kind": "personal"},
                    },
                },
            )
            status = connection_status(connection, expected_provider=provider_id)
            link, connection_id = connection.get("url"), connection.get("id")
            if (
                not isinstance(link, str)
                or not link.startswith(f"{secure_origin}/")
                or any(char.isspace() or char == "\\" for char in link)
                or urlsplit(link).netloc != origin.netloc
                or not isinstance(connection_id, str)
                or not re.fullmatch(r"con_[A-Za-z0-9_-]{8,}", connection_id)
            ):
                raise ValueError(
                    "Executor returned an unexpected secure connection URL"
                )
            journal["connections"][key] = {"id": connection_id, "url": link}
            private_connection_write(deepcopy(journal))
        else:
            connection = _registration_call(
                session,
                control,
                "accounts.connection",
                {
                    "path": {"organization": org, "connection": existing["id"]},
                },
            )
            status = connection_status(connection, expected_provider=provider_id)
            if connection.get("id") != existing["id"]:
                raise ValueError("Executor secure connection identity changed")
        if status["connected"]:
            account = connection["state"]["account"]
            if check_profile(key).get("accounts") != {spec["account"]: account["id"]}:
                raise ValueError(
                    "Executor completed account is not bound to the approved profile"
                )
            bindings[key] = {
                "slug": spec["slug"],
                "app_id": apps[key]["id"],
                "profile": profiles[key],
                "endpoint": f"http://{gateway}:{spec['port']}/mcp",
                "provider_id": provider_id,
                "connection": {
                    "provider": {"id": provider_id},
                    "state": {
                        "status": "completed",
                        "account": {"id": account["id"], "provider": provider_id},
                    },
                },
            }
        summaries[key] = status

    complete = len(bindings) == 3
    if complete:
        validate_bindings(bindings, gateway)
        journal["bindings"] = bindings
        # Persist the private binding without returning account identifiers.
        private_connection_write(deepcopy(journal))
        return {"status": "connected", "apps": summaries}
    return {"status": "owner_action_required", "apps": summaries}
