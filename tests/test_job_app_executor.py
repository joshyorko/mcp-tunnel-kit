import json

import pytest
from job_app_executor import (
    APP_CONTRACTS,
    acceptance_code,
    app_source,
    validate_app_endpoint,
    validate_catalog,
)


@pytest.mark.parametrize(
    "app,endpoint",
    [
        ("tracker", "http://172.30.86.1:8091/mcp"),
        ("easy_apply", "http://172.30.86.1:8092/mcp"),
    ],
)
def test_private_endpoints_are_fixed_vm_gateway_mcp_routes(app, endpoint):
    assert validate_app_endpoint(app, endpoint, "172.30.86.1") == endpoint


@pytest.mark.parametrize(
    "endpoint",
    [
        "http://8.8.8.8:8091/mcp",
        "https://user:pass@172.30.86.1:8091/mcp",
        "http://172.30.86.1:8091/mcp?url=http://evil",
        "http://172.30.86.1:8091/other",
        "http://localhost:8091/mcp",
        "http://127.0.0.1:8091/mcp",
        "http://172.30.86.1/mcp",
    ],
)
def test_rejects_non_private_or_ambiguous_endpoint(endpoint):
    with pytest.raises(ValueError):
        validate_app_endpoint("tracker", endpoint, "172.30.86.1")


def test_endpoint_port_is_bound_to_app_bridge_contract():
    with pytest.raises(ValueError):
        validate_app_endpoint("tracker", "http://172.30.86.1:8092/mcp", "172.30.86.1")
    with pytest.raises(ValueError):
        validate_app_endpoint(
            "easy_apply", "http://172.30.86.1:8091/mcp", "172.30.86.1"
        )


def test_generated_tracker_app_uses_its_own_bridge_secret_and_read_allowlist():
    source = app_source("tracker", "http://172.30.86.1:8091/mcp", "172.30.86.1")
    assert "defineApp({ accounts: { tracker:" in source
    assert 'name: "Job Hunt Tracker private bridge capability"' in source
    assert 'Authorization: "Bearer " + accounts.tracker.fields.token' in source
    assert "cache.forAccount(accounts.tracker)" in source
    assert "account: accounts.tracker" in source
    for tool in APP_CONTRACTS["tracker"]["readonly_tools"]:
        assert json.dumps(tool) in source
    assert "JHT_MCP_READ_ONLY_TOKENS" not in source
    assert "private signing key" not in source.lower()
    assert "always()" in source and "never()" in source


def test_generated_easy_apply_app_uses_distinct_bridge_secret_and_read_only_allowlist():
    source = app_source("easy_apply", "http://172.30.86.1:8092/mcp", "172.30.86.1")
    assert "defineApp({ accounts: { easyApply:" in source
    assert 'name: "LinkedIn Easy Apply private bridge capability"' in source
    assert 'Authorization: "Bearer " + accounts.easyApply.fields.token' in source
    assert "cache.forAccount(accounts.easyApply)" in source
    assert "account: accounts.easyApply" in source
    for tool in APP_CONTRACTS["easy_apply"]["readonly_tools"]:
        assert json.dumps(tool) in source
    readonly = source.split("const readonlyTools = new Set(", 1)[1].split(")", 1)[0]
    assert "start_public_search" not in readonly
    assert "always()" in source and "never()" in source


def test_catalog_requires_exact_jht_reads_and_rejects_extra_write_tools():
    names = APP_CONTRACTS["tracker"]["allowed_tools"]
    tools = [
        {"name": name, "annotations": {"readOnlyHint": True, "destructiveHint": False}}
        for name in names
    ]
    validate_catalog("tracker", tools)
    with pytest.raises(ValueError):
        validate_catalog("tracker", tools + [{"name": "create_opportunity"}])
    with pytest.raises(ValueError):
        validate_catalog("tracker", tools[:-1])


def test_catalog_requires_exact_easy_apply_allowlist_and_approval_gated_search():
    tools = [
        {"name": name, "annotations": {"readOnlyHint": True, "destructiveHint": False}}
        for name in APP_CONTRACTS["easy_apply"]["readonly_tools"]
    ]
    validate_catalog("easy_apply", tools)
    assert {tool["name"] for tool in tools} == set(
        APP_CONTRACTS["easy_apply"]["allowed_tools"]
    )
    with pytest.raises(ValueError):
        validate_catalog("easy_apply", tools + [{"name": "start_public_search"}])


def test_tracker_acceptance_is_a_bounded_read_and_observes_only_summary():
    code = acceptance_code("tracker", slug="job-hunt-tracker", profile="ins_12345678")
    assert (
        'tools.search({namespace:"job-hunt-tracker",query:"list_opportunities"' in code
    )
    assert (
        'tools["job-hunt-tracker"].profiles["ins_12345678"]["list_opportunities"]({limit:1})'
        in code
    )
    assert "create_opportunity" not in code and "application" not in code.lower()
    assert "safeCall" in code


def test_easy_apply_acceptance_uses_never_created_id_and_only_status_results():
    key = "mcp-tunnel-kit-acceptance-never-created-00000000-0000-4000-8000-000000000000"
    code = acceptance_code(
        "easy_apply",
        slug="linkedin-easy-apply",
        profile="ins_12345678",
        synthetic_key=key,
    )
    assert (
        'tools.search({namespace:"linkedin-easy-apply",query:"public_search_status"'
        in code
    )
    assert (
        'tools["linkedin-easy-apply"].profiles["ins_12345678"]["public_search_status"]({request_key:'
        in code
    )
    assert (
        'tools["linkedin-easy-apply"].profiles["ins_12345678"]["public_search_results"]({request_key:'
        in code
    )
    assert key in code
    assert "start_public_search" not in code and "apply_to_job" not in code
    assert "SEARCH_NOT_FOUND" in code


def test_rejects_unexpected_slug_or_synthetic_key_before_code_generation():
    with pytest.raises(ValueError):
        acceptance_code("tracker", slug="tracker;danger()", profile="ins_12345678")
    with pytest.raises(ValueError):
        acceptance_code("tracker", slug="other", profile="ins_12345678")
    with pytest.raises(ValueError):
        acceptance_code(
            "easy_apply",
            slug="linkedin-easy-apply",
            profile="ins_12345678",
            synthetic_key="a" * 900,
        )


def test_connection_status_sanitizes_pending_handoff_without_exposing_link_or_identity():
    from job_app_executor import connection_status

    response = {
        "id": "con_sensitive-test-id",
        "url": "https://executor.example/private-secret-link",
        "provider": {"id": "prv_expected"},
        "state": {"status": "pending"},
    }
    status = connection_status(response, expected_provider="prv_expected")
    assert status == {
        "status": "owner_action_required",
        "connected": False,
        "reason": "pending",
    }
    assert "url" not in status and "id" not in status


@pytest.mark.parametrize("state", ["pending", "expired", "cancelled"])
def test_connection_status_requires_owner_for_incomplete_link_states(state):
    from job_app_executor import connection_status

    status = connection_status(
        {"provider": {"id": "prv_expected"}, "state": {"status": state}},
        expected_provider="prv_expected",
    )
    assert status["connected"] is False
    assert status["status"] == "owner_action_required"
    assert status["reason"] == state


def test_connection_status_accepts_only_matching_completed_provider_account():
    from job_app_executor import connection_status

    status = connection_status(
        {
            "provider": {"id": "prv_expected"},
            "state": {
                "status": "completed",
                "account": {"id": "acc_12345678", "provider": "prv_expected"},
            },
        },
        expected_provider="prv_expected",
    )
    assert status == {"status": "connected", "connected": True}


def test_connection_status_rejects_wrong_provider_or_malformed_completion():
    from job_app_executor import connection_status

    with pytest.raises(ValueError):
        connection_status(
            {"provider": {"id": "prv_wrong"}, "state": {"status": "pending"}},
            expected_provider="prv_expected",
        )
    with pytest.raises(ValueError):
        connection_status(
            {
                "provider": {"id": "prv_expected"},
                "state": {
                    "status": "completed",
                    "account": {"id": "acc_12345678", "provider": "prv_wrong"},
                },
            },
            expected_provider="prv_expected",
        )


def test_endpoint_must_use_exact_canonical_rfc1918_gateway():
    with pytest.raises(ValueError):
        validate_app_endpoint("tracker", "http://172.30.86.2:8091/mcp", "172.30.86.1")
    with pytest.raises(ValueError):
        validate_app_endpoint("tracker", "http://172.30.86.1:8091/mcp", "172.30.86.01")
    with pytest.raises(ValueError):
        validate_app_endpoint("tracker", "http://172.30.86.1:8091/mcp", "127.0.0.1")


class _ExecutorSession:
    def __init__(self, *, failure=False, unavailable=None):
        self.calls = []
        self.failure = failure
        self.unavailable = unavailable or []

    def call(self, method, params):
        self.calls.append((method, params))
        if self.failure:
            return {"isError": True, "content": [{"type": "text", "text": "secret"}]}
        code = params["arguments"]["code"]
        value = (
            {"discovered": True, "safeCall": True}
            if "list_opportunities" in code
            else {"discovered": True, "expectedNotFound": True}
        )
        return {
            "structuredContent": {
                "status": "completed",
                "execution": {"ok": True, "value": value},
                "unavailableApps": self.unavailable,
            }
        }


def _bindings():
    return {
        "control_profile": "ins_control123",
        "tracker": {
            "app_id": "app_tracker123",
            "slug": "job-hunt-tracker",
            "profile": "ins_tracker123",
            "endpoint": "http://172.30.86.1:8091/mcp",
            "provider_id": "prv_tracker123",
            "connection": {
                "provider": {"id": "prv_tracker123"},
                "state": {
                    "status": "completed",
                    "account": {"id": "acc_tracker123", "provider": "prv_tracker123"},
                },
            },
        },
        "easy_apply": {
            "app_id": "app_easyapply123",
            "slug": "linkedin-easy-apply",
            "profile": "ins_easyapply123",
            "endpoint": "http://172.30.86.1:8092/mcp",
            "provider_id": "prv_easyapply123",
            "connection": {
                "provider": {"id": "prv_easyapply123"},
                "state": {
                    "status": "completed",
                    "account": {
                        "id": "acc_easyapply123",
                        "provider": "prv_easyapply123",
                    },
                },
            },
        },
    }


def test_verify_executor_uses_control_profile_for_exact_app_account_and_safe_methods():
    from job_app_executor import verify_executor

    session = _ExecutorSession()
    result = verify_executor(session, "172.30.86.1", _bindings())
    assert result == {
        "status": "accepted",
        "apps": {
            "tracker": {"discovered": True, "safe_call": True},
            "easy_apply": {
                "discovered": True,
                "safe_call": True,
                "synthetic_not_found": True,
            },
        },
    }
    assert len(session.calls) == 2
    codes = [call[1]["arguments"]["code"] for call in session.calls]
    assert all('profiles["ins_control123"].profiles.get' in code for code in codes)
    assert '"acc_tracker123"' in codes[0] and '"ins_tracker123"' in codes[0]
    assert '"acc_easyapply123"' in codes[1] and '"ins_easyapply123"' in codes[1]
    assert "start_public_search" not in "".join(codes)
    assert "requestKey" not in "".join(codes)
    assert "acc_tracker123" not in json.dumps(result)
    assert "acc_easyapply123" not in json.dumps(result)


def test_verify_executor_fails_closed_and_sanitizes_executor_errors():
    from job_app_executor import verify_executor

    with pytest.raises(ValueError, match="Executor safe app acceptance failed"):
        verify_executor(_ExecutorSession(failure=True), "172.30.86.1", _bindings())
    bindings = _bindings()
    bindings["tracker"]["endpoint"] = "http://172.30.86.2:8091/mcp"
    with pytest.raises(ValueError):
        verify_executor(_ExecutorSession(), "172.30.86.1", bindings)


def test_validate_bindings_requires_distinct_profiles_and_complete_connections():
    from job_app_executor import validate_bindings

    bindings = _bindings()
    assert validate_bindings(bindings, "172.30.86.1") is None
    bindings["tracker"]["profile"] = bindings["easy_apply"]["profile"]
    with pytest.raises(ValueError, match="must be isolated"):
        validate_bindings(bindings, "172.30.86.1")

    bindings = _bindings()
    bindings["tracker"]["connection"]["state"] = "pending"
    with pytest.raises(ValueError, match="not connected"):
        validate_bindings(bindings, "172.30.86.1")


def test_verify_executor_ignores_unrelated_stale_apps_but_not_either_target():
    from job_app_executor import verify_executor

    session = _ExecutorSession(unavailable=[{"name": "Codex", "app": "app_stale123"}])
    assert verify_executor(session, "172.30.86.1", _bindings())["status"] == "accepted"
    session = _ExecutorSession(
        unavailable=[{"name": "LinkedIn Easy Apply", "app": "app_easyapply123"}],
    )
    with pytest.raises(ValueError, match="safe app acceptance failed"):
        verify_executor(session, "172.30.86.1", _bindings())


def _registration_fixture(monkeypatch, *, lost_create=False):
    import copy

    import job_app_executor as registration

    calls, rows, files, writes = [], [], {}, []

    def read():
        return copy.deepcopy(writes[-1]) if writes else None

    def write(journal):
        writes.append(copy.deepcopy(journal))

    def call(session, profile, method, args):
        calls.append(method)
        assert profile == "ins_control123"
        if method == "context.get":
            return {"organization": "org123", "slug": "executor"}
        assert args["path"]["organization"] == "org123"
        if method == "framework.release":
            return {"version": "0.0.1-beta.12"}
        if method == "appManagement.list":
            return copy.deepcopy(rows)
        if method == "appManagement.create":
            key = next(
                k for k, v in APP_CONTRACTS.items() if v["name"] == args["body"]["name"]
            )
            spec = APP_CONTRACTS[key]
            assert read()["apps"][key]["phase"] == "create_pending"
            app = {
                "id": "app_" + key + "12345678",
                "name": spec["name"],
                "slug": spec["slug"],
                "code": "code_test",
                "activeDeployment": None,
            }
            rows.append(app)
            files[app["id"]] = args["body"]["files"]
            if lost_create:
                raise ValueError("Unknown outcome")
            return copy.deepcopy(app)
        app_id = args["path"]["app"]
        if method == "appManagement.source":
            return {
                "revision": {"code": "code_test"},
                "files": copy.deepcopy(files[app_id]),
            }
        if method == "appManagement.deploy":
            app = next(row for row in rows if row["id"] == app_id)
            key = next(
                k for k, spec in APP_CONTRACTS.items() if spec["slug"] == app["slug"]
            )
            assert read()["apps"][key]["phase"] == "deploy_pending"
            assert files[app_id] == args["body"]["files"]
            app["activeDeployment"] = "dpl_" + key + "12345678"
            app["requirements"] = {
                "accounts": {
                    APP_CONTRACTS[key]["account"]: {
                        "provider": "prv_" + key + "12345678",
                        "cardinality": "one",
                    },
                },
            }
            return {
                "app": copy.deepcopy(app),
                "deployment": {"id": app["activeDeployment"]},
            }
        pytest.fail(f"Unexpected Executor operation: {method}")

    monkeypatch.setattr(registration, "_registration_call", call)

    def run():
        return registration.prepare_registration(
            None, "172.30.86.1", "ins_control123", "org123", read, write
        )

    return run, calls, rows, files, writes


def test_prepare_registration_journals_and_checks_both_exact_source_deployments(
    monkeypatch,
):
    run, calls, rows, files, writes = _registration_fixture(monkeypatch)
    assert run() == {
        "status": "source_registered",
        "apps": {"tracker": True, "easy_apply": True},
    }
    assert all(item["phase"] == "deployed" for item in writes[-1]["apps"].values())
    assert (
        calls.count("appManagement.create") == calls.count("appManagement.deploy") == 2
    )
    for app in rows:
        package = next(x for x in files[app["id"]] if x["path"] == "package.json")
        assert json.loads(package["content"]) == {
            "name": "@executor/" + app["slug"],
            "dependencies": {"apps": "0.0.1-beta.12"},
        }
    assert run()["status"] == "source_registered"
    assert (
        calls.count("appManagement.create") == calls.count("appManagement.deploy") == 2
    )


def test_prepare_registration_refuses_unreceipted_collision_before_mutating_other_app(
    monkeypatch,
):
    run, calls, rows, _, writes = _registration_fixture(monkeypatch)
    rows.append({"name": "LinkedIn Easy Apply", "slug": "unrelated"})
    with pytest.raises(ValueError, match="without an owner registration receipt"):
        run()
    assert "appManagement.create" not in calls
    assert not writes


def test_prepare_registration_never_retries_unknown_create(monkeypatch):
    run, calls, _, _, writes = _registration_fixture(monkeypatch, lost_create=True)
    with pytest.raises(ValueError, match="Unknown outcome"):
        run()
    assert writes[-1]["apps"]["tracker"]["phase"] == "create_pending"
    with pytest.raises(ValueError, match="unresolved intent"):
        run()
    assert calls.count("appManagement.create") == 1
    assert "appManagement.deploy" not in calls


def test_prepare_registration_refuses_source_drift_without_overwriting(monkeypatch):
    run, calls, rows, files, _ = _registration_fixture(monkeypatch)
    run()
    files[rows[1]["id"]][0]["content"] += "\n//changed"
    with pytest.raises(ValueError, match="differs from the reviewed files"):
        run()
    assert calls.count("appManagement.deploy") == 2


def test_stage_connections_is_opt_in_and_keeps_links_and_bindings_private(monkeypatch):
    import copy

    import job_app_executor as registration

    run, _, rows, _, writes = _registration_fixture(monkeypatch)
    run()
    source = writes[-1]
    profiles = {"tracker": "ins_tracker123", "easy_apply": "ins_easy12345"}
    origin = "https://executor.example"
    states = {}
    private = []
    old_call = registration._registration_call

    def write(journal):
        private.append(copy.deepcopy(journal))

    def read():
        return copy.deepcopy(private[-1]) if private else None

    def keyed(app_id):
        return next(k for k, record in source["apps"].items() if record["id"] == app_id)

    def call(session, control, method, args):
        if method == "profiles.get":
            key = keyed(args["path"]["app"])
            account = states.get(key, {}).get("state", {}).get("account")
            return {
                "id": profiles[key],
                "app": args["path"]["app"],
                "enabled": True,
                "accounts": {APP_CONTRACTS[key]["account"]: account["id"]}
                if account
                else {},
            }
        if method == "accounts.connect":
            key = keyed(args["path"]["app"])
            assert args["body"] == {
                "profile": profiles[key],
                "requirement": APP_CONTRACTS[key]["account"],
                "destination": {"kind": "personal"},
            }
            assert read()["connections"][key] == {"phase": "pending"}
            states[key] = {
                "id": "con_" + key + "12345678",
                "provider": {"id": source["apps"][key]["provider_id"]},
                "url": origin + "/browser/private-" + key,
                "state": {"status": "pending"},
            }
            return copy.deepcopy(states[key])
        if method == "accounts.connection":
            return copy.deepcopy(
                next(
                    x for x in states.values() if x["id"] == args["path"]["connection"]
                )
            )
        return old_call(session, control, method, args)

    monkeypatch.setattr(registration, "_registration_call", call)
    inputs = (None, source, profiles, origin, read, write)
    with pytest.raises(ValueError, match="has not been authorized"):
        registration.stage_account_connections(*inputs)
    assert not states and not private
    result = registration.stage_account_connections(*inputs, authorized=True)
    assert result["status"] == "owner_action_required"
    assert "private-" not in json.dumps(result)
    assert (
        read()["connections"]["tracker"]["url"] == origin + "/browser/private-tracker"
    )
    for key, state in states.items():
        state["state"] = {
            "status": "completed",
            "account": {
                "id": "acc_" + key + "12345678",
                "provider": state["provider"]["id"],
            },
        }
    result = registration.stage_account_connections(*inputs, authorized=True)
    assert result["status"] == "connected"
    assert "acc_" not in json.dumps(result)
    assert registration.validate_bindings(read()["bindings"], "172.30.86.1") is None
    assert len(rows) == 2


def test_loopback_sources_have_no_accounts_and_fixed_catalogs():
    from job_app_executor import loopback_app_source, loopback_catalog

    assert len(loopback_catalog("tracker")) == 11
    assert {"refresh_source", "request_opportunity_pass"} <= set(loopback_catalog("tracker"))
    easy = set(loopback_catalog("easy_apply"))
    assert len(easy) == 36
    assert {"batch_apply_by_run_id", "public_search_status", "canvas_create"} <= easy
    for app, port in (("tracker", 8091), ("easy_apply", 8092)):
        source = loopback_app_source(app)
        assert f"http://127.0.0.1:{port}/mcp" in source
        assert "accounts: {}" in source
        assert "defineProvider" not in source
        assert "Authorization" not in source
        assert "reads.has(name) ? never() : always()" in source
