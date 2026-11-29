import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import job_app_pi_lifecycle
import job_app_release
import job_app_vm_runtime

GENERATION = "a" * 40
REQUEST = dict(route_only=True, generation=GENERATION, attempt="12:1")
POLICY = dict(pi_ip="100.64.0.2", vm_ip="100.64.0.3", policy_sha256="b" * 64,
              allow_from_vm_ports=[18091, 18092], other_peers_denied=True,
              pi_ipv6="fd7a:115c:a1e0::2", vm_ipv6="fd7a:115c:a1e0::3")


class Backend:
    def __init__(self):
        self.tcp = {"1234": {"TCPForward": "127.0.0.1:1234"}}
        self.broad = True

    def status(self):
        return {"BackendState": "Running", "Self": {"TailscaleIPs": [POLICY["pi_ip"]]},
                "Peer": {"vm": {"TailscaleIPs": [POLICY["vm_ip"]]}}}

    def serve_status(self):
        return {"TCP": dict(self.tcp)}

    def admission(self, **_):
        return dict.fromkeys(("tracker", "easy_apply"),
                             {"vm_allowed": True, "other_source_allowed": self.broad})

    def set_route(self, name, *, enabled):
        port, local = {"tracker": (18091, 3332), "easy_apply": (18092, 8080)}[name]
        if enabled:
            self.tcp[str(port)] = {"TCPForward": f"127.0.0.1:{local}"}
        else:
            self.tcp.pop(str(port))


def test_pi_refuses_broad_policy_and_recovery_never_opens_ports():
    host = Backend()
    journal = []
    assert list(host.tcp) == ["1234"]
    with pytest.raises(ValueError, match="tailnet_policy_unverified"):
        job_app_pi_lifecycle.operate_routes(dict(REQUEST, operation="apply"), POLICY, host, None, journal.append)
    assert journal == [] and list(host.tcp) == ["1234"]
    host.broad = False
    job_app_pi_lifecycle.operate_routes(dict(REQUEST, operation="apply"), POLICY, host, None, journal.append)
    assert set(host.tcp) == {"1234", "18091", "18092"}
    host.broad = True
    with pytest.raises(ValueError, match="generation_mismatch"):
        job_app_pi_lifecycle.operate_routes(dict(REQUEST, operation="rollback", attempt="13:1"),
                                           POLICY, host, journal[-1], journal.append)
    job_app_pi_lifecycle.operate_routes(dict(REQUEST, operation="rollback"),
                                       POLICY, host, journal[-1], journal.append)
    assert list(host.tcp) == ["1234"]
    assert journal[-1]["routes"] == []


def test_controller_compensates_routes_first_and_preserves_attempt():
    seen = []

    def boundary(name):
        def call(phase, context):
            assert context == {"generation": GENERATION, "attempt": "12:1"}
            seen.append((name, phase))
            return {"status": "blocked" if (name, phase) == ("vm", "verify") else "ready"}
        return call

    result = job_app_release.operate_routes("deploy", GENERATION, "12:1",
                                            pi=boundary("pi"), vm=boundary("vm"))
    assert result["status"] == "rolled-back"
    assert seen[-2:] == [("pi", "rollback"), ("vm", "rollback")]


def test_render_inactive_unit_artifacts_for_exact_apps():
    plans = {app: {"unit": unit, "config": f"/private/{app}.json"}
             for app, unit in job_app_vm_runtime.VM_UNIT.items()}
    template = (Path(__file__).resolve().parents[1] / "deploy/job-apps/bridge.service.in").read_text()
    units = job_app_vm_runtime.render_units(plans, template, python="/usr/bin/python3",
                                           release_script="/reviewed/private_app_bridge.py")
    assert set(units) == set(job_app_vm_runtime.VM_UNIT.values())
    for app, unit in job_app_vm_runtime.VM_UNIT.items():
        assert f"ExecStart=/usr/bin/python3 /reviewed/private_app_bridge.py --config /private/{app}.json" in units[unit]
        assert "NoNewPrivileges=true" in units[unit]


def test_running_executor_with_exact_origins_is_not_restored_until_smoke_passes():
    import deploy_control_plane

    state = {"identity": "known", "inventory": {
        "executor": {"image": "beta12"}, "schema-proxy": {}, "tunnel": {},
    }}
    receipt = {"recovery_baseline": state, "recovery_origins": ["original"]}

    def remote(action, data=None):
        if action == "executor-snapshot-without-cas":
            return state
        assert (action, data) == ("job-app-origins-exact", ["original"])
        return {"compatible": True}

    def unhealthy(_):
        raise RuntimeError("smoke failed")

    assert not deploy_control_plane.route_executor_restored(receipt, remote, unhealthy)
    assert deploy_control_plane.route_executor_restored(receipt, remote, lambda _: None)


def test_socket_route_preflight_refusal_never_reboots_or_uses_old_route(monkeypatch, tmp_path):
    import deploy_control_plane as deploy

    requests = []
    def remote(action, data=None):
        requests.append((action, data))
        if action == "current":
            return {"authority": "kamal", "manifest": {"images": {"executor": deploy.PINNED_WORKING_EXECUTOR}}}
        return {"status": "blocked", "reason": "socket-peer-or-image-receipt-missing"}

    monkeypatch.setattr(deploy, "remote", remote)
    assert deploy.job_app_socket_workflow("deploy", "10:1", tmp_path) == {
        "status": "prerequisites-blocked", "reason": "socket-peer-or-image-receipt-missing",
    }
    assert requests == [
        ("current", None),
        ("job-app-socket-runtime", {"phase": "check", "attempt": "10:1"}),
    ]


def test_socket_recovery_restores_origins_before_apps(monkeypatch, tmp_path):
    import json

    import deploy_control_plane as deploy

    phases = []
    def remote(action, data=None):
        if action == "current":
            return {"authority": "kamal", "manifest": {"images": {"executor": deploy.PINNED_WORKING_EXECUTOR}}}
        assert action == "job-app-socket-runtime"
        phase = data["phase"]
        phases.append(phase)
        return {"status": "ready", "origins": [], "baseline": {}}

    conf = tmp_path / "deploy.json"
    conf.write_text(json.dumps({"accessories": {"executor": {"env": {"clear": {
        "EXECUTOR_URL_ALLOW_HTTP_ORIGINS": "[]",
    }}}}}))
    monkeypatch.setattr(deploy, "remote", remote)
    monkeypatch.setattr(deploy, "configuration", lambda *a, **k: conf)
    monkeypatch.setattr(deploy, "route_executor_restored", lambda *args: "reboot" in phases)
    monkeypatch.setattr(deploy, "kamal", lambda *args: phases.append("reboot"))
    monkeypatch.setattr(deploy, "smoke", lambda *args: None)
    original = deploy.remote
    monkeypatch.setattr(deploy, "remote", lambda action, data=None: {} if action == "wait" else original(action, data))
    assert deploy.job_app_socket_workflow("recover", "10:1", tmp_path) == {"status": "rolled-back"}
    assert phases == ["stop", "reboot", "restore", "finish"]


def test_socket_deploy_keeps_proposed_and_recovery_files_distinct(monkeypatch, tmp_path):
    import json
    import deploy_control_plane as deploy
    import job_app_release

    def remote(action, data=None):
        if action == "current":
            return {"authority": "kamal", "manifest": {"images": {"executor": deploy.PINNED_WORKING_EXECUTOR}}}
        if action == "job-app-origins-exact":
            assert data == ["original"]
            return {"compatible": True}
        if action == "wait":
            return {}
        assert action == "job-app-socket-runtime"
        return {"status": "ready", "catalogs": {"tracker": 11, "easy_apply": 36}}

    def configuration(directory, _manifest, **options):
        path = directory / "deploy.yml"
        origins = ["original"] + list((options["job_app_origins"] or {}).values())
        path.write_text(json.dumps({"accessories": {"executor": {"env": {"clear": {
            "EXECUTOR_URL_ALLOW_HTTP_ORIGINS": json.dumps(origins),
        }}}}}))
        return path

    paths = []
    monkeypatch.setattr(deploy, "remote", remote)
    monkeypatch.setattr(deploy, "configuration", configuration)
    monkeypatch.setattr(deploy, "kamal", lambda path, *_: paths.append(path))
    monkeypatch.setattr(deploy, "smoke", lambda *_: None)
    monkeypatch.setattr(job_app_release, "ForcedSSH", lambda *_, **__: lambda *_: {"status": "ready"})
    assert deploy.job_app_socket_workflow("deploy", "10:1", tmp_path) == {
        "status": "accepted", "catalogs": {"tracker": 11, "easy_apply": 36},
    }
    assert paths == [tmp_path / "socket-proposed" / "deploy.yml"]
    assert paths[0].read_text() != (tmp_path / "socket-fallback" / "deploy.yml").read_text()


def test_socket_reconciles_the_existing_profile_for_the_active_deployment():
    from unittest.mock import Mock

    from job_app_socket_cutover import reconcile_profile

    prefix = "/api/organizations/fixture"
    app_id = "app_fixture123"
    profile_id = "ins_fixture123"
    app = f"{prefix}/apps/{app_id}"
    profile = {"id": profile_id, "app": app_id, "name": "Private read-only", "accounts": {},
               "webhookConfig": {}, "enabled": True, "revision": 1, "status": "needs-setup"}
    ready = {**profile, "revision": 2, "status": "ready", "reconciledDeployment": "dpl_new"}
    http = Mock()
    http.request.side_effect = [
        ({"activeDeployment": "dpl_new"}, {}), ([profile], {}), (ready, {}), ([ready], {}),
    ]
    reconcile_profile(http, prefix, app_id, profile_id, restore=False)
    assert http.request.call_args_list[2].args == (
        "PATCH", f"{app}/profiles/{profile_id}", {"expectedRevision": 1, "accounts": {}},
    )
    http.request.side_effect = [({"activeDeployment": "dpl_new"}, {}), ([ready], {})]
    reconcile_profile(http, prefix, app_id, profile_id, restore=False)
    assert http.request.call_count == 6


def test_transport_refresh_uses_only_the_existing_socket_boundary(monkeypatch, tmp_path):
    import deploy_control_plane as deploy

    calls = []
    def remote(action, data=None):
        calls.append(action)
        if action == "current":
            return {"authority": "kamal", "manifest": {"images": {"executor": deploy.PINNED_WORKING_EXECUTOR}}}
        assert action == "job-app-socket-runtime"
        assert (data["phase"], data["attempt"]) == ("transport-refresh", "10:1")
        assert set(data["source"]) == {"job_app_ssh_bridge.py", "job_app_unix_forward.py"}
        return {"status": "ready", "catalogs": {"tracker": 11, "easy_apply": 36}}

    monkeypatch.setattr(deploy, "remote", remote)
    assert deploy.job_app_socket_workflow("transport-refresh", "10:1", tmp_path) == {
        "status": "transport-refreshed", "catalogs": {"tracker": 11, "easy_apply": 36},
    }
    assert calls == ["current", "job-app-socket-runtime"]


def test_executor_discovery_uses_bracket_paths_and_paginates(monkeypatch):
    from job_app_socket_cutover import discover
    from job_app_executor import APP_CONTRACTS, loopback_catalog
    import compose_control

    baseline = {key: {"id": "app_" + key, "profile": "ins_" + key}
                for key in APP_CONTRACTS}

    class Session:
        def call(self, method, payload):
            code = payload["arguments"]["code"]
            assert "page.next" in code and "tools.search(page.next)" in code
            key = "tracker" if "job-hunt-tracker" in code else "easy_apply"
            slug = APP_CONTRACTS[key]["slug"]
            paths = [f'tools["{slug}"].{name}' for name in loopback_catalog(key)]
            return {"status": "completed", "execution": {"ok": True,
                    "value": {"paths": paths, "next": None, "remaining": 0}}}

    monkeypatch.setattr(compose_control, "execution", lambda value: value)
    assert discover(Session(), baseline) == {
        "catalogs": {"tracker": 11, "easy_apply": 36}, "discovery_issues": {},
    }


def test_executor_discovery_failure_reports_account_error_without_throwing(monkeypatch):
    from job_app_socket_cutover import discover
    from job_app_executor import APP_CONTRACTS
    import compose_control

    baseline = {key: {"id": "app_" + key, "profile": "ins_" + key}
                for key in APP_CONTRACTS}

    class Session:
        def call(self, method, payload):
            return {"status": "completed", "execution": {"ok": True, "value": {}},
                    "unavailableApps": [
                        {"app": row["id"], "reason": '{"code":"AccountRequired"}'}
                        for row in baseline.values()
                    ]}

    monkeypatch.setattr(compose_control, "execution", lambda value: value)
    assert discover(Session(), baseline) == {
        "catalogs": {"tracker": 0, "easy_apply": 0},
        "discovery_issues": {"tracker": "AccountRequired", "easy_apply": "AccountRequired"},
    }
