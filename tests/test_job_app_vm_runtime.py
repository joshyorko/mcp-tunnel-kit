import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "scripts"))
import job_app_vm_runtime as runtime


class VMRuntimeTest(unittest.TestCase):
    def setUp(self):
        self.config = {
            "version": 1, "pi_tailnet_ip": "100.82.2.10",
            "apps": {
                "tracker": {"config": "/private/runtime/tracker.json", "unit": "mcp-job-tracker.service"},
                "easy_apply": {"config": "/private/runtime/easy-apply.json", "unit": "mcp-job-easy-apply.service"},
            },
        }

    def test_only_fixed_origins_and_pinned_pi_targets(self):
        result = runtime.plan(self.config, gateway="172.20.0.1", subnet="172.20.0.0/24")
        self.assertEqual(result["tracker"]["origin"], "http://172.20.0.1:8091")
        self.assertEqual(result["tracker"]["endpoint"], "http://100.82.2.10:18091/mcp/private-read")
        self.assertEqual(result["easy_apply"]["endpoint"], "http://100.82.2.10:18092/mcp")
        self.assertEqual(result["tracker"]["unit"], "mcp-job-tracker.service")

    def test_reject_duplicate_units_configs_and_public_peer(self):
        import copy
        for field, value in (("unit", "mcp-job-tracker.service"), ("config", "/private/runtime/tracker.json")):
            cfg = copy.deepcopy(self.config)
            cfg["apps"]["easy_apply"][field] = value
            with self.assertRaises(ValueError):
                runtime.plan(cfg, gateway="172.20.0.1", subnet="172.20.0.0/24")
        self.config["pi_tailnet_ip"] = "203.0.113.2"
        with self.assertRaises(ValueError):
            runtime.plan(self.config, gateway="172.20.0.1", subnet="172.20.0.0/24")

    def test_no_shared_credentials_and_exact_allowlists(self):
        plans = runtime.plan(self.config, gateway="172.20.0.1", subnet="172.20.0.0/24")
        gates = {}
        for app, item in plans.items():
            gates[app] = {
                "subnet": "172.20.0.0/24", "gateway": "172.20.0.1",
                "port": item["port"], "endpoint": item["endpoint"],
                "read_tools": list(item["tools"]),
                "inbound_token_file": "/private/" + app + "-in",
                "upstream_token_file": "/private/" + app + "-out",
            }
        runtime.verify_bridges(plans, gates)
        gates["easy_apply"]["inbound_token_file"] = gates["tracker"]["inbound_token_file"]
        with self.assertRaises(ValueError):
            runtime.verify_bridges(plans, gates)

    def test_failed_start_retains_journal_before_compensation(self):
        plans = runtime.plan(self.config, gateway="172.20.0.1", subnet="172.20.0.0/24")
        states = {runtime.VM_UNIT["tracker"]: True, runtime.VM_UNIT["easy_apply"]: False}
        journal = []

        def start(unit):
            if unit == runtime.VM_UNIT["easy_apply"]:
                states[unit] = True
                raise TimeoutError("simulated uncertain unit start")

        hooks = dict(attempt="1:1", plans=plans, inspect_units=lambda _: states.copy(), start=start,
                     stop=lambda unit: states.update({unit: False}),
                     read_record=lambda: journal[-1] if journal else None, write_record=journal.append)
        with self.assertRaises(TimeoutError):
            runtime.runtime_action("apply", "a" * 40, **hooks)
        self.assertEqual(journal[-1]["phase"], "pending")
        self.assertTrue(states[runtime.VM_UNIT["easy_apply"]])
        runtime.runtime_action("rollback", "a" * 40, **hooks)
        self.assertFalse(states[runtime.VM_UNIT["easy_apply"]])
        self.assertTrue(states[runtime.VM_UNIT["tracker"]])
        self.assertEqual(journal[-1]["phase"], "rolled-back")

    def test_same_generation_retry_rolls_back_to_live_accepted_units(self):
        plans = runtime.plan(self.config, gateway="172.20.0.1", subnet="172.20.0.0/24")
        states = {unit: False for unit in runtime.VM_UNIT.values()}
        journal = []
        hooks = dict(plans=plans, inspect_units=lambda _: states.copy(),
                     start=lambda unit: states.update({unit: True}),
                     stop=lambda unit: states.update({unit: False}),
                     read_record=lambda: journal[-1] if journal else None, write_record=journal.append)
        runtime.runtime_action("apply", "a" * 40, attempt="1:1", **hooks)
        runtime.runtime_action("commit", "a" * 40, attempt="1:1", **hooks)
        runtime.runtime_action("apply", "a" * 40, attempt="1:2", **hooks)
        runtime.runtime_action("rollback", "a" * 40, attempt="1:2", **hooks)
        self.assertTrue(all(states.values()))


def test_loopback_preflight_reports_missing_backend_credentials_without_bindings(tmp_path):
    import job_app_vm_runtime as runtime

    root = tmp_path / "job-apps"
    assert runtime.missing_machine_credentials(root) == ["tracker", "easy_apply"]
    root.mkdir(mode=0o700)
    tracker = root / runtime.MACHINE_CREDS["tracker"]
    tracker.write_text("disposable-" + "x" * 32)
    tracker.chmod(0o600)
    assert runtime.missing_machine_credentials(root) == ["easy_apply"]
    target = root / runtime.MACHINE_CREDS["easy_apply"]
    target.symlink_to(tracker)
    with unittest.TestCase().assertRaisesRegex(ValueError, "unsafe"):
        runtime.missing_machine_credentials(root)


def test_vm_loopback_preflight_needs_no_executor_account_receipt(tmp_path, monkeypatch):
    import vm_deploy_host
    import job_app_vm_runtime as runtime

    monkeypatch.setattr(vm_deploy_host, 'STATE', tmp_path)
    assert vm_deploy_host.job_app_loopback_check() == {
        'status': 'blocked', 'reason': 'machine-backend-credentials-missing',
        'missing': ['tracker', 'easy_apply'],
    }
    root = tmp_path / "job-apps"
    root.mkdir(mode=0o700)
    for name in runtime.MACHINE_CREDS.values():
        value = root / name
        value.write_text("disposable-" + "x" * 32)
        value.chmod(0o600)
    assert vm_deploy_host.job_app_loopback_check() == {'status': 'present'}
