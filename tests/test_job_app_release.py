import copy
import importlib.util
import json
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("job_app_release", ROOT / "scripts/job_app_release.py")
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)


class ReleaseTest(unittest.TestCase):
    def setUp(self):
        self.manifest = json.loads((ROOT / "config/job-app-release.json").read_text())

    def qualified(self):
        manifest = copy.deepcopy(self.manifest)
        for index, app in enumerate(manifest["apps"].values(), start=1):
            app.update(image_digest="sha256:" + str(index) * 64,
                       source_revision=str(index) * 40, qualification_run=12345,
                       acceptance_run=54321)
        return manifest

    def test_checked_in_manifest_is_explicitly_not_deployable(self):
        result = release.qualify(self.manifest)
        self.assertEqual(result["status"], "prerequisites-blocked")
        self.assertEqual(sorted(row["app"] for row in result["blocked"]), ["easy_apply", "tracker"])

    def test_qualified_releases_use_content_addressed_references(self):
        result = release.qualify(self.qualified())
        self.assertEqual(result["status"], "manifest-qualified")
        self.assertEqual(result["images"]["easy_apply"],
                         "ghcr.io/joshyorko/linkedin-easy-apply@sha256:" + "2" * 64)
        self.assertRegex(result["generation"], r"^[0-9a-f]{40}$")
        self.assertEqual(result["revisions"]["easy_apply"], "2" * 40)

    def test_rejects_unknown_repo_and_mutable_tag(self):
        for field, value in (("repository", "ghcr.io/elsewhere/linkedin-easy-apply"),
                             ("image_digest", "latest"), ("qualification_run", True)):
            bad = self.qualified()
            bad["apps"]["easy_apply"][field] = value
            with self.assertRaises(ValueError):
                release.qualify(bad)

    def test_partial_acceptance_cannot_mutate(self):
        manifest = self.qualified()
        manifest["apps"]["tracker"]["acceptance_run"] = None
        self.assertNotIn("images", release.qualify(manifest))


class StackTest(unittest.TestCase):
    def setUp(self):
        from unittest.mock import Mock
        self.pi = Mock()
        self.vm = Mock()
        self.manifest = json.loads(
            (ROOT / "config/job-app-release.json").read_text()
        )
        for index, app in enumerate(self.manifest["apps"].values(), start=1):
            app.update(image_digest="sha256:" + str(index) * 64,
                       source_revision=str(index) * 40, qualification_run=12345,
                       acceptance_run=54321)
        self.ready = {"status": "ready"}
        self.pi.return_value = self.ready
        self.vm.return_value = self.ready

    def test_all_readonly_gates_pass_before_mutation(self):
        from unittest.mock import Mock
        calls = Mock()
        calls.attach_mock(self.pi, "pi")
        calls.attach_mock(self.vm, "vm")
        report = release.operate("deploy", self.manifest, pi=self.pi, vm=self.vm)
        self.assertEqual(report["status"], "accepted")
        self.assertEqual([f"{name}:{args[0]}" for name, args, _ in calls.mock_calls],
                         ["pi:check", "vm:check", "pi:apply", "vm:apply",
                          "pi:verify", "vm:verify", "vm:commit", "pi:commit"])

    def test_failed_preflight_never_mutates(self):
        self.vm.return_value = {"status": "blocked", "reason": "missing-app-auth"}
        report = release.operate("deploy", self.manifest, pi=self.pi, vm=self.vm)
        self.assertEqual(report["status"], "prerequisites-blocked")
        self.assertEqual([c.args[0] for c in self.pi.call_args_list], ["check"])
        self.assertEqual([c.args[0] for c in self.vm.call_args_list], ["check"])

    def test_compensates_both_boundaries_in_reverse_after_uncertain_import(self):
        from unittest.mock import Mock
        calls = Mock()
        calls.attach_mock(self.pi, "pi")
        calls.attach_mock(self.vm, "vm")
        from subprocess import TimeoutExpired
        self.vm.side_effect = [self.ready, TimeoutExpired(["ssh"], 420), self.ready]
        result = release.operate("deploy", self.manifest, pi=self.pi, vm=self.vm)
        self.assertEqual(result["status"], "rolled-back")
        self.assertEqual([f"{name}:{args[0]}" for name, args, _ in calls.mock_calls],
                         ["pi:check", "vm:check", "pi:apply", "vm:apply",
                          "vm:rollback", "pi:rollback"])

    def test_diagnostic_status_does_not_claim_live_acceptance(self):
        report = release.operate("check", self.manifest, pi=self.pi, vm=self.vm)
        self.assertEqual(report["status"], "prerequisites-ready")


class ForcedSSHTest(unittest.TestCase):
    def setUp(self):
        import tempfile
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = pathlib.Path(self.tmp.name)
        (self.path / "identity").touch(mode=0o600)
        self.public_key = "c3ludGhldGljLWhvc3Qta2V5"
        import base64
        import hashlib
        self.pin = base64.b64encode(hashlib.sha256(base64.b64decode(self.public_key)).digest()).decode().rstrip("=")
        self.profile = {"address": "pi5-02.example.internal", "fingerprint": "SHA256:" + self.pin}
        (self.path / "target.json").write_text(json.dumps(self.profile))
        (self.path / "known_hosts").write_text("pi5-02-jobs ssh-ed25519 " + self.public_key + "\n")
        for f in self.path.iterdir():
            f.chmod(0o600)

    def test_target_uses_only_configured_host_and_forced_command(self):
        from unittest.mock import Mock
        from subprocess import CompletedProcess
        runner = Mock(return_value=CompletedProcess([], 0, b'{"status":"ready"}', b''))
        target = release.ForcedSSH(self.path, run=runner)
        self.assertEqual(target("check", {"generation": "a" * 40}), {"status": "ready"})
        args, kwargs = runner.call_args
        self.assertEqual(args[0][-1], "mcp-job-deploy@pi5-02.example.internal")
        self.assertIn("StrictHostKeyChecking=yes", args[0])
        self.assertIn("ClearAllForwardings=yes", args[0])
        self.assertEqual(json.loads(kwargs["input"])["operation"], "check")

    def test_wrong_pin_and_readable_key_fail_before_invoking_ssh(self):
        from unittest.mock import Mock
        runner = Mock()
        (self.path / "known_hosts").write_text("pi5-02-jobs ssh-ed25519 b3RoZXI=\n")
        for readable in (False, True):
            if readable:
                (self.path / "identity").chmod(0o644)
            with self.assertRaises(ValueError):
                release.ForcedSSH(self.path, run=runner)("check", {"generation": "a" * 40})
        runner.assert_not_called()



class ProductionProtectionTest(unittest.TestCase):
    def test_requires_real_owner_review_and_exact_main_branch(self):
        environment = {
            "name": "control-plane-production",
            "protection_rules": [{"type": "branch_policy"}, {
                "type": "required_reviewers",
                "reviewers": [{"type": "User", "reviewer": {"login": "joshyorko"}}],
            }],
            "deployment_branch_policy": {"custom_branch_policies": True, "protected_branches": False},
        }
        branches = {"branch_policies": [{"type": "branch", "name": "main"}], "total_count": 1}
        self.assertTrue(release.protected(environment, branches))
        self.assertFalse(release.protected(dict(environment, protection_rules=[{"type": "branch_policy"}]),
                                           branches))
        self.assertFalse(release.protected(environment, {"branch_policies": [{"type": "branch", "name": "*"}],
                                                         "total_count": 1}))


def test_unknown_commit_does_not_remove_verified_apps():
    from subprocess import TimeoutExpired
    from unittest.mock import Mock
    manifest = json.loads((ROOT / "config/job-app-release.json").read_text())
    for index, app in enumerate(manifest["apps"].values(), start=1):
        app.update(image_digest="sha256:" + str(index) * 64,
                   source_revision=str(index) * 40, qualification_run=12345,
                   acceptance_run=54321)
    ready = {"status": "ready"}
    vm = Mock(return_value=ready)
    pi = Mock(side_effect=[ready, ready, ready, TimeoutExpired(["ssh"], 420)])
    result = release.operate("deploy", manifest, pi=pi, vm=vm)
    assert result["status"] == "recovery-required"
    assert result["failed_phase"] == "pi_commit"
    assert all(c.args[0] != "rollback" for c in vm.call_args_list + pi.call_args_list)


def test_runner_ack_never_executes_config_proxies_or_arbitrary_commands(tmp_path):
    from unittest.mock import Mock
    from subprocess import CompletedProcess
    files = {
        "ssh_config": "Host pi5-02-preflight\n HostName 10.9.8.7\n User pi5-preflight\n",
        "known_hosts": "10.9.8.7 ssh-ed25519 c3ludGhldGljLWhvc3Qta2V5\n",
        "id_ed25519": "",
    }
    tmp_path.chmod(0o700)
    for name, body in files.items():
        (tmp_path / name).write_text(body)
        (tmp_path / name).chmod(0o600)
    run = Mock(return_value=CompletedProcess([], 0, b"PI5-02-PREFLIGHT-OK\n", b""))
    assert release.runner_ack(tmp_path, run=run) == {"status": "verified-ack-only"}
    argv = run.call_args.args[0]
    assert argv[1:3] == ["-F", "/dev/null"]
    assert argv[-2:] == ["pi5-preflight@10.9.8.7", "preflight"]
    assert "StrictHostKeyChecking=yes" in argv
    run.return_value = CompletedProcess([], 0, b"PI5-02-PREFLIGHT-OK\nother output\n", b"")
    assert release.runner_ack(tmp_path, run=run) == {"status": "ack-not-verified"}
    run.reset_mock()
    (tmp_path / "ssh_config").write_text(files["ssh_config"] + " HostName 10.9.8.9\n")
    assert release.runner_ack(tmp_path, run=run) == {"status": "preflight-files-invalid"}
    run.assert_not_called()
