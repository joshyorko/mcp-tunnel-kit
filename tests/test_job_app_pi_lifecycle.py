import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import job_app_pi_lifecycle as lifecycle
from job_app_pi_lifecycle import (
    validate_request, select_rollback_images, validate_stack_inventory,
    validate_image_inspection, validate_profile, validate_compose_config, adopt_tracker, operate_pi,
)


TRACKER = "ghcr.io/joshyorko/job-hunt-tracker@sha256:" + "a" * 64
EASY = "ghcr.io/joshyorko/linkedin-easy-apply@sha256:" + "b" * 64
GENERATION = "1" * 40


class RequestTest(unittest.TestCase):
    def test_accepts_bounded_read_only_operations(self):
        for operation in ("check", "verify", "commit"):
            self.assertEqual(validate_request(json.dumps({
                "operation": operation, "generation": GENERATION,
            }).encode()), {"operation": operation, "generation": GENERATION})

    def test_apply_requires_both_canonical_immutable_app_images(self):
        result = validate_request(json.dumps({
            "operation": "apply", "generation": GENERATION,
            "images": {"tracker": TRACKER, "easy_apply": EASY},
            "revisions": {"tracker": "2" * 40, "easy_apply": "3" * 40},
        }).encode())
        self.assertEqual(result["images"], {"tracker": TRACKER, "easy_apply": EASY})
        self.assertEqual(result["revisions"], {"tracker": "2" * 40, "easy_apply": "3" * 40})

    def test_image_must_be_arm64_and_match_exact_digest_and_source_revision(self):
        labels = {"org.opencontainers.image.revision": "2" * 40}
        info = {"Os": "linux", "Architecture": "arm64",
                "Config": {"Labels": labels}, "RepoDigests": [TRACKER]}
        self.assertTrue(validate_image_inspection(TRACKER, "2" * 40, info))
        wrong_arch = dict(info, Architecture="amd64")
        with self.assertRaises(ValueError):
            validate_image_inspection(TRACKER, "2" * 40, wrong_arch)
        wrong_digest = dict(info, RepoDigests=[TRACKER[:-64] + "c" * 64])
        with self.assertRaises(ValueError):
            validate_image_inspection(TRACKER, "2" * 40, wrong_digest)
        wrong_source = {"Os": "linux", "Architecture": "arm64",
                        "Config": {"Labels": {"org.opencontainers.image.revision": "4" * 40}},
                        "RepoDigests": [TRACKER]}
        with self.assertRaises(ValueError):
            validate_image_inspection(TRACKER, "2" * 40, wrong_source)

    def test_private_profile_uses_fixed_paths_exact_apps_and_existing_volumes(self):
        value = self.profile()
        self.assertEqual(validate_profile(value), value)
        with self.assertRaises(ValueError):
            validate_profile(dict(value, apps={"tracker": value["apps"]["tracker"]}))
        with self.assertRaises(ValueError):
            bad = self.profile()
            bad["apps"]["tracker"]["compose_file"] = "/tmp/attacker.yaml"
            validate_profile(bad)

    def test_compose_config_is_two_apps_only_no_build_or_postgres_and_pinned(self):
        profile = self.profile()
        config = {"name": "job-hunt-tracker", "services": {
            "tracker-web": {"image": TRACKER, "volumes": []},
            "tracker-worker": {"image": TRACKER, "volumes": []},
        }, "volumes": {}}
        self.assertTrue(validate_compose_config(profile, "tracker", config, TRACKER))
        easy_config = {"name": "easy-apply-private", "services": {
            "app": {"image": EASY, "volumes": [
                {"type": "volume", "source": "state"}]},
        }, "volumes": {"state": {"name": "easy-apply-private_state"}}}
        self.assertTrue(validate_compose_config(profile, "easy_apply", easy_config, EASY))
        unsafe_easy = dict(easy_config, volumes={
            "state": {"name": "easy-apply-private_state_recreated"}})
        with self.assertRaises(ValueError):
            validate_compose_config(profile, "easy_apply", unsafe_easy, EASY)
        with self.assertRaises(ValueError):
            validate_compose_config(profile, "tracker", dict(config, services={
                **config["services"], "postgres": {"image": "postgres:16"}}),
                TRACKER)
        with self.assertRaises(ValueError):
            validate_compose_config(profile, "tracker", dict(config, services={
                "tracker-web": dict(config["services"]["tracker-web"], build="."),
                "tracker-worker": config["services"]["tracker-worker"]}), TRACKER)

    @staticmethod
    def profile():
        return {"version": 1,
                "tailscale_policy": {
                    "pi_ip": "100.64.1.2", "vm_ip": "100.64.1.3",
                    "policy_sha256": "a" * 64,
                    "allow_from_vm_ports": [18091, 18092],
                    "other_peers_denied": True,
                },
                "apps": {
            "tracker": {
                "project": "job-hunt-tracker",
                "compose_file": "/etc/mcp-tunnel-kit/job-apps/tracker.yaml",
                "compose_sha256": "4" * 64,
                "environment_file": "/etc/mcp-tunnel-kit/job-apps/tracker.env",
                    "image_environment": "JOB_HUNT_TRACKER_IMAGE",
                "services": ["tracker-web", "tracker-worker"], "volumes": {},
                "health": {"host": "127.0.0.1", "port": 3332,
                           "path": "/up", "method": "GET", "status": 200}},
            "easy_apply": {
                "project": "easy-apply-private",
                "compose_file": "/etc/mcp-tunnel-kit/job-apps/easy_apply.yaml",
                "compose_sha256": "5" * 64,
                "environment_file": "/etc/mcp-tunnel-kit/job-apps/easy_apply.env",
                    "image_environment": "EASY_APPLY_IMAGE",
                "services": ["app"],
                "volumes": {"state": "easy-apply-private_state"},
                "health": {"host": "127.0.0.1", "port": 8080,
                           "path": "/mcp", "method": "POST", "status": 401}},
        }}

    def test_check_can_preflight_exact_digests_without_mutating(self):
        result = validate_request(json.dumps({
            "operation": "check", "generation": GENERATION,
            "images": {"tracker": TRACKER, "easy_apply": EASY},
            "revisions": {"tracker": "2" * 40, "easy_apply": "3" * 40},
        }).encode())
        self.assertEqual(result["images"], {"tracker": TRACKER, "easy_apply": EASY})

    def test_rollback_resolves_only_from_verified_journal(self):
        previous = {"tracker": TRACKER, "easy_apply": EASY}
        current = {"tracker": TRACKER[:-64] + "c" * 64,
                   "easy_apply": EASY[:-64] + "d" * 64}
        journal = {"committed_generation": GENERATION, "committed_images": current,
                   "committed_verified": True, "previous_generation": "2" * 40,
                   "previous_images": previous, "pending_generation": "3" * 40,
                   "pending_images": previous,
                   "committed_revisions": {"tracker": "4" * 40, "easy_apply": "5" * 40},
                   "previous_revisions": {"tracker": "6" * 40, "easy_apply": "7" * 40},
                   "pending_revisions": {"tracker": "8" * 40, "easy_apply": "9" * 40}}
        self.assertEqual(select_rollback_images(journal, GENERATION), previous)
        self.assertEqual(select_rollback_images(journal, "3" * 40), current)

    def test_rollbacks_reject_unverified_or_stale_journal(self):
        current = {"tracker": TRACKER, "easy_apply": EASY}
        journal = {"committed_generation": GENERATION, "committed_images": current,
                   "committed_verified": False, "previous_generation": "2" * 40,
                   "previous_images": current, "pending_generation": None,
                   "pending_images": None,
                   "committed_revisions": {"tracker": "4" * 40, "easy_apply": "5" * 40},
                   "previous_revisions": {"tracker": "6" * 40, "easy_apply": "7" * 40},
                   "pending_revisions": None}
        with self.assertRaises(ValueError):
            select_rollback_images(journal, GENERATION)
        journal["committed_verified"] = True
        with self.assertRaises(ValueError):
            select_rollback_images(journal, "3" * 40)

    def test_stack_inventory_must_exactly_match_manifest_and_be_running(self):
        expected = {"project": "jht-private-apps",
                    "services": {"tracker": TRACKER, "easy-apply": EASY},
                    "volumes": ["tracker-state", "easy-apply-state"]}
        actual = {"project": "jht-private-apps",
                  "services": {
                      "tracker": {"image": TRACKER, "running": True},
                      "easy-apply": {"image": EASY, "running": True},
                  },
                  "volumes": [
                      {"name": "tracker-state", "exists": True,
                       "project_label": "jht-private-apps"},
                      {"name": "easy-apply-state", "exists": True,
                       "project_label": "jht-private-apps"},
                  ]}
        self.assertEqual(validate_stack_inventory(expected, actual), True)
        actual["volumes"].pop()
        with self.assertRaises(ValueError):
            validate_stack_inventory(expected, actual)

    def test_inventory_rejects_unexpected_services_images_or_missing_volumes(self):
        expected = {"project": "jht-private-apps",
                    "services": {"tracker": TRACKER, "easy-apply": EASY},
                    "volumes": ["tracker-state", "easy-apply-state"]}
        actual = {"project": "jht-private-apps",
                  "services": {
                      "tracker": {"image": TRACKER, "running": True},
                      "easy-apply": {"image": EASY, "running": True},
                      "postgres": {"image": "postgres:16", "running": True},
                  },
                  "volumes": [
                      {"name": "tracker-state", "exists": True,
                       "project_label": "jht-private-apps"},
                      {"name": "easy-apply-state", "exists": True,
                       "project_label": "jht-private-apps"},
                  ]}
        with self.assertRaises(ValueError):
            validate_stack_inventory(expected, actual)

    def test_rejects_unbounded_or_malformed_requests(self):
        bad = [
            b" " * 16385,
            b'{"operation":"apply","operation":"verify","generation":"' + GENERATION.encode() + b'"}',
            json.dumps({"operation": "apply", "generation": GENERATION,
                        "images": {"tracker": TRACKER, "easy_apply": "latest"},
                        "revisions": {"tracker": "2" * 40, "easy_apply": "3" * 40}}).encode(),
            json.dumps({"operation": "rollback", "generation": GENERATION,
                        "images": {"tracker": TRACKER, "easy_apply": EASY},
                        "revisions": {"tracker": "2" * 40, "easy_apply": "3" * 40}}).encode(),
            json.dumps({"operation": "verify", "generation": GENERATION,
                        "command": "docker volume rm production"}).encode(),
            json.dumps({"operation": "apply", "generation": "../etc/passwd",
                        "images": {"tracker": TRACKER, "easy_apply": EASY},
                        "revisions": {"tracker": "2" * 40, "easy_apply": "3" * 40}}).encode(),
        ]
        for value in bad:
            with self.subTest(value=value[:80]), self.assertRaises(ValueError):
                validate_request(value)


class TrackerAdoptionTest(unittest.TestCase):
    OLD_ID = "a" * 64
    NEW_ID = "b" * 64
    IMAGE_ID = "sha256:" + "c" * 64

    def values(self):
        data = {"source": "/data", "target": "/data", "rw": True}
        workspace = {"source": "/workspace", "target": "/workspace", "rw": True}
        storage = {"source": "/workspace/storage", "target": "/workspace/storage", "rw": True}
        secret = {"source": "/etc/job-tracker/auth", "target": "/run/secrets/auth", "rw": False}
        contract = {"legacy_id": self.OLD_ID, "legacy_image_id": "sha256:" + "d" * 64,
                    "legacy_mounts": [data, workspace, secret],
                    "managed_mounts": [data, storage, secret], "database_fingerprint": "e" * 64,
                    "schema_fingerprint": "f" * 64}
        return contract

    def backend(self, contract):
        case = self
        class Backend:
            events = []
            legacy_running = True
            candidate_running = False
            healthy = True
            reuse_workspace = False
            fail_stop_candidate = False
            fail_start_candidate_after_mutation = False

            def bindings_exist(self, paths):
                return True

            def inventory(self):
                return {"id": case.OLD_ID, "name": "jht-pi5-02-rails",
                        "image_id": contract["legacy_image_id"], "standalone": True,
                        "network_mode": "host", "mounts": contract["legacy_mounts"],
                        "running": self.legacy_running, "restart": "unless-stopped"}

            def preflight(self, image, revision):
                self.events.append("preflight")
                return {"Id": case.IMAGE_ID, "Os": "linux", "Architecture": "arm64",
                        "RepoDigests": [image], "Config": {"Labels": {
                            "org.opencontainers.image.revision": revision}}}

            def state(self, identity):
                return {"database_fingerprint": contract["database_fingerprint"],
                        "schema_fingerprint": contract["schema_fingerprint"],
                        "healthy": self.healthy or identity == case.OLD_ID}

            def stage(self, image, mounts, intent):
                self.events.append("stage")
                return {"id": case.NEW_ID, "name": "mcp-job-tracker-" + GENERATION,
                        "image_id": case.IMAGE_ID, "running": self.candidate_running,
                        "mounts": contract["legacy_mounts"] if self.reuse_workspace else mounts,
                        "restart": "no", "network_mode": "host"}

            def set_restart(self, identity, policy):
                self.events.append(("restart-policy", identity, policy))

            def stop(self, identity):
                self.events.append(("stop", identity))
                if identity == case.OLD_ID:
                    self.legacy_running = False
                elif self.fail_stop_candidate:
                    raise RuntimeError("stop failed")
                else:
                    self.candidate_running = False

            def start(self, identity):
                self.events.append(("start", identity))
                if identity == case.NEW_ID:
                    case.assertFalse(self.legacy_running)
                    self.candidate_running = True
                    if self.fail_start_candidate_after_mutation:
                        raise RuntimeError("lost acknowledgement")
                else:
                    case.assertFalse(self.candidate_running)
                    self.legacy_running = True

            def running(self, identity):
                return self.legacy_running if identity == case.OLD_ID else self.candidate_running

        return Backend()

    def test_two_app_preflight_refuses_easy_before_any_tracker_mutation(self):
        contract = self.values()
        tracker = self.backend(contract)
        class Easy:
            def preflight(self, image, revision):
                raise ValueError("rollback_unavailable")
        class Tailnet:
            def status(self):
                return {"BackendState": "Running", "Self": {"TailscaleIPs": ["100.64.1.2"]},
                        "Peer": {"vm": {"TailscaleIPs": ["100.64.1.3"]}}}
            def serve_status(self):
                return {}
        snapshots = []
        request = {"generation": GENERATION, "operation": "apply",
                   "images": {"tracker": TRACKER, "easy_apply": EASY},
                   "revisions": {"tracker": "2"*40, "easy_apply": "3"*40}}
        with self.assertRaisesRegex(ValueError, "rollback_unavailable"):
            operate_pi(request, RequestTest.profile(), {"contract": contract},
                       tracker, Easy(), Tailnet(), None, snapshots.append)
        self.assertEqual(snapshots, [])
        self.assertEqual(tracker.events, ["preflight"])
        self.assertTrue(tracker.legacy_running)

    def test_adopts_only_after_immutable_image_and_exact_state_proof(self):
        contract = self.values()
        backend = self.backend(contract)
        result = adopt_tracker(backend, contract, GENERATION, TRACKER, "2"*40,
                               lambda event: backend.events.append(event["phase"]))
        self.assertEqual(result["candidate_id"], self.NEW_ID)
        self.assertFalse(backend.legacy_running)
        self.assertTrue(backend.candidate_running)
        self.assertLess(backend.events.index("switch_pending"), backend.events.index(("stop", self.OLD_ID)))
        self.assertLess(backend.events.index(("stop", self.OLD_ID)), backend.events.index(("start", self.NEW_ID)))

    def test_failed_health_and_uncertain_start_stop_candidate_before_restore(self):
        for unknown_start in (False, True):
            with self.subTest(unknown_start=unknown_start):
                contract = self.values()
                backend = self.backend(contract)
                backend.healthy = False
                backend.fail_start_candidate_after_mutation = unknown_start
                with self.assertRaisesRegex(ValueError, "adoption_rolled_back"):
                    adopt_tracker(backend, contract, GENERATION, TRACKER, "2"*40, lambda event: None)
                self.assertTrue(backend.legacy_running)
                self.assertFalse(backend.candidate_running)
                self.assertLess(backend.events.index(("stop", self.NEW_ID)), backend.events.index(("start", self.OLD_ID)))

    def test_failed_candidate_stop_never_restarts_legacy(self):
        contract = self.values()
        backend = self.backend(contract)
        backend.healthy = False
        backend.fail_stop_candidate = True
        with self.assertRaisesRegex(ValueError, "adoption_recovery_required"):
            adopt_tracker(backend, contract, GENERATION, TRACKER, "2"*40, lambda event: None)
        self.assertFalse(backend.legacy_running)

    def test_workspace_overlay_fails_before_any_writer_is_stopped(self):
        contract = self.values()
        backend = self.backend(contract)
        backend.reuse_workspace = True
        with self.assertRaisesRegex(ValueError, "adoption_candidate_mismatch"):
            adopt_tracker(backend, contract, GENERATION, TRACKER, "2"*40, lambda event: None)
        self.assertTrue(backend.legacy_running)
        self.assertNotIn(("stop", self.OLD_ID), backend.events)


if __name__ == "__main__":
    unittest.main()


class ForcedPreflightOnlyTest(unittest.TestCase):
    def test_ssh_apply_refuses_before_opening_profile(self):
        from io import BytesIO, StringIO
        from unittest.mock import patch
        reply = StringIO()
        req = {"operation": "rollback", "generation": "a" * 40}
        with patch.object(lifecycle.os, "geteuid", return_value=0), \
                patch.object(lifecycle, "_secure_json") as files:
            result = lifecycle.main(BytesIO(json.dumps(req).encode()), reply)
        self.assertEqual(result, 1)
        self.assertEqual(json.loads(reply.getvalue()),
                         {"status": "blocked", "reason": "mutation_not_enabled"})
        files.assert_not_called()

    def test_managed_compose_uses_existing_runtime_state_contract(self):
        source = Path(__file__).resolve().parents[1] / "deploy/job-apps/easy_apply.yaml"
        config = source.read_text()
        self.assertIn("name: easy-apply-private_state\n    external: true", config)
        self.assertIn("network_mode: host", config)
        self.assertNotIn("ports:", config)
        self.assertEqual(config.count("create_host_path: false"), 3)
        self.assertEqual(config.count("read_only: true"), 3)

    def test_accepted_easy_recovery_does_not_create_volume_or_allow_another_writer(self):
        from unittest.mock import Mock, patch
        easy = lifecycle.EasyComposeBackend.__new__(lifecycle.EasyComposeBackend)
        easy.profile = {}
        easy.docker = Mock()
        image_id = "sha256:" + "a" * 64
        baseline = {"candidate_id": image_id, "volume_birth": "2026-11-28T00:00:00Z",
                    "mounts": {"/var/lib/easy-apply": ["volume", "easy-apply-private_state", True]}}
        easy.inventory = Mock(return_value=None)
        easy.volume_birth = Mock(return_value=baseline["volume_birth"])
        easy.plan = Mock()
        easy.image = Mock(return_value={"Id": image_id})
        easy.verify = Mock()
        easy.docker._docker.return_value = b""
        with patch.object(lifecycle, "_compose_apply") as compose:
            easy.recover(None, EASY, baseline)
            compose.assert_called_once_with(easy.profile, "easy_apply", EASY)
        easy.docker._docker.return_value = b"unrelated-writer"
        with patch.object(lifecycle, "_compose_apply") as compose:
            with self.assertRaisesRegex(ValueError, "resource_inventory_mismatch"):
                easy.recover(None, EASY, baseline)
            compose.assert_not_called()
