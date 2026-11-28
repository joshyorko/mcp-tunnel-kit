"""Kamal can render and inspect an Executor deployment with CAS retired."""
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import kamal_model
import vm_deploy_host as vm


class RetiredCasTest(unittest.TestCase):
    def test_executor_snapshot_accepts_only_the_three_remaining_services(self):
        def row(name):
            return {"Name": name, "Id": name, "Image": "sha256:fixture",
                    "State": {"Status": "running", "StartedAt": "now",
                              "Health": {"Status": "healthy"}},
                    "HostConfig": {"RestartPolicy": {"Name": "unless-stopped"}}}
        group = {key: row(name) if key != "cas" else None
                 for key, name in vm.NAMES["kamal"].items()}
        with patch.object(vm, "inspect", return_value=("kamal", {"kamal": group}, ["tunnel"])), \
             patch.object(vm, "STATE", Path("/fixture")), patch.object(vm, "private"), patch.object(vm, "identity", return_value="identity"), \
             patch.object(vm, "run", return_value=b"fixture"):
            result = vm.snapshot(cas_retired=True)
            self.assertEqual(set(result["inventory"]), {"executor", "schema-proxy", "tunnel"})
            with self.assertRaisesRegex(ValueError, "Incomplete"):
                vm.snapshot()
            group["cas"] = row("cas")
            with self.assertRaisesRegex(ValueError, "CAS"):
                vm.snapshot(cas_retired=True)
            group["cas"] = None
            group["schema-proxy"]["State"]["Health"]["Status"] = "unhealthy"
            with self.assertRaisesRegex(ValueError, "health"):
                vm.snapshot(cas_retired=True)

    def test_executor_config_omits_cas_without_removing_shared_image_consumers(self):
        # Both inputs are validated by the existing model; the retired variant
        # must preserve the exact configuration for every unrelated service.
        state = str(Path.home() / ".local/share/codex-control-plane")
        profile = {
            "host": "kamal-test-deploy",
            "network": {"name": "mcp-control-plane", "subnet": "172.30.86.0/24",
                        "gateway": "172.30.86.1"},
            "ssh_user": "operator", "ssh_key": "/home/operator/identity",
            "ssh_known_hosts": "/home/operator/known_hosts", "ssh_config": "/home/operator/ssh_config",
            "state_dir": state, "repo_dir": "/home/operator/mcp-tunnel-kit",
            "cas_ssh_config_source": "/home/operator/native/ssh_config.native",
            "cas_ssh_known_hosts_source": "/home/operator/native/known_hosts.native",
            "cas_identity_source": None, "devsy": None,
        }
        manifest = json.loads((Path(__file__).resolve().parents[1] / "config/deploy-images.json").read_text())
        original = json.loads(kamal_model.render(profile, manifest))
        retired = json.loads(kamal_model.render(profile, manifest, cas_retired=True))
        del original["accessories"]["cas"]
        self.assertEqual(retired, original)


if __name__ == "__main__":
    unittest.main()
