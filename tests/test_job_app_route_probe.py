from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from job_app_route_probe import check_source


class JobAppRouteProbeTest(unittest.TestCase):
    def test_accepts_only_result_flags_without_leaking_metadata(self):
        with patch('job_app_route_probe.subprocess.run', return_value=subprocess.CompletedProcess(
                [], 0, b'{"tracker_health":true,"tracker_mcp_auth":true,"easy_apply_running":false,"easy_apply_loopback":false}', b'private')):
            self.assertEqual(check_source(), dict(ssh='ready', tracker_health=True,
                                                  tracker_mcp_auth=True, easy_apply_running=False,
                                                  easy_apply_loopback=False))

    def test_refuses_malformed_or_extra_output(self):
        with patch('job_app_route_probe.subprocess.run', return_value=subprocess.CompletedProcess(
                [], 0, b'{"secret":"never-output-this"}', b'')):
            self.assertEqual(check_source(), {'ssh': 'unexpected-response'})

    def test_ssh_requires_existing_host_trust(self):
        with patch('job_app_route_probe.subprocess.run', return_value=subprocess.CompletedProcess(
                [], 255, b'', b'Host key verification failed.')) as ssh:
            self.assertEqual(check_source(), {'ssh': 'no-pinned-host-trust'})
            args = ssh.call_args.args[0]
            self.assertIn('StrictHostKeyChecking=yes', args)
            self.assertIn('ForwardAgent=no', args)
            self.assertIn('BatchMode=yes', args)
            self.assertIn('pi5-02', args)
