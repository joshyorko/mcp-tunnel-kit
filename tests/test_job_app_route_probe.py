import contextlib
import http.client
import io
import json
from pathlib import Path
import subprocess
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import call, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from job_app_route_probe import PI_CHECK, check_source


class JobAppRouteProbeTest(unittest.TestCase):
    def run_pi_check(self, network_mode='host', port_setting=None,
                     listener='127.0.0.1:8123', easy_auth_status=401):
        fields = [json.dumps(True), json.dumps(network_mode)]
        if port_setting is not None:
            fields.append(json.dumps(port_setting))
        inspect = subprocess.CompletedProcess([], 0,
            ' '.join(fields).encode(), b'')
        sockets = subprocess.CompletedProcess([], 0,
            f'LISTEN 0 128 {listener} 0.0.0.0:*\n'.encode(), b'')
        with patch('subprocess.run', side_effect=[inspect, sockets]) as run, \
             patch('http.client.HTTPConnection') as connection, \
             contextlib.redirect_stdout(io.StringIO()) as output:
            connection.return_value.getresponse.side_effect = [
                SimpleNamespace(status=200), SimpleNamespace(status=401),
                SimpleNamespace(status=easy_auth_status)]
            exec(compile(PI_CHECK, '<pi-check>', 'exec'), {})
        return json.loads(output.getvalue()), run.call_args_list, connection.call_args_list

    def test_accepts_only_result_flags_without_leaking_metadata(self):
        flags = '{"tracker_health":true,"tracker_mcp_auth":true,"easy_apply_running":false,"easy_apply_host_network":false,"easy_apply_auth":false,"easy_apply_loopback":false}'
        with patch('job_app_route_probe.subprocess.run', return_value=subprocess.CompletedProcess(
                [], 0, flags.encode(), b'private')):
            self.assertEqual(check_source(), dict(diagnostic='completed', ssh='ready', ready=False,
                prerequisites=dict(tracker_health=True, tracker_mcp_auth=True,
                    easy_apply_running=False, easy_apply_host_network=False,
                    easy_apply_auth=False, easy_apply_loopback=False),
                tracker_health=True, tracker_mcp_auth=True, easy_apply_running=False,
                easy_apply_host_network=False, easy_apply_auth=False, easy_apply_loopback=False))

    def test_refuses_malformed_or_extra_output(self):
        with patch('job_app_route_probe.subprocess.run', return_value=subprocess.CompletedProcess(
                [], 0, b'{"secret":"never-output-this"}', b'')):
            self.assertEqual(check_source(), {'diagnostic': 'blocked',
                'ssh': 'unexpected-response', 'ready': False, 'prerequisites': None})

    def test_ssh_requires_existing_host_trust(self):
        with patch('job_app_route_probe.subprocess.run', return_value=subprocess.CompletedProcess(
                [], 255, b'', b'Host key verification failed.')) as ssh:
            self.assertEqual(check_source(), {'diagnostic': 'blocked', 'ssh': 'no-pinned-host-trust',
                                              'ready': False, 'prerequisites': None})
            args = ssh.call_args.args[0]
            self.assertIn('StrictHostKeyChecking=yes', args)
            self.assertIn('ForwardAgent=no', args)
            self.assertIn('BatchMode=yes', args)
            self.assertIn('pi5-02', args)

    def test_host_network_diagnostic_uses_configured_port_and_actual_listener(self):
        self.assertIn(".HostConfig.NetworkMode", PI_CHECK)
        self.assertIn("ACTION_SERVER_PORT=", PI_CHECK)
        self.assertIn("['ss', '-H', '-ltn']", PI_CHECK)
        self.assertNotIn(".NetworkSettings.Ports", PI_CHECK)

    def test_host_network_reads_configured_port_and_accepts_loopback_listener(self):
        result, calls, connections = self.run_pi_check(port_setting='8123')
        self.assertEqual(result, dict(tracker_health=True, tracker_mcp_auth=True,
            easy_apply_running=True, easy_apply_host_network=True,
            easy_apply_auth=True, easy_apply_loopback=True))
        self.assertEqual(calls[1].args[0], ['ss', '-H', '-ltn'])
        self.assertEqual(calls[1].kwargs['check'], True)
        self.assertIn('slice . 0 19', calls[0].args[0][-1])
        self.assertNotIn('json .Config.Env', calls[0].args[0][-1])
        self.assertEqual(connections, [
            call('127.0.0.1', 3332, timeout=3), call('127.0.0.1', 3332, timeout=3),
            call('127.0.0.1', 8123, timeout=3)])

    def test_easy_apply_is_not_ready_when_its_port_returns_success_without_auth(self):
        result, _, _ = self.run_pi_check(port_setting='8123', easy_auth_status=200)
        self.assertTrue(result['tracker_mcp_auth'])
        self.assertFalse(result['easy_apply_auth'])

    def test_default_port_and_quoted_non_host_network(self):
        result, _, connections = self.run_pi_check(listener='127.0.0.1:8080')
        self.assertTrue(result['easy_apply_loopback'])
        self.assertEqual(connections[-1], call('127.0.0.1', 8080, timeout=3))
        result, calls, connections = self.run_pi_check(network_mode='bridge')
        self.assertFalse(result['easy_apply_host_network'])
        self.assertEqual(len(connections), 2)
        self.assertEqual(len(calls), 1)

    def test_host_network_rejects_wildcard_listener(self):
        result, _, _ = self.run_pi_check(port_setting='8123',
                                      listener='0.0.0.0:8123')
        self.assertFalse(result['easy_apply_loopback'])

    def test_completed_unready_diagnostic_is_distinct_from_transport_failure(self):
        blocked = subprocess.CompletedProcess([], 255, b'', b'Could not resolve hostname')
        with patch('job_app_route_probe.subprocess.run', return_value=blocked):
            result = check_source()
        self.assertEqual(result['diagnostic'], 'blocked')
        self.assertIsNone(result['prerequisites'])
        self.assertFalse(result['ready'])
