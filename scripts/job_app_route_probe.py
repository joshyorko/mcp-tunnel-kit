"""Read-only check of the Pi job-app host through existing SSH trust.

No endpoint is exposed, no key is installed, and no authentication material
or remote output is emitted. This checks the existing transport, not whether
Executor can import or call either app.
"""
import json
import shlex
import subprocess

PI_CHECK = r"""
import http.client
import json
import subprocess

def status(method, path, body=None):
    conn = http.client.HTTPConnection('127.0.0.1', 3332, timeout=3)
    try:
        headers = {'Accept': 'application/json, text/event-stream'}
        if body is not None:
            headers['Content-Type'] = 'application/json'
        conn.request(method, path, body=body, headers=headers)
        return conn.getresponse().status
    except (OSError, http.client.HTTPException):
        return 0
    finally:
        conn.close()

out = {
    'tracker_health': status('GET', '/up') == 200,
    'tracker_mcp_auth': status('POST', '/mcp', json.dumps({
        'jsonrpc': '2.0', 'id': 1, 'method': 'initialize', 'params': {
            'protocolVersion': '2025-03-26', 'capabilities': {},
            'clientInfo': {'name': 'job-app-route-check', 'version': '1'}
        }})) == 401,
    'easy_apply_running': False, 'easy_apply_loopback': False,
}
try:
    probe = subprocess.run(['docker', 'container', 'inspect', 'easy-apply-private-app-1',
                            '--format={{json .State.Running}} {{json .NetworkSettings.Ports}}'],
                           capture_output=True, timeout=4, check=True)
    running, _, raw_ports = probe.stdout.decode().strip().partition(' ')
    ports = json.loads(raw_ports) or {}
    published = [binding['HostIp'] for rows in ports.values() for binding in (rows or [])]
    out.update(easy_apply_running=running == 'true',
               easy_apply_loopback=bool(published) and all(ip in ('127.0.0.1', '::1') for ip in published))
except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError):
    pass
print(json.dumps(out))
"""
FLAGS = {'tracker_health','tracker_mcp_auth','easy_apply_running','easy_apply_loopback'}


def check_source():
    argv = ['ssh', '-nT', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes',
            '-o', 'UpdateHostKeys=no', '-o', 'ForwardAgent=no', '-o', 'ClearAllForwardings=yes',
            '-o', 'PermitLocalCommand=no', '-o', 'ConnectTimeout=5', 'pi5-02',
            shlex.join(['python3', '-c', PI_CHECK])]
    try:
        result = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True,
                                timeout=22, check=False)
    except subprocess.TimeoutExpired:
        return {'ssh': 'timeout'}
    except OSError:
        return {'ssh': 'unavailable'}
    if result.returncode != 0:
        known = {
            b'Host key verification failed': 'no-pinned-host-trust',
            b'Could not resolve hostname': 'unresolved-peer',
            b'Permission denied': 'no-existing-authorization',
            b'Connection refused': 'unreachable-ssh-service',
        }
        return {'ssh': next((value for key, value in known.items() if key in result.stderr),
                            'failed')}
    try:
        data = json.loads(result.stdout) if len(result.stdout) <= 1024 else None
    except (UnicodeError, ValueError):
        data = None
    if not isinstance(data, dict) or set(data) != FLAGS or any(type(x) is not bool for x in data.values()):
        return {'ssh': 'unexpected-response'}
    return {'ssh': 'ready', **data}
