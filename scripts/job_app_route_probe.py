"""Read-only check of the Pi job-app host through existing SSH trust.

No endpoint is exposed, no key is installed, and no authentication material
or remote output is emitted. This checks the existing transport, not whether
Executor can import or call either app.
"""
import json
import shlex
import subprocess

PI_CHECK = r"""
import ipaddress
import http.client
import json
import subprocess

def status(method, path, body=None, *, port=3332):
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=3)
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
    'easy_apply_running': False, 'easy_apply_host_network': False,
    'easy_apply_auth': False, 'easy_apply_loopback': False,
}
try:
    fmt = ('{{json .State.Running}} {{json .HostConfig.NetworkMode}}'
           '{{range .Config.Env}}{{if ge (len .) 19}}'
           '{{if eq (slice . 0 19) "ACTION_SERVER_PORT="}} {{json (slice . 19)}}'
           '{{end}}{{end}}{{end}}')
    probe = subprocess.run(['docker', 'container', 'inspect', 'easy-apply-private-app-1',
                            '--format=' + fmt],
                           capture_output=True, timeout=4, check=True)
    raw = probe.stdout.decode().strip().split(' ')
    if len(raw) not in (2, 3):
        raise ValueError()
    running, network_mode = (json.loads(field) for field in raw[:2])
    port_text = json.loads(raw[2]) if len(raw) == 3 else '8080'
    if port_text == '':
        port_text = '8080'
    if not isinstance(port_text, str) or not port_text.isascii() or not port_text.isdigit():
        raise ValueError()
    port = int(port_text)
    if not 1 <= port <= 65535:
        raise ValueError()
    out.update(easy_apply_running=running is True,
               easy_apply_host_network=network_mode == 'host')
    if out['easy_apply_running'] and out['easy_apply_host_network']:
        out['easy_apply_auth'] = status('POST', '/mcp', json.dumps({
            'jsonrpc': '2.0', 'id': 1, 'method': 'initialize', 'params': {
                'protocolVersion': '2025-03-26', 'capabilities': {},
                'clientInfo': {'name': 'job-app-route-check', 'version': '1'}
            }}), port=port) == 401
        listeners = subprocess.run(['ss', '-H', '-ltn'], capture_output=True,
                                   timeout=4, check=True).stdout.decode().splitlines()
        matching = []
        for line in listeners:
            fields = line.split()
            if len(fields) < 4:
                continue
            address = fields[3]
            host, sep, bound_port = address.rpartition(':')
            if sep and bound_port == str(port):
                host = host.strip('[]')
                matching.append(host)
        out['easy_apply_loopback'] = bool(matching) and all(
            ipaddress.ip_address(address).is_loopback for address in matching)
except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError):
    pass
print(json.dumps(out))
"""
FLAGS = {'tracker_health','tracker_mcp_auth','easy_apply_running',
         'easy_apply_host_network','easy_apply_auth','easy_apply_loopback'}


def check_source():
    argv = ['ssh', '-nT', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes',
            '-o', 'UpdateHostKeys=no', '-o', 'ForwardAgent=no', '-o', 'ClearAllForwardings=yes',
            '-o', 'PermitLocalCommand=no', '-o', 'ConnectTimeout=5', 'pi5-02',
            shlex.join(['python3', '-c', PI_CHECK])]
    try:
        result = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True,
                                timeout=22, check=False)
    except subprocess.TimeoutExpired:
        return {'diagnostic': 'blocked', 'ssh': 'timeout', 'ready': False,
                'prerequisites': None}
    except OSError:
        return {'diagnostic': 'blocked', 'ssh': 'unavailable', 'ready': False,
                'prerequisites': None}
    if result.returncode != 0:
        known = {
            b'Host key verification failed': 'no-pinned-host-trust',
            b'Could not resolve hostname': 'unresolved-peer',
            b'Permission denied': 'no-existing-authorization',
            b'Connection refused': 'unreachable-ssh-service',
        }
        return {'diagnostic': 'blocked',
                'ssh': next((value for key, value in known.items() if key in result.stderr),
                            'failed'),
                'ready': False, 'prerequisites': None}
    try:
        data = json.loads(result.stdout) if len(result.stdout) <= 1024 else None
    except (UnicodeError, ValueError):
        data = None
    if not isinstance(data, dict) or set(data) != FLAGS or any(type(x) is not bool for x in data.values()):
        return {'diagnostic': 'blocked', 'ssh': 'unexpected-response',
                'ready': False, 'prerequisites': None}
    ready = all(data.values())
    return {'diagnostic': 'completed', 'ssh': 'ready', 'ready': ready,
            'prerequisites': data, **data}
