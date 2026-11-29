"""Render the checked-in, accessory-only Kamal 2.12 deployment model."""

import json
import hashlib
import re
import sys
from pathlib import Path, PurePosixPath
from instance_profile import coordination_directory

_REPOSITORIES = {
    "cas": "ghcr.io/joshyorko/codex-action-server",
    "executor": "ghcr.io/usefulsoftwareco/executor-selfhost:2.0.0-beta.12",
    "schema_proxy": "ghcr.io/joshyorko/codex-action-server",
    "tunnel": "ghcr.io/openai/tunnel-client:v0.0.15",
}
_CODEX_MEMORYD_IMAGE = (
    "ghcr.io/joshyorko/codex-memoryd@sha256:"
    "70465d5250f693d15408fe904d30e3035360d8a46ac6f1caea8c3660eac09996"
)
_JOB_APP_ORIGIN_PORTS = {"tracker": 8091, "easy_apply": 8092}


def _memoryd_adapter_digest():
    source = Path(__file__).resolve().parent / "codex_memoryd_mcp.py"
    return hashlib.sha256(source.read_bytes()).hexdigest()
_PROFILE_KEYS = {
    "host",
    "network",
    "ssh_user",
    "ssh_key",
    "ssh_known_hosts",
    "ssh_config",
    "state_dir",
    "repo_dir",
    "cas_ssh_config_source",
    "cas_ssh_known_hosts_source",
    "cas_identity_source",
    "devsy",
}


def _invalid():
    raise ValueError("invalid_kamal_deploy_model")


def _keys(value, expected):
    return isinstance(value, dict) and set(value) == set(expected)


def _path(value):
    if (
        not isinstance(value, str)
        or not value.startswith("/")
        or ":" in value
        or any(ord(char) < 32 for char in value)
    ):
        _invalid()
    path = PurePosixPath(value)
    if not path.is_absolute() or ".." in path.parts or str(path) != value:
        _invalid()
    return value


def validate_manifest(manifest):
    """Validate pinned public image metadata and return its canonical image refs."""
    if (
        not _keys(manifest, {"version", "images"})
        or type(manifest.get("version")) is not int
        or manifest["version"] != 1
    ):
        _invalid()
    images = manifest["images"]
    if not _keys(images, _REPOSITORIES):
        _invalid()
    references = {}
    for name, repository in _REPOSITORIES.items():
        image = images[name]
        fields = (
            {"repository", "digest", "revision"}
            if name in {"cas", "schema_proxy"}
            else {"repository", "digest"}
        )
        allowed = {repository}
        if name == "executor":
            allowed.add("ghcr.io/usefulsoftwareco/executor-selfhost:2.0.0-beta.79")
        if not _keys(image, fields) or image.get("repository") not in allowed:
            _invalid()
        digest = image.get("digest")
        if not isinstance(digest, str) or not re.fullmatch(
            r"sha256:[a-f0-9]{64}", digest
        ):
            _invalid()
        if name in {"cas", "schema_proxy"}:
            revision = image.get("revision")
            if not isinstance(revision, str) or not re.fullmatch(
                r"[a-f0-9]{40}", revision
            ):
                _invalid()
        references[name] = image["repository"] + "@" + digest
    return references


def _validate_profile(profile):
    if (not isinstance(profile, dict) or not _PROFILE_KEYS <= set(profile)
            or set(profile) - _PROFILE_KEYS - {"cas_coordination_policy_dir"}):
        _invalid()
    if "cas_coordination_policy_dir" in profile:
        coordination_directory(profile["cas_coordination_policy_dir"], profile)
    if not isinstance(profile.get("host"), str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", profile["host"]):
        _invalid()
    if not isinstance(profile.get("ssh_user"), str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}", profile["ssh_user"]):
        _invalid()
    network = profile.get("network")
    if not _keys(network, {"name", "subnet", "gateway"}) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,63}", str(network.get("name", ""))):
        _invalid()
    try:
        import ipaddress
        subnet = ipaddress.ip_network(network["subnet"], strict=True)
        gateway = ipaddress.ip_address(network["gateway"])
    except (ValueError, TypeError):
        _invalid()
    if subnet.version != 4 or gateway.version != 4 or gateway not in subnet or gateway in (subnet.network_address, subnet.broadcast_address):
        _invalid()
    for key in (
        "ssh_key",
        "ssh_known_hosts",
        "ssh_config",
        "state_dir",
        "repo_dir",
        "cas_ssh_config_source",
        "cas_ssh_known_hosts_source",
    ):
        _path(profile.get(key))
    identity = profile.get("cas_identity_source")
    if identity is not None:
        _path(identity)
    devsy = profile.get("devsy")
    if devsy is not None:
        allowed = {"config_source", "context_dir", "kubeconfig_source", "context"}
        if not _keys(devsy, allowed):
            _invalid()
        for key in ("config_source", "context_dir", "kubeconfig_source"):
            _path(devsy.get(key))
        if not isinstance(devsy.get("context"), str) or not re.fullmatch(
            r"[A-Za-z0-9_.-]{1,128}", devsy["context"]
        ):
            _invalid()
    return profile


def validate_job_app_origins(gateway, origins, *, executor_loopback=False):
    """Accept only the two app origins on the selected private transport.

    The renderer never accepts arbitrary destinations: the Pi-side route must
    already be provisioned separately, and these origins merely let Executor
    fetch the explicitly named private MCP services through that route.
    """
    if origins is None:
        if executor_loopback:
            _invalid()
        return []
    if not _keys(origins, set(_JOB_APP_ORIGIN_PORTS)):
        _invalid()
    host = "127.0.0.1" if executor_loopback else gateway
    expected = {name: f"http://{host}:{port}"
                for name, port in _JOB_APP_ORIGIN_PORTS.items()}
    if origins != expected:
        _invalid()
    return [expected[name] for name in _JOB_APP_ORIGIN_PORTS]


def _accessory(service, image, host, network, *, options=None, **values):
    result = {
        "service": service,
        "image": image,
        "host": host,
        "network": network,
        "options": {"restart": "unless-stopped", **(options or {})},
    }
    result.update(values)
    return result


def render_memoryd_cutover(profile, manifest, *, prior, release_image, adapter_sha256, migration_id):
    """Render paired MemoryD-only Kamal configs from reviewed migration pins."""
    if (
        not _keys(prior, {"status", "backend_image", "adapter_image", "adapter_sha256"})
        or not all(isinstance(value, str) for value in (migration_id, adapter_sha256, release_image))
        or not re.fullmatch(r"[a-f0-9]{32}", migration_id)
        or not re.fullmatch(r"[a-f0-9]{64}", adapter_sha256)
        or not re.fullmatch(r"ghcr\.io/joshyorko/codex-memoryd@sha256:[a-f0-9]{64}", release_image)
        or release_image == _CODEX_MEMORYD_IMAGE
    ):
        raise ValueError("Invalid MemoryD cutover pins")
    config = json.loads(render(profile, manifest, memoryd_recovery=prior))
    config["accessories"] = {
        name: config["accessories"][name] for name in ("memoryd", "memoryd-mcp")
    }
    backend = config["accessories"]["memoryd"]
    backend["volumes"] = [f"codex-memoryd-{migration_id}-rollback:/data"]
    rollback = json.dumps(config, indent=2) + "\n"
    backend["image"] = release_image
    backend["volumes"] = [f"codex-memoryd-{migration_id}-candidate:/data"]
    bridge = config["accessories"]["memoryd-mcp"]
    bridge["volumes"] = [
        f"{profile['state_dir']}/memoryd-adapter/{adapter_sha256}/codex_memoryd_mcp.py:"
        "/opt/tunnel-kit/codex_memoryd_mcp.py:ro"
    ]
    return json.dumps(config, indent=2) + "\n", rollback


def render(profile, manifest, *, allow_memoryd_mcp=True, memoryd_recovery=None,
           cas_retired=False, job_app_origins=None, memoryd_writer=False,
           job_app_executor_loopback=False, memoryd_lifecycle_fixture=None):
    """Return a Kamal config as JSON (valid YAML), with no secret contents."""
    profile = _validate_profile(profile)
    images = validate_manifest(manifest)
    host = profile["host"]
    state = profile["state_dir"]
    secret_dir = state + "/secrets"
    repo = profile["repo_dir"]
    network = profile["network"]["name"]
    gateway = profile["network"]["gateway"]
    job_origins = validate_job_app_origins(gateway, job_app_origins,
                                           executor_loopback=job_app_executor_loopback)
    memoryd_image=_CODEX_MEMORYD_IMAGE
    memoryd_adapter=_memoryd_adapter_digest()
    memoryd_adapter_image=images['cas']
    if memoryd_recovery is not None:
        if (not isinstance(memoryd_recovery,dict) or memoryd_recovery.get('status')!='captured'
                or memoryd_recovery.get('backend_image')!=_CODEX_MEMORYD_IMAGE
                or not isinstance(memoryd_recovery.get('adapter_image'),str)
                or not re.fullmatch(r'ghcr\.io/joshyorko/codex-action-server@sha256:[a-f0-9]{64}',memoryd_recovery['adapter_image'])
                or not isinstance(memoryd_recovery.get('adapter_sha256'),str)
                or not re.fullmatch(r'[a-f0-9]{64}',memoryd_recovery['adapter_sha256'])):
            raise ValueError('MemoryD recovery image or adapter pin is invalid')
        memoryd_image=memoryd_recovery['backend_image']
        memoryd_adapter=memoryd_recovery['adapter_sha256']
        memoryd_adapter_image=memoryd_recovery['adapter_image']

    if memoryd_lifecycle_fixture is not None:
        if (not _keys(memoryd_lifecycle_fixture, {"backend_image", "volume"})
                or not allow_memoryd_mcp or not cas_retired
                or memoryd_writer or job_origins
                or not re.fullmatch(r"memoryd-fixture-[a-f0-9]{32}", host)
                or state != f"/tmp/{host}" or network != host
                or any(not profile[key].startswith(state + "/")
                       for key in ("ssh_key", "ssh_config", "ssh_known_hosts"))
                or not images["executor"].startswith(_REPOSITORIES["executor"] + "@")):
            raise ValueError("MemoryD lifecycle requires an isolated fixture model")
        candidate = memoryd_lifecycle_fixture["backend_image"]
        volume = memoryd_lifecycle_fixture["volume"]
        rollback = candidate == _CODEX_MEMORYD_IMAGE
        stage = "rollback" if rollback else "candidate"
        if (not isinstance(candidate, str)
                or not re.fullmatch(r"ghcr\.io/joshyorko/codex-memoryd@sha256:[a-f0-9]{64}", candidate)
                or volume != f"{host}-{stage}" or rollback != (memoryd_recovery is not None)):
            raise ValueError("MemoryD fixture requires an exact image, stage volume and rollback pin")
        memoryd_image = candidate

    executor_host_port, daemon_port, bridge_port = (
        (14312, 18787, 18090) if memoryd_lifecycle_fixture is not None else (4312, 8787, 8090)
    )
    executor = _accessory(
        "mcp-control-plane-executor",
        images["executor"],
        host,
        network,
        options={
            "user": "1000:1000",
            "network-alias": "executor",
            "log-opt": "max-size=10m",
            "health-cmd": "executor-host health",
            "health-interval": "10s",
            "health-timeout": "5s",
            "health-start-period": "30s",
            "health-retries": 12,
        },
        port=f"127.0.0.1:{executor_host_port}:4312",
        env={
            "clear": {
                "DO_NOT_TRACK": "1",
                "EXECUTOR_DISABLE_ANALYTICS": "1",
                "HOST": "0.0.0.0",
                "PORT": "4312",
                "BETTER_AUTH_URL": f"http://127.0.0.1:{executor_host_port}",
                "EXECUTOR_DATA_DIR": "/app/data",
                "EXECUTOR_APPS_ALLOW_PRIVATE_FETCH": "true",
                "EXECUTOR_URL_ALLOW_HTTP_ORIGINS": json.dumps(
                    [f"http://{gateway}:8088", f"http://{gateway}:8089"]
                    + ([f"http://{gateway}:8090"] if allow_memoryd_mcp else [])
                    + job_origins,
                    # App origins are exact, fixed ports on the existing VM
                    # bridge. A separate provisioner owns their private routes.
                    # No public or arbitrary HTTP origin can be injected.
                    separators=(",", ":"),
                ),
            }
        },
        volumes=["codex-control-plane_executor-data:/app/data"],
    )

    schema_proxy = _accessory(
        "mcp-control-plane-schema-proxy",
        images["schema_proxy"],
        host,
        network,
        options={
            "entrypoint": "python3",
            "user": "1000:1000",
            "network-alias": "executor-schema-proxy",
            "read-only": True,
            "cap-drop": ["ALL"],
            "security-opt": "no-new-privileges:true",
            "log-driver": "none",
            "health-cmd": "python3 -c \"import urllib.request; urllib.request.urlopen('http://127.0.0.1:4313/healthz', timeout=2).read()\"",
            "health-interval": "10s",
            "health-timeout": "3s",
            "health-retries": 3,
        },
        cmd="/opt/tunnel-kit/executor_schema_proxy.py",
        volumes=[
            f"{repo}/scripts/executor_schema_proxy.py:/opt/tunnel-kit/executor_schema_proxy.py:ro"
        ],
    )

    cas_volumes = [
        f"{state}/cas-targets.json:/run/codex-action-server/targets.json:ro",
        f"{state}/cas:/var/lib/codex-action-server",
        f"{state}/cas/runtime:/var/lib/codex-action-server/runtime",
        f"{state}/cas/receipts:/var/lib/codex-action-server/receipts",
        f"{profile['cas_ssh_config_source']}:/run/codex-ssh/ssh_config:ro",
        f"{profile['cas_ssh_known_hosts_source']}:/run/codex-ssh/known_hosts:ro",
    ]
    if profile["cas_identity_source"] is not None:
        cas_volumes.append(
            f"{profile['cas_identity_source']}:/run/codex-ssh/identity:ro"
        )

    devsy = profile["devsy"]
    devsy_home = "/run/operator-devsy"
    if devsy is not None:
        devsy_home = "/tmp"
        cas_volumes.extend(
            [
                f"{devsy['config_source']}:{devsy_home}/config.yaml:ro",
                f"{devsy['context_dir']}:{devsy_home}/contexts/{devsy['context']}:ro",
                f"{devsy['kubeconfig_source']}:{devsy['kubeconfig_source']}:ro",
            ]
        )

    cas = _accessory(
        "mcp-control-plane-cas",
        images["cas"],
        host,
        "host",
        options={
            "user": "1000:1000",
            "read-only": True,
            "log-opt": "max-size=10m",
            "cap-drop": ["ALL"],
            "security-opt": "no-new-privileges:true",
            "tmpfs": "/tmp:rw,exec,nosuid,nodev,size=256m,mode=1777",
            "health-cmd": "python3 /opt/codex-action-server/scripts/container_health.py",
            "health-interval": "10s",
            "health-timeout": "20s",
            "health-start-period": "90s",
            "health-retries": 18,
        },
        env={
            "clear": {
                "CODEX_ACTION_BRIDGE_GATEWAY": gateway,
                "CODEX_ACTION_PORT": "8088",
                "CODEX_ACTION_TARGETS": "/run/codex-action-server/targets.json",
                "CODEX_ACTION_DYNAMIC_TARGETS": "/var/lib/codex-action-server/dynamic-targets.json",
                "CODEX_ACTION_WORKER_AUTHORITY": f"http://{gateway}:8089/worker-authorized",
                "CODEX_ACTION_DATA": "/var/lib/codex-action-server/runtime",
                "CODEX_ACTION_RECEIPTS": "/var/lib/codex-action-server/receipts",
                "ACTIONS_HOME": "/var/lib/codex-action-server/actions",
                "DEVSY_HOME": devsy_home,
            }
        },
        volumes=cas_volumes,
    )
    if "cas_coordination_policy_dir" in profile:
        cas["volumes"].append(profile["cas_coordination_policy_dir"] + ":/run/cas-coordination:ro")
        cas["env"]["clear"]["CODEX_ACTION_COORDINATION_POLICY"] = "/run/cas-coordination/policy.json"

    tunnel = _accessory(
        "mcp-control-plane-tunnel",
        images["tunnel"],
        host,
        network,
        options={
            "entrypoint": "/bin/sh",
            "log-driver": "none",
            "health-cmd": "/usr/bin/tunnel-client health --url http://127.0.0.1:8080 --require-control-plane-poll",
            "health-interval": "10s",
            "health-timeout": "10s",
            "health-start-period": "15s",
            "health-retries": 9,
        },
        cmd="/opt/tunnel-kit/tunnel-start.sh /bin/sh /opt/tunnel-kit/tunnel-secrets.sh",
        volumes=[
            f"{repo}/config/compose-tunnel.yaml:/etc/tunnel-client/config.yaml:ro",
            f"{repo}/scripts/tunnel-start.sh:/opt/tunnel-kit/tunnel-start.sh:ro",
            f"{repo}/scripts/tunnel-secrets.sh:/opt/tunnel-kit/tunnel-secrets.sh:ro",
            f"{secret_dir}/control-plane-api-key:/run/secrets/control-plane-api-key:ro",
            f"{secret_dir}/control-plane-tunnel-id:/run/secrets/control-plane-tunnel-id:ro",
            f"{secret_dir}/executor-auth-header:/run/secrets/executor-auth-header:ro",
        ],
    )

    memoryd = _accessory(
        "mcp-control-plane-memoryd",
        memoryd_image,
        host,
        "host",
        options={
            "user": "10001:10001",
            "read-only": True,
            "tmpfs": "/tmp:rw,nosuid,nodev,size=32m,mode=1777",
            "memory": "256m",
            "cpus": "0.5",
            "log-opt": "max-size=10m",
            "health-cmd": f"curl -fsS http://127.0.0.1:{daemon_port}/healthz || exit 1",
            "health-interval": "10s",
            "health-timeout": "3s",
            "health-start-period": "15s",
            "health-retries": 6,
        },
        env={
            "clear": {
                "CODEX_MEMORYD_DB": "/data/memory.db",
                "CODEX_MEMORYD_BIND": f"127.0.0.1:{daemon_port}",
                "CODEX_MEMORYD_LOG": "info",
            }
        },
        volumes=["codex-memoryd-data:/data"],
    )

    memoryd_mcp = _accessory(
        "mcp-control-plane-memoryd-mcp",
        memoryd_adapter_image,
        host,
        "host",
        options={
            "entrypoint": "python3",
            "user": "1000:1000",
            "read-only": True,
            "cap-drop": ["ALL"],
            "security-opt": "no-new-privileges:true",
            "tmpfs": "/tmp:rw,nosuid,nodev,size=32m,mode=1777",
            "memory": "128m",
            "cpus": "0.25",
            "log-opt": "max-size=10m",
            "health-cmd": (
                "python3 -c \"import urllib.request; opener=urllib.request.build_opener("
                "urllib.request.ProxyHandler({})); opener.open('http://"
                + gateway
                + f":{bridge_port}/healthz',timeout=2).read()\""
            ),
            "health-interval": "10s",
            "health-timeout": "3s",
            "health-start-period": "15s",
            "health-retries": 6,
        },
        cmd="/opt/tunnel-kit/codex_memoryd_mcp.py",
        env={
            "clear": {
                "CODEX_MEMORYD_URL": f"http://127.0.0.1:{daemon_port}",
                "CODEX_MEMORYD_MCP_BIND": f"{gateway}:{bridge_port}",
            }
        },
        volumes=[
            f"{state}/memoryd-adapter/{memoryd_adapter}/codex_memoryd_mcp.py:"
            "/opt/tunnel-kit/codex_memoryd_mcp.py:ro"
        ],
    )

    if memoryd_writer:
        token_file = '/run/secrets/memoryd-mcp-write-token'
        memoryd_mcp['env']['clear']['CODEX_MEMORYD_MCP_WRITE_TOKEN_FILE'] = token_file
        memoryd_mcp['volumes'].append(f'{secret_dir}/memoryd-mcp-write-token:{token_file}:ro')

    if memoryd_lifecycle_fixture is not None:
        memoryd["volumes"] = [f"{volume}:/data"]
    if memoryd_lifecycle_fixture is not None and not rollback:
        memoryd["cmd"] = "--config /run/secrets/memoryd-fixture.toml serve"
        memoryd["volumes"].append(f"{secret_dir}/memoryd-fixture/daemon.toml:/run/secrets/memoryd-fixture.toml:ro")
        for key, filename in (
            ("CODEX_MEMORYD_MCP_LIFECYCLE_TOKEN_FILE", "mcp-lifecycle"),
            ("CODEX_MEMORYD_MCP_APPLY_TOKEN_FILE", "mcp-apply"),
            ("CODEX_MEMORYD_MCP_DAEMON_LIFECYCLE_TOKEN_FILE", "daemon-lifecycle"),
        ):
            path = f"/run/secrets/memoryd-{filename}"
            memoryd_mcp["env"]["clear"][key] = path
            memoryd_mcp["volumes"].append(f"{secret_dir}/memoryd-fixture/{filename}:{path}:ro")
        approvals = "/run/secrets/memoryd-approvals"
        memoryd_mcp["env"]["clear"]["CODEX_MEMORYD_MCP_APPROVAL_FILE"] = f"{approvals}/approval.json"
        memoryd_mcp["volumes"].append(f"{secret_dir}/memoryd-fixture/approvals:{approvals}:ro")

    config = {
        "service": "mcp-control-plane",
        "image": images["cas"],
        "builder": {"arch": "amd64"},
        # Suppress Kamal's implicit max-size for driver=none accessories.
        # Executor/CAS retain bounded json-file logs through their own options.
        "logging": {"driver": "json-file"},
        "servers": {"web": {"hosts": [host], "proxy": False}},
        # Kamal 2.12 matches local registries with /^localhost[:$]/, so a port
        # is required. Accessory prepare skips login; no registry is started.
        "registry": {
            "server": "localhost:5555",
            "username": "unused",
            "password": "unused",
        },
        "ssh": {
            "user": profile["ssh_user"],
            "keys": [profile["ssh_key"]],
            "keys_only": True,
            "forward_agent": False,
            "config": profile["ssh_config"],
        },
        # Preserve dependency order for the workflow that boots accessories individually.
        "accessories": {
            "executor": executor,
            "schema-proxy": schema_proxy,
            "cas": cas,
            "tunnel": tunnel,
            "memoryd": memoryd,
            "memoryd-mcp": memoryd_mcp,
        },
    }
    if cas_retired:
        del config["accessories"]["cas"]
    if memoryd_lifecycle_fixture is not None:
        config["service"] = host
        config["image"] = images["executor"]
        config["accessories"] = {"executor": executor, "memoryd": memoryd, "memoryd-mcp": memoryd_mcp}
        for name, accessory in config["accessories"].items():
            accessory["service"] = f"{host}-{name}"
        executor["volumes"] = [f"{host}-executor:/app/data"]
        executor["env"]["clear"]["EXECUTOR_URL_ALLOW_HTTP_ORIGINS"] = json.dumps([f"http://{gateway}:{bridge_port}"])
    return json.dumps(config, indent=2) + "\n"


def main():
    try:
        request = json.load(sys.stdin)
        fixture_keys = {"profile", "manifest", "memoryd_lifecycle_fixture"}
        if _keys(request, {"profile", "manifest", "memoryd_cutover"}):
            pins = request["memoryd_cutover"]
            if not _keys(pins, {"prior", "release_image", "adapter_sha256", "migration_id"}):
                _invalid()
            candidate, rollback = render_memoryd_cutover(request["profile"], request["manifest"], **pins)
            json.dump({"candidate": json.loads(candidate), "rollback": json.loads(rollback)}, sys.stdout)
        elif _keys(request, fixture_keys) or _keys(request, fixture_keys | {"memoryd_recovery"}):
            if request["memoryd_lifecycle_fixture"] is None:
                _invalid()
            sys.stdout.write(render(
                request["profile"], request["manifest"],
                cas_retired=True, memoryd_lifecycle_fixture=request["memoryd_lifecycle_fixture"],
                memoryd_recovery=request.get("memoryd_recovery"),
            ))
        elif _keys(request, {"profile", "manifest"}):
            sys.stdout.write(render(request["profile"], request["manifest"]))
        else:
            _invalid()
        return 0
    except (OSError, TypeError, ValueError):
        print("invalid_kamal_deploy_model", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
