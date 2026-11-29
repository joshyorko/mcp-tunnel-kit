import json
import hashlib
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import kamal_model


def manifest():
    return {
        "version": 1,
        "images": {
            "cas": {
                "repository": "ghcr.io/joshyorko/codex-action-server",
                "digest": "sha256:" + "a" * 64,
                "revision": "a" * 40,
            },
            "executor": {
                "repository": "ghcr.io/usefulsoftwareco/executor-selfhost:2.0.0-beta.12",
                "digest": "sha256:" + "b" * 64,
            },
            "schema_proxy": {
                "repository": "ghcr.io/joshyorko/codex-action-server",
                "digest": "sha256:" + "c" * 64,
                "revision": "c" * 40,
            },
            "tunnel": {
                "repository": "ghcr.io/openai/tunnel-client:v0.0.15",
                "digest": "sha256:" + "d" * 64,
            },
        },
    }


def profile(*, identity=None, devsy=None):
    return {
        "host": "kamal-test-deploy",
        "network": {
            "name": "mcp-control-plane",
            "subnet": "172.30.86.0/24",
            "gateway": "172.30.86.1",
        },
        "ssh_user": "kdlocpanda",
        "ssh_key": "/runner/tmp/kamal_deploy_key",
        "ssh_known_hosts": "/runner/tmp/kamal_known_hosts",
        "ssh_config": "/runner/tmp/kamal_ssh_config",
        "state_dir": "/home/kdlocpanda/.local/share/codex-control-plane",
        "repo_dir": "/home/kdlocpanda/Projects/mcp-tunnel-kit",
        "cas_ssh_config_source": "/home/operator/.local/share/native-codex-ssh/ssh_config.native",
        "cas_ssh_known_hosts_source": "/home/operator/.local/share/native-codex-ssh/known_hosts.native",
        "cas_identity_source": identity,
        "devsy": devsy,
    }


def rendered(profile_value=None, manifest_value=None):
    return json.loads(
        kamal_model.render(profile_value or profile(), manifest_value or manifest())
    )


def test_memoryd_lifecycle_fixture_renderer_uses_disposable_volume_and_distinct_mounts():
    name = "memoryd-fixture-" + "a" * 32
    state = "/tmp/" + name
    target = profile()
    target.update(host=name, state_dir=state, ssh_key=state + "/key",
                  ssh_config=state + "/ssh_config", ssh_known_hosts=state + "/known_hosts")
    target["network"]["name"] = name
    fixture = {
        "backend_image": "ghcr.io/joshyorko/codex-memoryd@sha256:" + "f" * 64,
        "volume": name + "-candidate",
    }
    request = {"profile": target, "manifest": manifest(), "memoryd_lifecycle_fixture": fixture}
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "kamal_model.py")],
        input=json.dumps(request),
        text=True, capture_output=True, check=True,
    )
    accessories = json.loads(result.stdout)["accessories"]
    baseline = rendered()["accessories"]
    assert set(accessories) == {"executor", "memoryd", "memoryd-mcp"}
    assert all(accessory["host"] == name and accessory["service"].startswith(name + "-")
               for accessory in accessories.values())
    assert accessories["executor"]["image"] == baseline["executor"]["image"]
    assert accessories["executor"]["volumes"] == [name + "-executor:/app/data"]
    assert accessories["executor"]["network"] == name
    assert accessories["executor"]["port"] == "127.0.0.1:14312:4312"
    assert accessories["executor"]["env"]["clear"]["BETTER_AUTH_URL"] == "http://127.0.0.1:14312"
    assert json.loads(accessories["executor"]["env"]["clear"]["EXECUTOR_URL_ALLOW_HTTP_ORIGINS"]) == [
        "http://172.30.86.1:18090",
    ]
    backend = accessories["memoryd"]
    bridge = accessories["memoryd-mcp"]
    assert backend["image"] == fixture["backend_image"]
    assert fixture["volume"] + ":/data" in backend["volumes"]
    assert "codex-memoryd-data:/data" not in backend["volumes"]
    assert backend["env"]["clear"]["CODEX_MEMORYD_BIND"] == "127.0.0.1:18787"
    assert "127.0.0.1:18787/healthz" in backend["options"]["health-cmd"]
    assert bridge["env"]["clear"]["CODEX_MEMORYD_URL"] == "http://127.0.0.1:18787"
    assert bridge["env"]["clear"]["CODEX_MEMORYD_MCP_BIND"] == "172.30.86.1:18090"
    assert "172.30.86.1:18090/healthz" in bridge["options"]["health-cmd"]
    credential_paths = {path for key, path in bridge["env"]["clear"].items() if key.endswith("_TOKEN_FILE")}
    assert len(credential_paths) == 3
    assert all(any(mount.endswith(":" + path + ":ro") for mount in bridge["volumes"]) for path in credential_paths)
    approval_path = bridge["env"]["clear"]["CODEX_MEMORYD_MCP_APPROVAL_FILE"]
    assert approval_path == "/run/secrets/memoryd-approvals/approval.json"
    assert any(mount.endswith("/approvals:/run/secrets/memoryd-approvals:ro") for mount in bridge["volumes"])
    assert "CODEX_MEMORYD_MCP_WRITE_TOKEN_FILE" not in bridge["env"]["clear"]
    assert baseline["memoryd"]["volumes"] == ["codex-memoryd-data:/data"]
    assert len(baseline["memoryd-mcp"]["volumes"]) == 1
    for invalid in ({"volume": "codex-memoryd-data"}, {"backend_image": "ghcr.io/joshyorko/codex-memoryd:latest"}):
        with pytest.raises(ValueError, match="exact image"):
            kamal_model.render(target, manifest(), cas_retired=True,
                               memoryd_lifecycle_fixture={**fixture, **invalid})
    with pytest.raises(ValueError, match="isolated fixture"):
        kamal_model.render(target, manifest(), cas_retired=True,
                           memoryd_lifecycle_fixture=fixture, memoryd_writer=True)
    with pytest.raises(ValueError, match="isolated fixture"):
        kamal_model.render(profile(), manifest(), cas_retired=True, memoryd_lifecycle_fixture=fixture)

    prior = {
        "status": "captured",
        "backend_image": baseline["memoryd"]["image"],
        "adapter_image": baseline["memoryd-mcp"]["image"],
        "adapter_sha256": "e" * 64,
    }
    rollback_fixture = {"backend_image": prior["backend_image"], "volume": name + "-rollback"}
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "kamal_model.py")],
        input=json.dumps({**request, "memoryd_lifecycle_fixture": rollback_fixture,
                          "memoryd_recovery": prior}),
        text=True, capture_output=True, check=True,
    )
    rollback = json.loads(result.stdout)["accessories"]
    assert rollback["memoryd"]["image"] == prior["backend_image"]
    assert rollback["memoryd"]["volumes"] == [name + "-rollback:/data"]
    assert rollback["memoryd"]["env"]["clear"]["CODEX_MEMORYD_BIND"] == "127.0.0.1:18787"
    assert rollback["memoryd-mcp"]["env"]["clear"]["CODEX_MEMORYD_URL"] == "http://127.0.0.1:18787"
    assert rollback["executor"]["port"] == "127.0.0.1:14312:4312"
    assert rollback["memoryd-mcp"]["image"] == prior["adapter_image"]
    assert len(rollback["memoryd-mcp"]["volumes"]) == 1
    assert prior["adapter_sha256"] in rollback["memoryd-mcp"]["volumes"][0]
    assert not any("TOKEN_FILE" in key for key in rollback["memoryd-mcp"]["env"]["clear"])
    with pytest.raises(ValueError, match="stage volume"):
        kamal_model.render(target, manifest(), cas_retired=True, memoryd_recovery=prior,
                           memoryd_lifecycle_fixture={**rollback_fixture, "volume": fixture["volume"]})


def test_cutover_models_limit_accessories_and_keep_rollback_pins():
    baseline = rendered()["accessories"]
    prior = {
        "status": "captured",
        "backend_image": baseline["memoryd"]["image"],
        "adapter_image": baseline["memoryd-mcp"]["image"],
        "adapter_sha256": "a" * 64,
    }
    pins = {
        "prior": prior, "release_image": "ghcr.io/joshyorko/codex-memoryd@sha256:" + "b" * 64,
        "adapter_sha256": "c" * 64, "migration_id": "d" * 32,
    }
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "kamal_model.py")],
        input=json.dumps({"profile": profile(), "manifest": manifest(), "memoryd_cutover": pins}),
        text=True, capture_output=True, check=True,
    )
    outputs = json.loads(result.stdout)
    for phase in ("candidate", "rollback"):
        accessories = outputs[phase]["accessories"]
        assert set(accessories) == {"memoryd", "memoryd-mcp"}
        assert accessories["memoryd"]["volumes"] == [f"codex-memoryd-{pins['migration_id']}-{phase}:/data"]
        assert accessories["memoryd-mcp"]["env"] == baseline["memoryd-mcp"]["env"]
    assert outputs["candidate"]["accessories"]["memoryd"]["image"] == pins["release_image"]
    assert outputs["rollback"]["accessories"]["memoryd"]["image"] == prior["backend_image"]
    assert "/"+prior["adapter_sha256"]+"/" in outputs["rollback"]["accessories"]["memoryd-mcp"]["volumes"][0]
    with pytest.raises(ValueError, match="Invalid MemoryD cutover pins"):
        kamal_model.render_memoryd_cutover(profile(), manifest(), **{**pins, "release_image": "memoryd:latest"})


def test_accessory_model_keeps_private_control_plane_topology_and_order():
    config = rendered()

    assert config["service"] == "mcp-control-plane"
    assert 'proxy' not in config
    assert config['servers']['web']['proxy'] is False
    assert config['builder']['arch'] == 'amd64'
    assert config["registry"] == {
        "server": "localhost:5555",
        "username": "unused",
        "password": "unused",
    }
    assert list(config["accessories"]) == [
        "executor", "schema-proxy", "cas", "tunnel", "memoryd", "memoryd-mcp"
    ]
    assert [item["service"] for item in config["accessories"].values()] == [
        "mcp-control-plane-executor",
        "mcp-control-plane-schema-proxy",
        "mcp-control-plane-cas",
        "mcp-control-plane-tunnel",
        "mcp-control-plane-memoryd",
        "mcp-control-plane-memoryd-mcp",
    ]
    assert all(
        item["host"] == "kamal-test-deploy" for item in config["accessories"].values()
    )
    assert [item["network"] for item in config["accessories"].values()] == [
        "mcp-control-plane",
        "mcp-control-plane",
        "host",
        "mcp-control-plane",
        "host",
        "host",
    ]


def test_memoryd_accessories_are_pinned_private_and_resource_limited():
    accessories = rendered()["accessories"]
    memoryd = accessories["memoryd"]
    bridge = accessories["memoryd-mcp"]

    assert memoryd["image"] == (
        "ghcr.io/joshyorko/codex-memoryd@sha256:"
        "70465d5250f693d15408fe904d30e3035360d8a46ac6f1caea8c3660eac09996"
    )
    assert memoryd["network"] == "host"
    assert memoryd["options"]["read-only"] is True
    assert memoryd["options"]["tmpfs"] == "/tmp:rw,nosuid,nodev,size=32m,mode=1777"
    assert memoryd["options"]["memory"] == "256m"
    assert memoryd["options"]["cpus"] == "0.5"
    assert memoryd["env"]["clear"]["CODEX_MEMORYD_BIND"] == "127.0.0.1:8787"
    assert memoryd["volumes"] == ["codex-memoryd-data:/data"]
    assert "port" not in memoryd and "ports" not in memoryd

    assert bridge["image"].endswith("sha256:" + "a" * 64)
    assert bridge["network"] == "host"
    assert bridge["options"]["read-only"] is True
    assert bridge["options"]["tmpfs"] == "/tmp:rw,nosuid,nodev,size=32m,mode=1777"
    assert bridge["options"]["memory"] == "128m"
    assert bridge["options"]["cpus"] == "0.25"
    assert bridge["env"]["clear"]["CODEX_MEMORYD_URL"] == "http://127.0.0.1:8787"
    assert bridge["env"]["clear"]["CODEX_MEMORYD_MCP_BIND"] == "172.30.86.1:8090"
    bridge_sha = hashlib.sha256((ROOT / "scripts/codex_memoryd_mcp.py").read_bytes()).hexdigest()
    assert bridge["volumes"] == [
        f"/home/kdlocpanda/.local/share/codex-control-plane/memoryd-adapter/{bridge_sha}/codex_memoryd_mcp.py:"
        "/opt/tunnel-kit/codex_memoryd_mcp.py:ro"
    ]
    assert "port" not in bridge and "ports" not in bridge


def test_recovery_renders_the_captured_adapter_and_image_pins():
    captured={'status':'captured',
        'backend_image':'ghcr.io/joshyorko/codex-memoryd@sha256:'+'70465d5250f693d15408fe904d30e3035360d8a46ac6f1caea8c3660eac09996',
        'adapter_image':'ghcr.io/joshyorko/codex-action-server@sha256:'+'e'*64,
        'adapter_sha256':'f'*64}
    accessories=json.loads(kamal_model.render(profile(),manifest(),memoryd_recovery=captured))['accessories']
    assert accessories['memoryd']['image']==captured['backend_image']
    assert accessories['memoryd-mcp']['image']==captured['adapter_image']
    assert '/memoryd-adapter/'+'f'*64+'/codex_memoryd_mcp.py:' in accessories['memoryd-mcp']['volumes'][0]
    with pytest.raises(ValueError,match='MemoryD recovery'):
        kamal_model.render(profile(),manifest(),memoryd_recovery={**captured,'adapter_image':'untrusted:latest'})


def test_executor_origin_allowlist_adds_memoryd_only_for_opt_in_and_can_restore_prior_policy():
    config = rendered()
    executor = config["accessories"]["executor"]
    origins = json.loads(executor["env"]["clear"]["EXECUTOR_URL_ALLOW_HTTP_ORIGINS"])
    assert origins == [
        "http://172.30.86.1:8088",
        "http://172.30.86.1:8089",
        "http://172.30.86.1:8090",
    ]

    rollback = json.loads(kamal_model.render(profile(), manifest(), allow_memoryd_mcp=False))
    restored = json.loads(rollback["accessories"]["executor"]["env"]["clear"]["EXECUTOR_URL_ALLOW_HTTP_ORIGINS"])
    assert restored == ["http://172.30.86.1:8088", "http://172.30.86.1:8089"]


def test_executor_job_app_origins_are_opt_in_and_bound_to_fixed_private_gateway_ports():
    selected = {
        "tracker": "http://172.30.86.1:8091",
        "easy_apply": "http://172.30.86.1:8092",
    }
    config = json.loads(kamal_model.render(profile(), manifest(), job_app_origins=selected))
    origins = json.loads(config["accessories"]["executor"]["env"]["clear"]["EXECUTOR_URL_ALLOW_HTTP_ORIGINS"])
    assert origins == [
        "http://172.30.86.1:8088",
        "http://172.30.86.1:8089",
        "http://172.30.86.1:8090",
        "http://172.30.86.1:8091",
        "http://172.30.86.1:8092",
    ]


@pytest.mark.parametrize("origins", [
    {"tracker": "http://172.30.86.1:8091"},
    {"tracker": "http://172.30.86.1:8091", "easy_apply": "http://attacker.invalid:8092"},
    {"tracker": "http://172.30.86.2:8091", "easy_apply": "http://172.30.86.1:8092"},
    {"tracker": "https://172.30.86.1:8091", "easy_apply": "http://172.30.86.1:8092"},
])
def test_executor_rejects_unrecognized_or_noncanonical_job_app_origins(origins):
    with pytest.raises(ValueError, match="invalid_kamal_deploy_model"):
        kamal_model.render(profile(), manifest(), job_app_origins=origins)


def test_runner_ssh_uses_selected_key_without_agent_or_default_config():
    config = rendered()

    assert config["ssh"] == {
        "user": "kdlocpanda",
        "keys": ["/runner/tmp/kamal_deploy_key"],
        "keys_only": True,
        "forward_agent": False,
        "config": "/runner/tmp/kamal_ssh_config",
    }
    assert "/runner/tmp/kamal_known_hosts" not in json.dumps(config)


def test_none_logging_accessories_do_not_inherit_kamal_default_size_option():
    config = rendered()
    # An explicit global driver suppresses Kamal's implicit max-size option.
    assert config['logging'] == {'driver': 'json-file'}
    for name, accessory in config['accessories'].items():
        options = accessory['options']
        if name in ('schema-proxy', 'tunnel'):
            assert options['log-driver'] == 'none'
            assert 'log-opt' not in options
        else:
            assert options['log-opt'] == 'max-size=10m'


def test_executor_keeps_named_volume_loopback_port_and_network_alias():
    executor = rendered()["accessories"]["executor"]

    assert executor["image"].endswith("sha256:" + "b" * 64)
    assert executor["port"] == "127.0.0.1:4312:4312"
    assert "codex-control-plane_executor-data:/app/data" in executor["volumes"]
    assert executor["options"]["network-alias"] == "executor"
    assert executor["env"]["clear"]["EXECUTOR_DATA_DIR"] == "/app/data"


def test_schema_proxy_keeps_independent_image_and_tunnel_dns_alias():
    config = rendered()
    schema = config["accessories"]["schema-proxy"]
    tunnel = config["accessories"]["tunnel"]

    assert schema["image"].endswith("sha256:" + "c" * 64)
    assert schema["image"] != config["accessories"]["cas"]["image"]
    assert schema["options"]["network-alias"] == "executor-schema-proxy"
    assert (
        "executor-schema-proxy:4313"
        in (ROOT / "config/compose-tunnel.yaml").read_text()
    )
    assert "network-alias" not in tunnel.get("options", {})


def test_cas_only_image_override_does_not_repin_schema_proxy():
    images = manifest()
    images["images"]["cas"]["digest"] = "sha256:" + "e" * 64
    images["images"]["cas"]["revision"] = "e" * 40

    config = rendered(manifest_value=images)

    assert config["accessories"]["cas"]["image"].endswith("sha256:" + "e" * 64)
    assert config["accessories"]["schema-proxy"]["image"].endswith("sha256:" + "c" * 64)


def test_checked_in_manifest_is_valid_and_all_images_are_immutable():
    value = json.loads((ROOT / "config/deploy-images.json").read_text())

    refs = kamal_model.validate_manifest(value)

    assert set(refs) == {"cas", "executor", "schema_proxy", "tunnel"}
    assert all("@sha256:" in ref for ref in refs.values())


def test_cas_uses_host_network_pinned_ssh_and_never_mounts_local_socket():
    config = rendered()
    cas = config["accessories"]["cas"]
    volumes = cas["volumes"]

    assert cas["image"].endswith("sha256:" + "a" * 64)
    assert cas["env"]["clear"]["CODEX_ACTION_BRIDGE_GATEWAY"] == "172.30.86.1"
    assert (
        cas["env"]["clear"]["CODEX_ACTION_WORKER_AUTHORITY"]
        == "http://172.30.86.1:8089/worker-authorized"
    )
    assert "/run/codex-action-server/targets.json" in " ".join(volumes)
    assert "/run/codex-ssh/ssh_config" in " ".join(volumes)
    assert "/run/codex-ssh/known_hosts" in " ".join(volumes)
    assert not any("/run/native-codex" in item for item in volumes)
    assert cas["options"]["tmpfs"] == "/tmp:rw,exec,nosuid,nodev,size=256m,mode=1777"


def test_optional_cas_identity_mount_exists_only_when_profile_selects_it():
    without_identity = rendered()["accessories"]["cas"]["volumes"]
    with_identity = rendered(
        profile(identity="/home/operator/.local/share/native-codex-ssh/identity")
    )["accessories"]["cas"]["volumes"]

    assert not any(
        item.endswith(":/run/codex-ssh/identity:ro") for item in without_identity
    )
    assert (
        "/home/operator/.local/share/native-codex-ssh/identity:/run/codex-ssh/identity:ro"
        in with_identity
    )


def test_tunnel_uses_only_vm_secret_file_mounts_and_healthcheck():
    tunnel = rendered()["accessories"]["tunnel"]
    serialized = json.dumps(tunnel)
    secret_mounts = [item for item in tunnel["volumes"] if "/secrets/" in item]

    assert tunnel["image"].endswith("sha256:" + "d" * 64)
    assert (
        tunnel["cmd"]
        == "/opt/tunnel-kit/tunnel-start.sh /bin/sh /opt/tunnel-kit/tunnel-secrets.sh"
    )
    assert tunnel["options"]["entrypoint"] == "/bin/sh"
    assert tunnel["options"]["log-driver"] == "none"
    assert tunnel["options"]["health-cmd"].endswith("--require-control-plane-poll")
    assert len(secret_mounts) == 3 and all(
        item.endswith(":ro") for item in secret_mounts
    )
    assert "CONTROL_PLANE_API_KEY" not in serialized
    assert "EXECUTOR_PAT" not in serialized


def test_devsy_profile_matches_existing_read_only_mount_targets():
    value = profile(
        devsy={
            "config_source": "/home/kdlocpanda/.devsy/config.yaml",
            "context_dir": "/home/kdlocpanda/.devsy/contexts/default",
            "kubeconfig_source": "/home/kdlocpanda/.kube/config",
            "context": "default",
        }
    )
    cas = rendered(value)["accessories"]["cas"]

    assert cas["env"]["clear"]["DEVSY_HOME"] == "/tmp"
    assert "/home/kdlocpanda/.devsy/config.yaml:/tmp/config.yaml:ro" in cas["volumes"]
    assert (
        "/home/kdlocpanda/.devsy/contexts/default:/tmp/contexts/default:ro"
        in cas["volumes"]
    )
    assert (
        "/home/kdlocpanda/.kube/config:/home/kdlocpanda/.kube/config:ro"
        in cas["volumes"]
    )


@pytest.mark.parametrize(
    "target,mutation",
    [
        ("manifest", lambda value: value["images"]["cas"].update(digest="latest")),
        (
            "manifest",
            lambda value: value["images"]["cas"].update(revision="not-a-commit"),
        ),
        ("profile", lambda value: value["network"].update(gateway="0.0.0.0")),
    ],
)
def test_manifest_and_profile_reject_unpinned_values(target, mutation):
    value = manifest() if target == "manifest" else profile()
    mutation(value)

    with pytest.raises(ValueError):
        if target == "manifest":
            kamal_model.render(profile(), value)
        else:
            kamal_model.render(value, manifest())


def test_profile_rejects_relative_or_unsafe_mount_paths():
    value = profile()
    value["cas_identity_source"] = "relative/key"

    with pytest.raises(ValueError):
        kamal_model.render(value, manifest())


def test_cli_reads_json_request_and_writes_only_valid_config(tmp_path):
    request = tmp_path / "request.json"
    request.write_text(json.dumps({"profile": profile(), "manifest": manifest()}))

    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts/kamal_model.py")],
        input=request.read_text(),
        text=True,
        capture_output=True,
        check=True,
    )

    assert json.loads(result.stdout)["service"] == "mcp-control-plane"
    assert result.stderr == ""


def test_memoryd_writer_opt_in_only_mounts_fixed_secret_file_path():
    baseline = json.loads(kamal_model.render(profile(), manifest()))
    enabled = json.loads(kamal_model.render(profile(), manifest(), memoryd_writer=True))
    bridge = enabled['accessories']['memoryd-mcp']
    mount = profile()['state_dir'] + '/secrets/memoryd-mcp-write-token:/run/secrets/memoryd-mcp-write-token:ro'
    assert bridge['volumes'].pop() == mount
    assert bridge['env']['clear'].pop('CODEX_MEMORYD_MCP_WRITE_TOKEN_FILE') == '/run/secrets/memoryd-mcp-write-token'
    assert enabled == baseline


def test_job_loopback_origins_require_explicit_mode_and_exact_ports():
    selected = {"tracker": "http://127.0.0.1:8091", "easy_apply": "http://127.0.0.1:8092"}
    gateway = profile()["network"]["gateway"]
    with pytest.raises(ValueError):
        kamal_model.validate_job_app_origins(gateway, selected)
    assert kamal_model.validate_job_app_origins(
        gateway, selected, executor_loopback=True
    ) == list(selected.values())
    with pytest.raises(ValueError):
        kamal_model.validate_job_app_origins(
            gateway, {**selected, "easy_apply": f"http://{gateway}:8092"}, executor_loopback=True
        )
