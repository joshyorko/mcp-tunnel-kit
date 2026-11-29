"""Validate the two VM bridge units against the topology and tool contract."""
import ipaddress
import os
from pathlib import Path, PurePosixPath
import re
import stat

from job_app_executor import APP_CONTRACTS

VM_UNIT = {"tracker": "mcp-job-tracker.service", "easy_apply": "mcp-job-easy-apply.service"}
PI_PORT = {"tracker": 18091, "easy_apply": 18092}
PI_PATH = {"tracker": "/mcp/private-read", "easy_apply": "/mcp"}
DOCKER_NETWORKS = tuple(ipaddress.ip_network(cidr) for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


MACHINE_CREDS = {app: f"{app}-upstream-token" for app in VM_UNIT}


def missing_machine_credentials(root):
    """Check the existing owner-only bridge store without opening credential files."""
    root = Path(root)
    owner = os.getuid()
    try:
        info = root.lstat()
    except FileNotFoundError:
        return list(MACHINE_CREDS)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != owner or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError("Job bridge credential directory is unsafe")
    missing = []
    for app, name in MACHINE_CREDS.items():
        try:
            info = (root / name).lstat()
        except FileNotFoundError:
            missing.append(app)
            continue
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
                or not 32 <= info.st_size <= 16384):
            raise ValueError("Job bridge credential file is unsafe")
    return missing


def _path(value):
    if not isinstance(value, str) or not re.fullmatch(r"/[a-zA-Z0-9_./-]+", value):
        raise ValueError("Invalid bridge file path")
    path = PurePosixPath(value)
    if str(path) != value or not path.is_absolute() or ".." in path.parts:
        raise ValueError("Invalid bridge file path")
    return value


SOCKET_BRIDGE_NAME = "mcp-control-plane-job-socket-bridge"


def socket_bridge_command(executor_id, image_id, source, identity, *, uid, gid):
    """Join only the pinned Executor container's namespace without publishing ports."""
    if (not re.fullmatch(r"[0-9a-f]{64}", executor_id)
            or not re.fullmatch(r"sha256:[0-9a-f]{64}", image_id)
            or type(uid) is not int or not 0 < uid < 2**32 - 1
            or type(gid) is not int or not 0 < gid < 2**32 - 1):
        raise ValueError("Invalid isolated bridge runtime identity")
    return [
        "docker", "run", "--detach", "--pull", "never", "--name", SOCKET_BRIDGE_NAME,
        "--network", f"container:{executor_id}", "--read-only", "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges", "--user", f"{uid}:{gid}",
        "--pids-limit", "64", "--memory", "256m",
        "--mount", f"type=bind,src={_path(source)},dst=/opt/job-peer,readonly",
        "--mount", f"type=bind,src={_path(identity)},dst=/run/job-peer,readonly",
        "--entrypoint", "/usr/local/bin/python3", image_id,
        "-B", "/opt/job-peer/job_app_ssh_bridge.py",
    ]


def plan(value, *, gateway, subnet):
    if (not isinstance(value, dict) or set(value) != {"version", "pi_tailnet_ip", "apps"}
            or type(value["version"]) is not int or value["version"] != 1
            or not isinstance(value["apps"], dict) or set(value["apps"]) != set(VM_UNIT)):
        raise ValueError("Invalid job bridge profile")
    pi = ipaddress.IPv4Address(value["pi_tailnet_ip"])
    net = ipaddress.IPv4Network(subnet)
    vm_gateway = ipaddress.IPv4Address(gateway)
    if (str(pi) != value["pi_tailnet_ip"] or pi not in ipaddress.ip_network("100.64.0.0/10")
            or net.prefixlen != 24 or not any(net.subnet_of(private) for private in DOCKER_NETWORKS)
            or vm_gateway != net.network_address + 1):
        raise ValueError("Job bridge requires a pinned Pi tailnet IP and managed private VM gateway")
    out = {}
    for name, unit in VM_UNIT.items():
        app = value["apps"][name]
        if not isinstance(app, dict) or set(app) != {"config", "unit"} or app["unit"] != unit:
            raise ValueError("Unexpected job bridge unit")
        port = APP_CONTRACTS[name]["port"]
        out[name] = {"unit": unit, "config": _path(app["config"]), "port": port,
                     "origin": f"http://{vm_gateway}:{port}", "gateway": str(vm_gateway),
                     "subnet": str(net), "endpoint": f"http://{pi}:{PI_PORT[name]}{PI_PATH[name]}",
                     "tools": tuple(APP_CONTRACTS[name]["readonly_tools"])}
    if len({entry["config"] for entry in out.values()}) != len(out):
        raise ValueError("Job bridge configurations must be separate")
    return out


def verify_bridges(plans, configs):
    if not isinstance(configs, dict) or set(configs) != set(plans):
        raise ValueError("Both app-specific bridge configurations are required")
    inputs = set()
    for app, item in plans.items():
        source = configs[app]
        if (not isinstance(source, dict)
                or set(source) != {"subnet", "gateway", "port", "endpoint", "read_tools",
                                   "inbound_token_file", "upstream_token_file"}
                or any(source[key] != item[key] for key in ("subnet", "gateway", "port", "endpoint"))
                or not isinstance(source["read_tools"], list)
                or not all(isinstance(tool, str) for tool in source["read_tools"])
                or sorted(source["read_tools"]) != sorted(item["tools"])):
            raise ValueError("Bridge config does not match reviewed app topology and scope")
        for key in ("inbound_token_file", "upstream_token_file"):
            name = _path(source[key])
            if name in inputs:
                raise ValueError("Bridge credentials must be separate")
            inputs.add(name)
    return True


def render_units(plans, template, *, python, release_script):
    """Render the two fixed user units using reviewed absolute private paths."""
    if set(plans) != set(VM_UNIT):
        raise ValueError("Unexpected job bridge unit inventory")
    release_script = _path(release_script)
    python = _path(python)
    rendered = {}
    for app, unit in VM_UNIT.items():
        if plans[app]["unit"] != unit:
            raise ValueError("Unexpected job bridge unit")
        config = _path(plans[app]["config"])
        substitutions = {
            "@APP@": app,
            "@APP_DIR@": str(PurePosixPath(release_script).parent),
            "@PYTHON@": python,
            "@RELEASE_SCRIPT@": release_script,
            "@APP_CONFIG@": config,
        }
        contents = template
        for key, value in substitutions.items():
            if key not in contents:
                raise ValueError("Incomplete job bridge unit template")
            contents = contents.replace(key, value)
        rendered[unit] = contents
    return rendered


def runtime_action(phase, generation, *, attempt, plans, inspect_units, start, stop, read_record, write_record):
    """Reconcile only two approved units, keeping a durable pre-change journal."""
    if not isinstance(generation, str) or not re.fullmatch(r"[0-9a-f]{40}", generation):
        raise ValueError("Invalid VM job app generation")
    if not isinstance(attempt, str) or not re.fullmatch(r"[1-9][0-9]*:[1-9][0-9]*", attempt):
        raise ValueError("Invalid VM job app workflow attempt")
    units = tuple(row["unit"] for row in plans.values())
    if len(units) != 2 or set(units) != set(VM_UNIT.values()):
        raise ValueError("VM bridge unit scope changed")
    before = inspect_units(units)
    if set(before) != set(units) or any(type(x) is not bool for x in before.values()):
        raise ValueError("VM bridge unit inventory changed")
    journal = read_record()
    if journal is not None and (
            not isinstance(journal, dict) or set(journal) != {"generation", "attempt", "before", "phase"}
            or not isinstance(journal["before"], dict) or set(journal["before"]) != set(units)
            or any(type(x) is not bool for x in journal["before"].values())
            or journal["phase"] not in {"pending", "accepted", "rolled-back"}):
        raise ValueError("VM bridge rollout journal is invalid")
    if journal and journal["phase"] == "pending" and journal["generation"] != generation:
        raise ValueError("Another VM job app generation remains pending")
    if phase == "check":
        return {"status": "ready"}
    if phase == "apply":
        if (not journal or journal["generation"] != generation or journal["phase"] == "rolled-back"
                or journal["phase"] == "accepted" and journal["attempt"] != attempt):
            journal = {"generation": generation, "attempt": attempt, "before": before, "phase": "pending"}
            write_record(journal)
        elif journal["phase"] == "pending" and journal["attempt"] != attempt:
            journal = dict(journal, attempt=attempt)
            write_record(journal)
        for unit in units:
            if not before[unit]:
                start(unit)
        if not all(inspect_units(units).values()):
            raise ValueError("Both VM bridge units must be active after start")
    elif phase == "verify":
        if (not journal or journal["generation"] != generation
                or journal["attempt"] != attempt
                or journal["phase"] not in {"pending", "accepted"} or not all(before.values())):
            raise ValueError("VM bridge generation is not active")
    elif phase == "commit":
        if (not journal or journal["generation"] != generation
                or journal["attempt"] != attempt
                or journal["phase"] not in {"pending", "accepted"} or not all(before.values())):
            raise ValueError("VM bridge generation is not active")
        write_record(dict(journal, phase="accepted"))
    elif phase == "rollback":
        if (not journal or journal["generation"] != generation or journal["phase"] == "rolled-back"
                or journal["attempt"] != attempt):
            return {"status": "ready"}
        for unit in reversed(units):
            if not journal["before"][unit] and before[unit]:
                stop(unit)
        if inspect_units(units) != journal["before"]:
            raise ValueError("Unable to prove the previous VM bridge unit state")
        write_record(dict(journal, phase="rolled-back"))
    else:
        raise ValueError("Unsupported VM bridge phase")
    return {"status": "ready"}
