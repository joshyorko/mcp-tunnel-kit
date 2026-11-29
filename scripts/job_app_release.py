"""Parse the reviewed version lock; null entries are explicit delivery blockers."""
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
import subprocess


REPOSITORIES = {
    "tracker": "ghcr.io/joshyorko/job-hunt-tracker",
    "easy_apply": "ghcr.io/joshyorko/linkedin-easy-apply",
}
PINNED_EXECUTOR = "2.0.0-beta.12"
BLOCK_REASONS = frozenset({
    "host_not_provisioned", "resource_inventory_mismatch", "invalid_host_profile",
    "compose_contract_mismatch", "image_not_qualified", "pull_denied",
    "health_check_failed", "generation_mismatch", "rollback_unavailable",
    "journal_invalid", "tailnet_policy_unverified", "operation_failed",
    "vm-job-app-runtime-unready", "pi-target-unreachable", "diagnostic-unavailable",
    "missing-app-auth", "release_pin_unverified", "mutation_not_enabled",
})
TARGET = "pi5-02"
IMAGE_FIELDS = {"repository", "image_digest", "source_revision", "qualification_run", "acceptance_run"}


def qualify(manifest):
    if (not isinstance(manifest, dict)
            or set(manifest) != {"version", "executor", "target", "apps"}
            or type(manifest["version"]) is not int or manifest["version"] != 1
            or manifest["executor"] != PINNED_EXECUTOR or manifest["target"] != TARGET
            or not isinstance(manifest["apps"], dict) or set(manifest["apps"]) != set(REPOSITORIES)):
        raise ValueError("Invalid job app release manifest")
    images, blocked = {}, []
    for name, repo in REPOSITORIES.items():
        app = manifest["apps"][name]
        if not isinstance(app, dict) or set(app) != IMAGE_FIELDS or app["repository"] != repo:
            raise ValueError("Invalid job app artifact repository or fields")
        checks = {
            "image_digest": lambda x: isinstance(x, str) and re.fullmatch(r"sha256:[a-f0-9]{64}", x),
            "source_revision": lambda x: isinstance(x, str) and re.fullmatch(r"[a-f0-9]{40}", x),
            "qualification_run": lambda x: type(x) is int and x > 0,
            "acceptance_run": lambda x: type(x) is int and x > 0,
        }
        missing = []
        for field, check in checks.items():
            if app[field] is None:
                missing.append(field)
            elif not check(app[field]):
                raise ValueError("Invalid job app artifact metadata")
        if missing:
            blocked.append({"app": name, "missing": sorted(missing)})
        else:
            images[name] = repo + "@" + app["image_digest"]
    if blocked:
        return {"status": "prerequisites-blocked", "blocked": blocked}
    digest = hashlib.sha256(json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return {"status": "manifest-qualified", "images": images, "generation": digest[:40],
            "revisions": {app: entry["source_revision"] for app, entry in manifest["apps"].items()}}


def operate(operation, manifest, *, pi, vm):
    """Converge the release or compensate only scoped, journaled changes.

    Boundary methods return controlled status, not raw process or service output.
    Check is non-mutating; verify must perform live checks, not repeat preflight.
    """
    if operation not in {"check", "deploy", "recover"}:
        raise ValueError("Invalid job app deployment operation")
    planned = qualify(manifest)
    if planned["status"] != "manifest-qualified":
        return planned
    request = {key: planned[key] for key in ("generation", "images", "revisions")}
    generation = request["generation"]

    def invoke(boundary, phase, context=request):
        try:
            receipt = boundary(phase, context)
            if isinstance(receipt, dict):
                return (receipt.get("status") == "ready",
                        receipt.get("reason") if isinstance(receipt.get("reason"),str) and receipt["reason"] in BLOCK_REASONS else None)
        except (OSError, ValueError, TimeoutError, RuntimeError, subprocess.SubprocessError):
            pass
        return False, "diagnostic-unavailable"

    pi_ready,pi_reason=invoke(pi,"check")
    vm_ready,vm_reason=invoke(vm,"check")
    gates = {"pi_target": pi_ready, "executor_vm": vm_ready}
    if not all(gates.values()):
        reasons={name:reason for name,reason in (("pi_target",pi_reason),("executor_vm",vm_reason)) if reason}
        return {"status": "prerequisites-blocked", "checks": gates, "reasons":reasons}
    if operation == "check":
        return {"status": "prerequisites-ready", "checks": gates}
    attempted = []
    phases = ((pi, "apply", "pi_apply"), (vm, "apply", "executor_apply"),
              (pi, "verify", "pi_verify"), (vm, "verify", "executor_acceptance"),
              (vm, "commit", "executor_commit"), (pi, "commit", "pi_commit"))
    for boundary, phase, label in phases:
        if phase == "apply":
            attempted.append(boundary)
        context = {"generation": generation} if phase in {"commit", "verify"} else request
        passed,reason=invoke(boundary,phase,context=context)
        if not passed:
            # After a commit request a lost response cannot distinguish an
            # accepted release from an interrupted commit. Preserve receipts,
            # then reconcile; never tear down a proven service on ambiguity.
            if phase == "commit":
                return {"status": "recovery-required", "failed_phase": label,
                        "generation": generation, "reason": reason}
            compensation = [
                invoke(done, "rollback", context={"generation": generation})[0]
                for done in reversed(attempted)
            ]
            return {"status": "rolled-back" if all(compensation) else "recovery-required",
                    "failed_phase": label, "generation": generation, "reason":reason}
    return {"status": "accepted", "generation": generation, "operation": operation,
            "checks": {"pi_live": True, "executor_live_acceptance": True}}


def operate_routes(operation, generation, attempt, *, pi, vm):
    """Compensate only the two route boundaries. Recover closes Pi routes first."""
    context = {"generation": generation, "attempt": attempt}

    def call(boundary, phase):
        try:
            return boundary(phase, context).get("status") == "ready"
        except (OSError, ValueError, TimeoutError, RuntimeError, subprocess.SubprocessError):
            return False

    def recover():
        pi_closed = call(pi, "rollback")
        vm_restored = call(vm, "rollback")
        return pi_closed and vm_restored

    if operation == "recover":
        return {"status": "rolled-back" if recover() else "recovery-required"}
    if operation != "deploy":
        raise ValueError("Unsupported route operation")
    if not call(pi, "check") or not call(vm, "check"):
        return {"status": "prerequisites-blocked"}
    for boundary, phase in ((pi, "apply"), (vm, "apply"), (pi, "verify"), (vm, "verify"),
                            (pi, "commit"), (vm, "commit")):
        if not call(boundary, phase):
            if phase == "commit":
                return {"status": "recovery-required"}
            return {"status": "rolled-back" if recover() else "recovery-required"}
    return {"status": "accepted"}


class ForcedSSH:
    """Single pinned target and forced command; no shell text crosses this boundary."""
    def __init__(self, directory, *, run=subprocess.run, route_only=False):
        self.directory = Path(directory)
        self.run = run
        self.route_only = route_only

    def _read(self, name):
        fd = os.open(self.directory / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                    or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
                raise ValueError("Pi deployment input must be owner-only")
            if name == "identity":
                return None
            value = stream.read(4097)
            if len(value) > 4096:
                raise ValueError("Pi deployment input too large")
            return value

    def __call__(self, operation, context):
        if operation not in {"check", "apply", "verify", "commit", "rollback"} and not (self.route_only and operation == "socket-check"):
            raise ValueError("Unsupported Pi lifecycle operation")
        payload = dict(context, operation=operation)
        if self.route_only:
            payload["route_only"] = True
        if self.directory.is_symlink() or not self.directory.is_absolute():
            raise ValueError("Invalid Pi deployment directory")
        directory = self.directory.stat()
        if directory.st_uid != os.getuid() or stat.S_IMODE(directory.st_mode) != 0o700:
            raise ValueError("Pi deployment directory must be owner-only")
        self._read("identity")
        target = json.loads(self._read("target.json"))
        if (not isinstance(target, dict) or set(target) != {"address", "fingerprint"}
                or not isinstance(target["address"], str)
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}", target["address"])):
            raise ValueError("Invalid Pi deployment target")
        record = self._read("known_hosts").decode("ascii").split()
        if len(record) != 3 or record[:2] != ["pi5-02-jobs", "ssh-ed25519"]:
            raise ValueError("Pi deployment requires one exact known host")
        fingerprint = "SHA256:" + base64.b64encode(hashlib.sha256(
            base64.b64decode(record[2], validate=True)
        ).digest()).decode("ascii").rstrip("=")
        if not isinstance(target["fingerprint"], str) or not hmac.compare_digest(
                fingerprint, target["fingerprint"]):
            raise ValueError("Pi deployment host identity differs from the approved pin")
        argv = ["ssh", "-F", "/dev/null", "-T", "-i", str(self.directory / "identity"),
                "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
                "-o", "UpdateHostKeys=no", "-o", "ForwardAgent=no", "-o", "ClearAllForwardings=yes",
                "-o", "PermitLocalCommand=no", "-o", "ConnectTimeout=8",
                "-o", "PreferredAuthentications=publickey", "-o", "GlobalKnownHostsFile=/dev/null",
                "-o", "HostKeyAlias=pi5-02-jobs",
                "-o", "UserKnownHostsFile=" + str(self.directory / "known_hosts"),
                "mcp-job-deploy@" + target["address"]]
        response = self.run(argv, input=json.dumps(payload).encode("ascii"), capture_output=True,
                            timeout=420, check=False)
        if len(response.stdout)>8192:
            return {"status":"blocked","reason":"diagnostic-unavailable"}
        try:
            receipt=json.loads(response.stdout)
        except (ValueError,UnicodeError):
            return {"status":"blocked","reason":"pi-target-unreachable"}
        if type(receipt) is dict and receipt.get("status")=="ready" and response.returncode==0:
            return {"status":"ready"}
        reason=receipt.get("reason") if type(receipt) is dict else None
        return {"status":"blocked","reason":reason if isinstance(reason,str) and reason in BLOCK_REASONS else "diagnostic-unavailable"}


def protected(environment, branches):
    """Require a real GitHub Environment owner-review rule, not just a flag."""
    if (not isinstance(environment, dict) or environment.get("name") != "control-plane-production"
            or environment.get("deployment_branch_policy") != {
                "custom_branch_policies": True, "protected_branches": False}
            or not isinstance(environment.get("protection_rules"), list)
            or not isinstance(branches, dict) or branches.get("total_count") != 1
            or not isinstance(branches.get("branch_policies"), list)
            or len(branches["branch_policies"]) != 1):
        return False
    rule = branches["branch_policies"][0]
    if not isinstance(rule, dict) or rule.get("name") != "main" or rule.get("type") != "branch":
        return False
    reviewers = [row.get("reviewers") for row in environment["protection_rules"]
                 if isinstance(row, dict) and row.get("type") == "required_reviewers"]
    return (len(reviewers) == 1 and isinstance(reviewers[0], list) and len(reviewers[0]) == 1
            and isinstance(reviewers[0][0], dict) and reviewers[0][0].get("type") == "User"
            and isinstance(reviewers[0][0].get("reviewer"), dict)
            and reviewers[0][0]["reviewer"].get("login") == "joshyorko")


def github_protection(token):
    from urllib.request import Request, build_opener, ProxyHandler, HTTPRedirectHandler

    if not isinstance(token, str) or not re.fullmatch(r"[!-~]{20,512}", token):
        return False

    class NoRedirect(HTTPRedirectHandler):
        def redirect_request(self, *args):
            return None

    opener = build_opener(ProxyHandler({}), NoRedirect())
    endpoint = "https://api.github.com/repos/joshyorko/mcp-tunnel-kit/environments/control-plane-production"

    def load(url):
        request = Request(url, headers={"Authorization": f"Bearer {token}",
                                       "Accept": "application/vnd.github+json"})
        with opener.open(request, timeout=10) as response:
            body = response.read(262145)
            if len(body) > 262144:
                raise ValueError("Invalid GitHub protection receipt")
            return json.loads(body)

    try:
        return protected(load(endpoint), load(endpoint + "/deployment-branch-policies?per_page=20"))
    except (OSError, TimeoutError, ValueError):
        return False


def runner_ack(directory, *, run=subprocess.run):
    """Check the independently provisioned ACK-only identity, not deploy authority."""
    from ipaddress import IPv4Address, IPv4Network
    import shlex

    directory = Path(directory)
    reader = ForcedSSH(directory)
    try:
        if not directory.is_absolute() or directory.is_symlink():
            raise ValueError
        info = directory.stat()
        if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError
        config = {}
        for line in reader._read("ssh_config").decode("ascii").splitlines():
            fields = shlex.split(line, comments=True)
            if fields and fields[0].lower() in {"host", "hostname", "user"}:
                if len(fields) != 2 or fields[0].lower() in config:
                    raise ValueError
                config[fields[0].lower()] = fields[1]
        if config.get("host") != "pi5-02-preflight" or config.get("user") != "pi5-preflight":
            raise ValueError
        host = config.get("hostname")
        ip = IPv4Address(host)
        if str(ip) != host or not any(ip in IPv4Network(network) for network in
                                     ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
            raise ValueError
        reader._read("id_ed25519")
        host_key = reader._read("known_hosts").decode("ascii").split()
        if len(host_key) != 3 or host_key[:2] != [host, "ssh-ed25519"]:
            raise ValueError
        base64.b64decode(host_key[2], validate=True)
    except FileNotFoundError:
        return {"status": "preflight-files-missing"}
    except (OSError, ValueError, UnicodeError, TypeError):
        return {"status": "preflight-files-invalid"}
    # Do not execute any ProxyCommand, Include, remote command or other
    # directive from the installed client file. Use only pinned host data
    # from the authorized per-host profile with this fixed ACK protocol.
    args = ["ssh", "-F", "/dev/null", "-nT", "-i", str(directory / "id_ed25519"),
            "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=yes", "-o", "UpdateHostKeys=no",
            "-o", "ClearAllForwardings=yes", "-o", "ForwardAgent=no",
            "-o", "GlobalKnownHostsFile=/dev/null", "-o", "ConnectTimeout=6",
            "-o", "UserKnownHostsFile=" + str(directory / "known_hosts"),
            "pi5-preflight@" + host, "preflight"]
    try:
        result = run(args, stdin=subprocess.DEVNULL, capture_output=True, timeout=15, check=False)
    except (OSError, subprocess.SubprocessError):
        return {"status": "ack-not-verified"}
    if result.returncode == 0 and result.stdout == b"PI5-02-PREFLIGHT-OK\n":
        return {"status": "verified-ack-only"}
    return {"status": "ack-not-verified"}
