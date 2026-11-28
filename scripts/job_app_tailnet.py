"""Manage only two scoped TCP listeners on the Pi's existing tailnet."""
import ipaddress
import json
import re
import subprocess

ROUTES = {"tracker": (18091, 3332), "easy_apply": (18092, 8080)}
TAILNET = ipaddress.IPv4Network("100.64.0.0/10")
POLICY_KEYS = {"pi_ip", "vm_ip", "policy_sha256", "allow_from_vm_ports", "other_peers_denied"}


def _tail_ip(value):
    try:
        return isinstance(value, str) and ipaddress.IPv4Address(value) in TAILNET
    except ValueError:
        return False


def validate_policy(policy):
    """Validate reviewed evidence's shape only; not effective ACL proof."""
    if (not isinstance(policy, dict) or set(policy) != POLICY_KEYS
            or not _tail_ip(policy["pi_ip"]) or not _tail_ip(policy["vm_ip"])
            or policy["pi_ip"] == policy["vm_ip"]
            or not isinstance(policy["policy_sha256"], str)
            or not re.fullmatch(r"[0-9a-f]{64}", policy["policy_sha256"])
            or policy["allow_from_vm_ports"] != [18091, 18092]
            or policy["other_peers_denied"] is not True):
        raise ValueError("job_app_tailnet_policy_owner_review_required")
    return policy


def _mapping(value, name):
    if not isinstance(value, dict) or not isinstance(value.get(name, {}), dict):
        raise ValueError("job_app_tailnet_status_invalid")
    return value.get(name, {})


def _reserved(owned):
    if (not isinstance(owned, (list, tuple, set, frozenset))
            or any(not isinstance(name, str) or name not in ROUTES for name in owned)
            or len(set(owned)) != len(owned)):
        raise ValueError("job_app_tailnet_ownership_invalid")
    return set(owned)


def readiness(node, serve, policy, owned=()):
    """Return known local route state; never claim authenticated reachability."""
    validate_policy(policy)
    reserved = _reserved(owned)
    ips = _mapping(node, "Self").get("TailscaleIPs")
    if node.get("BackendState") != "Running" or not isinstance(ips, list) or policy["pi_ip"] not in ips:
        raise ValueError("job_app_tailnet_self_unverified")
    if not any(isinstance(peer, dict) and isinstance(peer.get("TailscaleIPs"), list)
               and policy["vm_ip"] in peer["TailscaleIPs"]
               for peer in _mapping(node, "Peer").values()):
        raise ValueError("job_app_tailnet_vm_unverified")
    tcp = _mapping(serve, "TCP")
    if any(value is not False for value in _mapping(serve, "AllowFunnel").values()):
        raise ValueError("job_app_tailnet_funnel_present")
    active = {}
    for name, (listen, local) in ROUTES.items():
        port = str(listen)
        if any(port in _mapping(cfg, "TCP") or
               any(val is not False for val in _mapping(cfg, "AllowFunnel").values())
               for cfg in _mapping(serve, "Foreground").values()):
            raise ValueError("job_app_tailnet_foreground_collision")
        active[name] = port in tcp
        if active[name] and (name not in reserved or tcp[port] != {"TCPForward": f"127.0.0.1:{local}"}):
            raise ValueError("job_app_tailnet_listener_collision")
    return active


def reconcile(backend, policy, owned, persist_owned, *, rollback=False):
    """Caller holds lifecycle lock and durably persists generation ownership.

    Write intent before activation. On uncertainty retain the intent for the
    same generation to re-observe; do not retry blindly or remove other routes.
    """
    reserved = _reserved(owned)
    if rollback and not reserved:
        return []
    for name in reversed(tuple(ROUTES)) if rollback else ROUTES:
        if rollback and name not in reserved:
            continue
        active = readiness(backend.status(), backend.serve_status(), policy, reserved)[name]
        if not rollback and name not in reserved:
            reserved.add(name)
            persist_owned(sorted(reserved))
        if active is rollback:
            backend.set_route(name, enabled=not rollback)
            after = readiness(backend.status(), backend.serve_status(), policy, reserved)
            if after[name] is rollback:
                raise ValueError("job_app_tailnet_reconciliation_unverified")
        if rollback:
            reserved.remove(name)
            persist_owned(sorted(reserved))
    return sorted(reserved)


class Tailscale:
    def _run(self, *args, json_output=False):
        try:
            result = subprocess.run(["tailscale", *args], stdin=subprocess.DEVNULL,
                                    stdout=subprocess.PIPE if json_output else subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, timeout=15, check=True)
            if json_output:
                if len(result.stdout) > 2 * 1024 * 1024:
                    raise ValueError("job_app_tailnet_status_too_large")
                return json.loads(result.stdout)
        except (OSError, subprocess.SubprocessError, UnicodeError, json.JSONDecodeError):
            raise ValueError("job_app_tailnet_command_failed") from None

    def status(self):
        return self._run("status", "--json", json_output=True)

    def serve_status(self):
        config = self._run("serve", "status", "--json", json_output=True)
        # A successful JSON status response may serialize a nil Serve config.
        return {} if config is None else config

    def set_route(self, name, *, enabled):
        if name not in ROUTES or type(enabled) is not bool:
            raise ValueError("job_app_tailnet_route_invalid")
        listen, local = ROUTES[name]
        self._run("serve", "--bg", f"--tcp={listen}",
                  f"tcp://127.0.0.1:{local}" if enabled else "off")
