import copy
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import job_app_tailnet as tailnet

POLICY = dict(pi_ip="100.64.0.2", vm_ip="100.64.0.3", policy_sha256="a" * 64,
              allow_from_vm_ports=[18091, 18092], other_peers_denied=True)
NODE = {"BackendState": "Running", "Self": {"TailscaleIPs": ["100.64.0.2"]},
        "Peer": {"nodekey": {"TailscaleIPs": ["100.64.0.3"]}}}


class Backend:
    def __init__(self):
        self.serve = {"TCP": {"8443": {"HTTPS": True}}}
        self.events = []

    def status(self):
        return copy.deepcopy(NODE)

    def serve_status(self):
        return copy.deepcopy(self.serve)

    def set_route(self, name, *, enabled):
        port, local = tailnet.ROUTES[name]
        self.events.append((name, enabled))
        if enabled:
            self.serve["TCP"][str(port)] = {"TCPForward": f"127.0.0.1:{local}"}
        else:
            self.serve["TCP"].pop(str(port))

    def persist(self, names):
        self.events.append(tuple(names))


class TailnetTest(unittest.TestCase):
    def test_compiled_admission_detects_an_additive_grant_over_broad_access(self):
        node = copy.deepcopy(NODE)
        node["Self"]["TailscaleIPs"].append("fd7a:115c:a1e0::2")
        narrow = {
            "IPProto": [6], "Srcs": ["100.64.0.3/32"], "SrcCaps": None,
            "Dsts": [{"Net": "100.64.0.2/32", "Ports": {"First": n, "Last": n}}
                     for n in (18091, 18092)],
        }
        broad = {
            **narrow, "Srcs": ["0.0.0.0/0", "::/0"],
            "Dsts": [{"Net": net, "Ports": {"First": 0, "Last": 65535}}
                     for net in ("0.0.0.0/0", "::/0")],
        }
        expected = {"vm_allowed": True, "other_source_allowed": False}
        netmap = {"Cached": False, "PacketFilter": [narrow]}
        hosts = {"pi_ip": POLICY["pi_ip"], "vm_ip": POLICY["vm_ip"]}
        self.assertEqual(tailnet.admission(node, netmap, **hosts),
                         dict.fromkeys(tailnet.ROUTES, expected))
        netmap["PacketFilter"].append(broad)
        self.assertEqual(tailnet.admission(node, netmap, **hosts),
                         dict.fromkeys(tailnet.ROUTES, {**expected, "other_source_allowed": True}))
        netmap["PacketFilter"] = [{**narrow, "IPProto": [17]}]
        self.assertEqual(tailnet.admission(node, netmap, **hosts),
                         dict.fromkeys(tailnet.ROUTES, {**expected, "vm_allowed": False}))
        with self.assertRaisesRegex(ValueError, "filter_stale"):
            tailnet.admission(node, {**netmap, "Cached": True}, **hosts)

    def test_reconciles_only_fixed_ports_and_journals_before_writing(self):
        b = Backend()
        owned = tailnet.reconcile(b, POLICY, [], b.persist)
        self.assertEqual(owned, ["easy_apply", "tracker"])
        self.assertEqual(b.events, [
            ("tracker",), ("tracker", True),
            ("easy_apply", "tracker"), ("easy_apply", True)])
        self.assertEqual(tailnet.reconcile(b, POLICY, owned, b.persist), owned)
        b.events.clear()
        self.assertEqual(tailnet.reconcile(b, POLICY, owned, b.persist, rollback=True), [])
        self.assertEqual(b.events, [("easy_apply", False), ("tracker",), ("tracker", False), ()])
        self.assertEqual(b.serve["TCP"], {"8443": {"HTTPS": True}})

    def test_refuses_existing_unowned_listener_even_if_identical(self):
        b = Backend()
        b.serve["TCP"]["18091"] = {"TCPForward": "127.0.0.1:3332"}
        with self.assertRaisesRegex(ValueError, "listener_collision"):
            tailnet.reconcile(b, POLICY, [], b.persist)
        self.assertEqual(b.events, [])

    def test_refuses_replaced_owned_route_on_rollback(self):
        b = Backend()
        b.serve["TCP"]["18091"] = {"TCPForward": "127.0.0.1:9999"}
        with self.assertRaisesRegex(ValueError, "listener_collision"):
            tailnet.reconcile(b, POLICY, ["tracker"], b.persist, rollback=True)
        self.assertEqual(b.events, [])

    def test_refuses_funnel_foreground_unreviewed_policy_and_wrong_node(self):
        b = Backend()
        with self.assertRaisesRegex(ValueError, "funnel"):
            tailnet.readiness(NODE, {"AllowFunnel": {"pi.example:443": True}}, POLICY)
        with self.assertRaisesRegex(ValueError, "foreground"):
            tailnet.readiness(NODE, {"Foreground": {"session": {"TCP": {"18092": {}}}}}, POLICY)
        with self.assertRaisesRegex(ValueError, "owner_review"):
            tailnet.reconcile(b, {**POLICY, "other_peers_denied": False}, [], b.persist)
        with self.assertRaisesRegex(ValueError, "self_unverified"):
            tailnet.readiness({**NODE, "BackendState": "Stopped"}, {}, POLICY)
        self.assertEqual(b.events, [])

    def test_uncertain_cli_result_preserves_intent_no_blind_retry(self):
        b = Backend()
        with patch.object(b, "set_route", side_effect=TimeoutError("redacted")):
            with self.assertRaises(TimeoutError):
                tailnet.reconcile(b, POLICY, [], b.persist)
        self.assertEqual(b.events, [("tracker",)])

    def test_fixed_cli_off_and_no_raw_stderr(self):
        adapter = tailnet.Tailscale()
        with patch.object(adapter, "_run") as run:
            adapter.set_route("easy_apply", enabled=False)
            run.assert_called_once_with("serve", "--bg", "--tcp=18092", "off")
            adapter.set_route("tracker", enabled=True)
            self.assertEqual(run.call_args.args,
                             ("serve", "--bg", "--tcp=18091", "tcp://127.0.0.1:3332"))


def test_dual_stack_admission_requires_same_vm_and_denies_broad_ipv6():
    node = copy.deepcopy(NODE)
    pi6 = "fd7a:115c:a1e0::2"
    vm6 = "fd7a:115c:a1e0::3"
    node["Self"]["TailscaleIPs"].append(pi6)
    node["Peer"]["nodekey"]["TailscaleIPs"].append(vm6)
    rule = {
        "IPProto": [6], "Srcs": ["100.64.0.3/32", vm6 + "/128"], "SrcCaps": None,
        "Dsts": [{"Net": net, "Ports": {"First": 18091, "Last": 18092}}
                 for net in ("100.64.0.2/32", pi6 + "/128")],
    }
    inputs = dict(pi_ip=POLICY["pi_ip"], vm_ip=POLICY["vm_ip"], pi_ipv6=pi6, vm_ipv6=vm6)
    netmap = {"Cached": False, "PacketFilter": [rule]}
    expected = {"vm_allowed": True, "other_source_allowed": False}
    assert tailnet.admission(node, netmap, **inputs) == dict.fromkeys(tailnet.ROUTES, expected)
    rule["Srcs"].append("fd7a:115c:a1e0::/48")
    assert tailnet.admission(node, netmap, **inputs) == dict.fromkeys(
        tailnet.ROUTES, {**expected, "other_source_allowed": True})
    rule["Srcs"] = ["100.64.0.3/32"]
    assert tailnet.admission(node, netmap, **inputs) == dict.fromkeys(
        tailnet.ROUTES, {**expected, "vm_allowed": False})
