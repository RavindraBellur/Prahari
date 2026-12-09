"""The LAN guard is the promise the whole product rests on.

safety.private_target() is the single choke point that decides whether Prahari may touch a
device at all. If it ever says yes to a public address, the tool can be pointed at a
stranger's network. These tests pin that boundary down in both directions.
"""
import unittest

from tests import _env  # noqa: F401
from netscan import safety

ALLOWED = ["10.0.0.1", "10.255.255.254", "172.16.0.1", "172.31.255.254", "192.168.0.1",
           "192.168.1.100", "169.254.10.20", "fc00::1", "fd12:3456:789a::1", "fe80::1"]

REFUSED = [
    "8.8.8.8", "1.1.1.1", "203.0.113.10",       # ordinary public addresses
    "172.15.255.255", "172.32.0.1",             # just outside 172.16/12 - easiest to get wrong
    "127.0.0.1", "::1",                         # loopback is not a LAN device
    "100.64.0.1",                               # CGNAT / carrier space - not RFC 1918
    "224.0.0.1", "255.255.255.255", "0.0.0.0",  # multicast, broadcast, unspecified
    "2001:4860:4860::8888",                     # public IPv6
    "169.253.0.1",                              # 169.254.x is link-local, 169.253.x is not
]


class Boundary(unittest.TestCase):
    def test_private_lan_addresses_are_accepted(self):
        for ip in ALLOWED:
            with self.subTest(ip=ip):
                ok, reason = safety.private_target(ip)
                self.assertIs(ok, True, reason)

    def test_non_lan_addresses_are_refused_with_a_reason(self):
        for ip in REFUSED:
            with self.subTest(ip=ip):
                ok, reason = safety.private_target(ip)
                self.assertIs(ok, False)
                self.assertTrue(reason)

    def test_junk_input_is_refused_not_crashed(self):
        for value in ("", None, "   ", "not-an-ip", "999.1.1.1", "1.2.3.4.5", "10.0.0.1/24"):
            with self.subTest(value=value):
                ok, reason = safety.private_target(value)
                self.assertIs(ok, False)
                self.assertIn("not an IP address", reason)

    def test_surrounding_whitespace_is_tolerated(self):
        self.assertIs(safety.private_target("  192.168.1.5  ")[0], True)

    def test_tailscale_cgnat_addresses_are_currently_refused(self):
        """Pinned on purpose: Tailscale hands out 100.64.0.0/10 and Prahari ships a tailnet
        module, but the guard accepts only RFC 1918, link-local and IPv6 ULA. A device reached
        over Tailscale can therefore never be a remediation target or pass the factory-password
        check. Widening the guard must be a deliberate, visible change - update this test then."""
        ok, reason = safety.private_target("100.101.102.103")
        self.assertIs(ok, False)
        self.assertIn("private LAN address", reason)


class Acknowledgements(unittest.TestCase):
    def test_stamped_when_ownership_is_confirmed(self):
        events = []
        patch = {"defaults_check": {"i_own_this_network": True}}
        notes = safety.record_acknowledgements({}, patch, "ravindra", add_event=lambda *a: events.append(a))
        self.assertEqual(len(notes), 1)
        self.assertIn("ravindra", notes[0])
        self.assertEqual(patch["defaults_check"]["acknowledged_by"], "ravindra")
        self.assertIsInstance(patch["defaults_check"]["acknowledged_at"], int)
        self.assertEqual(events[0][0], "safety")

    def test_not_restamped_on_every_save(self):
        events = []
        patch = {"defaults_check": {"i_own_this_network": True}}
        old = {"defaults_check": {"i_own_this_network": True, "acknowledged_by": "someone-else"}}
        notes = safety.record_acknowledgements(old, patch, "ravindra", add_event=lambda *a: events.append(a))
        self.assertEqual(notes, [])
        self.assertNotIn("acknowledged_by", patch["defaults_check"])
        self.assertEqual(events, [])

    def test_switching_remediation_live_is_stamped(self):
        patch = {"remediation": {"dry_run": False}}
        notes = safety.record_acknowledgements({}, patch, "ravindra", add_event=lambda *a: None)
        self.assertEqual(len(notes), 1)
        self.assertIn("LIVE", notes[0])
        self.assertEqual(patch["remediation"]["live_enabled_by"], "ravindra")

    def test_staying_in_dry_run_is_not_stamped(self):
        events = []
        patch = {"remediation": {"dry_run": True}}
        self.assertEqual(safety.record_acknowledgements({}, patch, "r", add_event=lambda *a: events.append(a)), [])
        self.assertEqual(events, [])

    def test_survives_a_missing_or_odd_patch(self):
        self.assertEqual(safety.record_acknowledgements({}, {}, "x"), [])
        self.assertEqual(safety.record_acknowledgements(None, None, "x"), [])
        self.assertEqual(safety.record_acknowledgements({}, {"remediation": "not-a-dict"}, "x"), [])


if __name__ == "__main__":
    unittest.main()
