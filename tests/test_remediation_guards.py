"""Guards on the one feature that changes the physical world.

remediation.py can switch off the power on a switch port; everything else only looks. Each
bound in its docstring gets a test here, and each is tested for *refusing*.
"""
import datetime
import sys
import types
import unittest
from unittest import mock

from tests._fresh import FreshDB
from netscan import remediation

INSIDE = datetime.datetime(2026, 12, 6, 3, 0)     # 03:00, inside the default window
OUTSIDE = datetime.datetime(2026, 12, 6, 20, 0)   # 20:00, dinner service
IP = "192.168.1.50"


def cfg(**rem):
    base = {"enabled": True, "dry_run": True, "allow_ips": [IP], "window": "01:00-06:00", "max_per_hour": 2}
    base.update(rem)
    return {"remediation": base}


def at(h, m):
    return datetime.datetime(2026, 12, 6, h, m)


class Window(unittest.TestCase):
    def test_inside_a_normal_window(self):
        for when in (at(1, 0), at(3, 30), at(6, 0)):
            with self.subTest(when=when):
                self.assertIs(remediation.allowed_now(cfg(), when=when), True)

    def test_outside_a_normal_window(self):
        for when in (at(0, 59), at(6, 1), at(20, 0)):
            with self.subTest(when=when):
                self.assertIs(remediation.allowed_now(cfg(), when=when), False)

    def test_a_window_that_crosses_midnight(self):
        for when, expected in ((at(23, 0), True), (at(0, 30), True), (at(2, 0), True), (at(12, 0), False)):
            with self.subTest(when=when):
                self.assertIs(remediation.allowed_now(cfg(window="22:00-02:00"), when=when), expected)

    def test_a_malformed_window_falls_back_to_the_default_never_wider(self):
        broken = cfg(window="not-a-window")
        self.assertEqual(remediation._window(broken), (60, 360))
        self.assertIs(remediation.allowed_now(broken, when=INSIDE), True)
        self.assertIs(remediation.allowed_now(broken, when=OUTSIDE), False)

    def test_parse_window_accepts_good_values(self):
        self.assertEqual(remediation.parse_window("01:00-06:00"), (60, 360))
        self.assertEqual(remediation.parse_window(" 22:30 - 02:15 "), (1350, 135))
        self.assertEqual(remediation.parse_window("0:00-23:59"), (0, 1439))

    def test_parse_window_refuses_typos(self):
        for bad in ("1am-6am", "01:00", "25:00-06:00", "01:60-06:00", "01:00-06:00-07:00", "", None):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    remediation.parse_window(bad)

    def test_window_problem_explains_a_typo(self):
        self.assertEqual(remediation.window_problem("01:00-06:00"), "")
        self.assertEqual(remediation.window_problem(""), "")      # empty = use the default
        self.assertIn("HH:MM-HH:MM", remediation.window_problem("1am-6am"))

    def test_status_reports_a_bad_window(self):
        with mock.patch.object(remediation.settings, "load", lambda: cfg(window="1am-6am")):
            self.assertIn("HH:MM-HH:MM", remediation.status()["window_problem"])


class Decide(FreshDB):
    def setUp(self):
        super().setUp()
        self.window_open(True)

    def window_open(self, value):
        p = mock.patch.object(remediation, "allowed_now", lambda cfg, when=None: value)
        p.start()
        self.addCleanup(p.stop)

    def test_refuses_when_remediation_is_off(self):
        ok, why = remediation.decide(cfg(enabled=False), IP, "poe_bounce")
        self.assertFalse(ok)
        self.assertIn("off", why)

    def test_refuses_an_action_that_is_not_on_the_short_list(self):
        for action in ("reboot", "factory_reset", "change_config", "poe_bounce_all", ""):
            with self.subTest(action=action):
                ok, why = remediation.decide(cfg(), IP, action)
                self.assertFalse(ok)
                self.assertIn("not an approved action", why)

    def test_refuses_an_empty_allow_list(self):
        ok, why = remediation.decide(cfg(allow_ips=[]), IP, "poe_bounce")
        self.assertFalse(ok)
        self.assertIn("allow-list is empty", why)

    def test_refuses_an_address_not_on_the_allow_list(self):
        ok, why = remediation.decide(cfg(), "192.168.1.99", "poe_bounce")
        self.assertFalse(ok)
        self.assertIn("not on the allow-list", why)

    def test_refuses_a_public_address_even_when_allow_listed(self):
        ok, why = remediation.decide(cfg(allow_ips=["8.8.8.8"]), "8.8.8.8", "poe_bounce")
        self.assertFalse(ok)
        self.assertIn("private LAN address", why)

    def test_refuses_outside_the_window(self):
        self.window_open(False)
        ok, why = remediation.decide(cfg(), IP, "poe_bounce")
        self.assertFalse(ok)
        self.assertIn("maintenance window", why)

    def test_refuses_once_the_hourly_limit_is_reached(self):
        for _ in range(2):
            self.store.add_event(f"remediation {IP}", "info", "earlier attempt")
        ok, why = remediation.decide(cfg(max_per_hour=2), IP, "poe_bounce")
        self.assertFalse(ok)
        self.assertIn("already tried", why)

    def test_refused_attempts_also_use_up_the_hourly_budget(self):
        """Pinned on purpose: the limit counts *tries*, refused ones included, because run()
        audits every attempt before deciding. Change this test if that becomes a decision."""
        remediation.run(cfg(allow_ips=[]), IP)
        remediation.run(cfg(allow_ips=[]), IP)
        ok, why = remediation.decide(cfg(), IP, "poe_bounce")
        self.assertFalse(ok)
        self.assertIn("already tried", why)

    def test_one_devices_attempts_do_not_use_up_anothers_budget(self):
        for _ in range(5):
            self.store.add_event("remediation 192.168.1.77", "info", "earlier attempt")
        self.assertTrue(remediation.decide(cfg(), IP, "poe_bounce")[0])

    def test_dry_run_is_the_default_answer(self):
        ok, why = remediation.decide(cfg(), IP, "poe_bounce")
        self.assertTrue(ok)
        self.assertIn("dry run", why)

    def test_live_is_only_reported_when_dry_run_is_off(self):
        self.assertEqual(remediation.decide(cfg(dry_run=False), IP, "poe_bounce"), (True, "allowed"))

    def test_allow_list_entries_are_trimmed(self):
        self.assertTrue(remediation.decide(cfg(allow_ips=[f" {IP} "]), IP, "poe_bounce")[0])

    # ---------------------------------------------------------------- run()

    def test_run_in_dry_mode_changes_nothing(self):
        def explode(*a, **k):
            raise AssertionError("poe_bounce must not be called during a dry run")
        with mock.patch.object(remediation, "poe_bounce", explode):
            result = remediation.run(cfg(), IP)
        self.assertIs(result["ok"], True)
        self.assertIs(result["dry_run"], True)
        self.assertIn("nothing was changed", result["reason"])

    def test_a_refusal_is_still_written_to_the_audit_log(self):
        before = len(self.store.events(limit=50))
        self.assertIs(remediation.run(cfg(allow_ips=[]), IP)["ok"], False)
        after = self.store.events(limit=50)
        self.assertGreater(len(after), before)
        self.assertTrue(any(f"remediation {IP}" in (r["source"] or "") for r in after))

    def test_run_live_power_cycles_the_port_once(self):
        seen = []

        def fake_bounce(ip, port_index="1", community="private", log=None):
            seen.append((ip, port_index))
            return True
        with mock.patch.object(remediation, "poe_bounce", fake_bounce):
            result = remediation.run(cfg(dry_run=False), IP, port_index="7")
        self.assertEqual(result, {"ok": True, "dry_run": False, "reason": "port power-cycled"})
        self.assertEqual(seen, [(IP, "7")])

    def test_run_live_reports_a_switch_that_refused(self):
        with mock.patch.object(remediation, "poe_bounce", lambda *a, **k: False):
            result = remediation.run(cfg(dry_run=False), IP)
        self.assertIs(result["ok"], False)
        self.assertIn("refused", result["reason"])


class PoeBounce(unittest.TestCase):
    """A stand-in SNMP module, so a test never touches a real switch."""

    def fake(self):
        calls, slept = [], []
        module = types.ModuleType("netscan.snmp")
        module.set = lambda ip, oid, value, port_index="1", community="private": \
            calls.append({"oid": oid, "value": value, "port": port_index}) or True
        import netscan
        # `from . import snmp` reads the package attribute once the real module was loaded
        for p in (mock.patch.dict(sys.modules, {"netscan.snmp": module}),
                  mock.patch.object(netscan, "snmp", module, create=True),
                  mock.patch.object(remediation, "time", types.SimpleNamespace(sleep=slept.append))):
            p.start()
            self.addCleanup(p.stop)
        return calls, slept

    def test_switches_off_then_on(self):
        calls, _ = self.fake()
        self.assertIs(remediation.poe_bounce(IP, port_index="7"), True)
        self.assertEqual([c["value"] for c in calls], [2, 1], "port must be disabled, then re-enabled")
        self.assertEqual({c["port"] for c in calls}, {"7"})
        self.assertEqual({c["oid"] for c in calls}, {remediation.OID_POE_ADMIN_ENABLE})

    def test_never_sleeps_less_than_three_seconds(self):
        _, slept = self.fake()
        remediation.poe_bounce(IP, off_seconds=0)
        self.assertEqual(slept, [3])

    def test_status_reports_the_guards(self):
        with mock.patch.object(remediation.settings, "load", lambda: cfg(dry_run=False)), \
                mock.patch.object(remediation, "allowed_now", lambda cfg, when=None: True):
            state = remediation.status()
        self.assertIs(state["enabled"], True)
        self.assertIs(state["dry_run"], False)
        self.assertEqual(state["allow_ips"], [IP])
        self.assertEqual(state["actions"], ["poe_bounce"])
        self.assertEqual(state["window_problem"], "")


if __name__ == "__main__":
    unittest.main()
