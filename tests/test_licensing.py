"""1.41: what a copy may do - the portal's signed plan, a licence file, or the 30-day trial; never dark after that.
(Cases adapted from the other session's 1.39.1 test_licensing.py, plus the portal source.)"""
import base64
import json
import os
import time
import unittest
from unittest import mock

from tests import _env  # noqa: F401  (throw-away data folder)
from netscan import licensing as lic, store

try:
    from cryptography.hazmat.primitives import serialization as ser
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
except ImportError:  # pragma: no cover
    Ed25519PrivateKey = None

DAY = 86400


def day(ts):
    return time.strftime("%Y-%m-%d", time.gmtime(ts))


@unittest.skipIf(Ed25519PrivateKey is None, "cryptography not installed")
class Licence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = Ed25519PrivateKey.generate()
        cls.saved_key = lic.PUBLIC_KEY_B64
        lic.PUBLIC_KEY_B64 = base64.b64encode(cls.key.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)).decode()
        store.init() if hasattr(store, "init") else None

    @classmethod
    def tearDownClass(cls):
        lic.PUBLIC_KEY_B64 = cls.saved_key

    def setUp(self):
        for p in (lic.LICENCE_PATH, lic.PORTAL_PATH):
            if os.path.exists(p):
                os.remove(p)
        store.set_setting("licence_first_run", int(time.time()))
        store.set_setting("licence_highest_seen", int(time.time()))
        lic.refresh()

    def doc(self, key=None, **over):
        now = int(time.time())
        payload = {"v": 1, "id": "INV-1", "customer": "Sunshine Hotels", "sites": 3, "edition": "full", "plan": "paid",
                   "source": "file", "issued": day(now - DAY), "expires": day(now + 200 * DAY), "issued_at": now, "machine": ""}
        payload.update(over)
        text = json.dumps(payload, separators=(",", ":"), sort_keys=True)
        sig = (key or self.key).sign(text.encode())
        return {"payload": text, "sig": base64.b64encode(sig).decode()}

    def started(self, days_ago):
        store.set_setting("licence_first_run", int(time.time()) - days_ago * DAY)

    # -- trial
    def test_fresh_copy_is_on_a_full_trial(self):
        s = lic.status()
        self.assertEqual((s["state"], s["source"], s["all_features"], s["days_left"]), ("trial", "trial", True, 30))

    def test_after_the_trial_only_core_stays_on(self):
        self.started(31)
        s = lic.status()
        self.assertEqual(s["state"], "expired")
        self.assertFalse(lic.allows("discovery", s))
        self.assertFalse(lic.allows("snmp", s))
        for f in ("uptime", "alerts", "history", "portal"):
            self.assertTrue(lic.allows(f, s), f + " never stops")

    def test_deleting_files_does_not_restart_the_trial(self):
        self.started(31)
        for p in (lic.LICENCE_PATH, lic.PORTAL_PATH):
            if os.path.exists(p):
                os.remove(p)
        self.assertEqual(lic.status()["state"], "expired", "the trial start lives in the database")

    # -- the portal's plan
    def test_portal_plan_turns_everything_on(self):
        self.started(90)
        self.assertTrue(lic.from_portal(self.doc(source="portal", plan="paid")))
        s = lic.status()
        self.assertEqual((s["state"], s["source"], s["all_features"], s["customer"]), ("licensed", "portal", True, "Sunshine Hotels"))

    def test_portal_plan_lapses_to_grace_then_core(self):
        self.started(90)
        now = int(time.time())
        lic.from_portal(self.doc(source="portal", expires=day(now - 3 * DAY), issued=day(now - 100 * DAY)))
        s = lic.status()
        self.assertEqual(s["state"], "grace")
        self.assertTrue(s["all_features"])
        lic.from_portal(self.doc(source="portal", expires=day(now - 9 * DAY), issued=day(now - 100 * DAY), issued_at=now + 1))
        s = lic.status()
        self.assertEqual(s["state"], "expired")
        self.assertFalse(s["all_features"])

    def test_renewal_from_the_portal_comes_back_at_once(self):
        self.started(90)
        now = int(time.time())
        lic.from_portal(self.doc(source="portal", expires=day(now - 20 * DAY), issued=day(now - 100 * DAY), issued_at=now))
        self.assertEqual(lic.status()["state"], "expired")
        lic.from_portal(self.doc(source="portal", issued_at=now + 5))
        self.assertEqual(lic.status()["state"], "licensed")

    def test_an_older_portal_answer_never_replaces_a_newer_one(self):
        now = int(time.time())
        self.assertTrue(lic.from_portal(self.doc(source="portal", issued_at=now)))
        self.assertFalse(lic.from_portal(self.doc(source="portal", expires=day(now - 30 * DAY), issued_at=now - 60)))
        self.assertEqual(lic.status()["state"], "licensed")

    def test_a_forged_portal_plan_is_ignored(self):
        self.started(90)
        forged = self.doc(source="portal", plan="internal", expires="2099-12-31")
        forged["payload"] = forged["payload"].replace('"sites":3', '"sites":99')
        self.assertFalse(lic.from_portal(forged))
        other = Ed25519PrivateKey.generate()
        self.assertFalse(lic.from_portal(self.doc(key=other, source="portal")))
        self.assertEqual(lic.status()["state"], "expired")

    def test_a_hand_edited_saved_plan_stops_counting(self):
        self.started(90)
        lic.from_portal(self.doc(source="portal"))
        with open(lic.PORTAL_PATH, encoding="utf-8") as fh:
            d = json.load(fh)
        d["payload"] = d["payload"].replace("2027", "2099").replace("2026", "2099")
        with open(lic.PORTAL_PATH, "w", encoding="utf-8") as fh:
            json.dump(d, fh)
        self.assertNotEqual(lic.status()["state"], "licensed")

    # -- licence files (sites without internet)
    def test_licence_file_installs_and_is_checked(self):
        self.started(90)
        ok, msg = lic.install(json.dumps(self.doc()))
        self.assertTrue(ok, msg)
        s = lic.status()
        self.assertEqual((s["state"], s["source"], s["sites"]), ("licensed", "file", 3))

    def test_bad_file_never_replaces_a_good_one(self):
        lic.install(json.dumps(self.doc()))
        bad = self.doc()
        bad["sig"] = base64.b64encode(b"x" * 64).decode()
        ok, _ = lic.install(json.dumps(bad))
        self.assertFalse(ok)
        self.assertEqual(lic.status()["source"], "file")

    def test_machine_binding(self):
        ok, msg = lic.install(json.dumps(self.doc(machine="0" * 64)))
        self.assertFalse(ok)
        self.assertIn("different PC", msg)
        self.assertTrue(lic.install(json.dumps(self.doc(machine=lic.machine_fingerprint())))[0])

    def test_not_valid_yet(self):
        self.started(90)
        now = int(time.time())
        lic.install(json.dumps(self.doc(issued=day(now + 10 * DAY), expires=day(now + 300 * DAY))))
        self.assertNotEqual(lic.status()["state"], "licensed")

    def test_clock_wound_back_is_caught(self):
        self.started(90)
        lic.install(json.dumps(self.doc()))
        store.set_setting("licence_highest_seen", int(time.time()) + 30 * DAY)
        s = lic.status()
        self.assertEqual(s["state"], "clock")
        self.assertFalse(s["all_features"])

    def test_no_key_fails_closed(self):
        saved = lic.PUBLIC_KEY_B64
        try:
            lic.PUBLIC_KEY_B64 = ""
            self.assertFalse(lic.install(json.dumps(self.doc()))[0])
        finally:
            lic.PUBLIC_KEY_B64 = saved

    def test_best_of_portal_and_file_wins(self):
        self.started(90)
        now = int(time.time())
        lic.from_portal(self.doc(source="portal", expires=day(now - 20 * DAY), issued=day(now - 100 * DAY)))
        lic.install(json.dumps(self.doc()))
        self.assertEqual(lic.status()["source"], "file")

    # -- what stops and what does not
    def test_scanning_stops_but_reporting_and_summary_go_on(self):
        self.started(31)
        lic.refresh()
        self.assertFalse(lic.allows("discovery"))
        self.assertTrue(lic.allows("portal"))
        json.dumps(lic.summary())          # the dashboard can always show it

    def test_real_build_key_is_set(self):
        self.assertTrue(self.saved_key and len(base64.b64decode(self.saved_key)) == 32)


class PortalReplies(unittest.TestCase):
    def test_reply_licence_doc_is_handed_to_licensing(self):
        from netscan import sites
        with mock.patch.object(lic, "from_portal", return_value=True) as fp, mock.patch.object(lic, "refresh") as rf:
            sites._keep_licence_doc({"ok": True, "licence_doc": {"payload": "{}", "sig": "x"}})
            sites._keep_licence_doc({"ok": True})
        fp.assert_called_once()
        rf.assert_called_once()


if __name__ == "__main__":
    unittest.main()
