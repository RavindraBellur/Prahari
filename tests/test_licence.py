"""1.40: updates come through the Prahari portal with the organisation key; the portal's licence answers reach the dashboard."""
import io
import json
import os
import unittest
import urllib.error
from unittest import mock

from tests import _env  # noqa: F401  (throw-away data folder)
from netscan import settings, sites, updater

KEY = "pok_" + "A" * 32


class UpdateSources(unittest.TestCase):
    def setUp(self):
        self._base = {k: os.environ.pop(k) for k in ("PRAHARI_UPDATE_BASE", "NETSENTINEL_UPDATE_BASE") if k in os.environ}
        settings.save({"branch": {"token": "", "hub_url": ""}})

    def tearDown(self):
        os.environ.update(self._base)
        settings.save({"branch": {"token": "", "hub_url": ""}})

    def test_not_connected_uses_github_only(self):
        srcs = updater.sources()
        self.assertEqual(len(srcs), 1)
        self.assertIn("github.com/RavindraBellur/Prahari", srcs[0][0])

    def test_connected_asks_the_portal_first_with_its_key(self):
        settings.save({"branch": {"token": KEY}})
        srcs = updater.sources()
        self.assertEqual(srcs[0][0], updater.PORTAL_UPDATES + "/latest.json")
        self.assertEqual(srcs[0][2], {"X-Branch-Token": KEY})
        self.assertEqual(srcs[0][1].format(tag="v1.40.0", file="Prahari.exe"), updater.PORTAL_UPDATES + "/v1.40.0/Prahari.exe")
        self.assertIn("github.com", srcs[1][0])

    def test_a_lan_hub_token_is_not_sent_to_the_portal(self):
        settings.save({"branch": {"token": "ns_lanhubtoken", "hub_url": "http://10.0.0.5:8777"}})
        self.assertEqual(len(updater.sources()), 1)

    def test_portal_down_falls_back_to_github(self):
        settings.save({"branch": {"token": KEY}})
        calls = []

        def fake_get(url, timeout=60, limit=0, headers=None):
            calls.append(url)
            if url.startswith(updater.PORTAL_UPDATES):
                raise urllib.error.URLError("portal unreachable")
            return b'{"manifest": "{}", "sig": "x"}'
        with mock.patch.object(updater, "_get", fake_get):
            raw, src = updater.fetch_latest()
        self.assertIn("github.com", src[0])
        self.assertEqual(len(calls), 2)

    def test_ended_licence_is_final(self):
        settings.save({"branch": {"token": KEY}})
        calls = []

        def fake_get(url, timeout=60, limit=0, headers=None):
            calls.append(url)
            raise urllib.error.HTTPError(url, 402, "Payment Required", {}, io.BytesIO(b"{}"))
        with mock.patch.object(updater, "_get", fake_get):
            with self.assertRaises(updater.LicenceEnded):
                updater.fetch_latest()
        self.assertEqual(len(calls), 1, "no detour to GitHub once the portal says the licence ended")


class LicenceFromPortal(unittest.TestCase):
    def setUp(self):
        settings.save({"branch": {"token": KEY, "hub_url": ""}, "site_name": "Test site"})
        self.rep = sites.BranchReporter(scanner=mock.MagicMock(standby=""))

    def tearDown(self):
        settings.save({"branch": {"token": "", "hub_url": ""}})

    def answer(self, status, body):
        payload = json.dumps(body).encode()
        if status == 200:
            resp = mock.MagicMock(status=200)
            resp.read.return_value = payload
            resp.__enter__.return_value = resp
            return mock.patch.object(sites.urllib.request, "urlopen", return_value=resp)
        err = urllib.error.HTTPError(sites.PORTAL_URL, status, "x", {}, io.BytesIO(payload))
        return mock.patch.object(sites.urllib.request, "urlopen", side_effect=err)

    def test_reply_carries_the_licence(self):
        with mock.patch.object(sites, "summary", return_value={"site": "Test site"}), \
                self.answer(200, {"ok": True, "licence": {"state": "trial", "days_left": 4, "until": 1}}):
            self.assertTrue(self.rep.push())
        self.assertEqual(self.rep.status()["licence"]["state"], "trial")

    def test_ended_licence_is_shown_with_the_portals_reason(self):
        why = "The Prahari licence of this organisation ended on 2026-12-01. Renew it on the Prahari portal."
        with mock.patch.object(sites, "summary", return_value={"site": "Test site"}), \
                self.answer(402, {"licence": {"state": "expired"}, "error": why}):
            self.assertFalse(self.rep.push())
        st = self.rep.status()
        self.assertEqual(st["licence"]["state"], "expired")
        self.assertEqual(st["error"], why)


if __name__ == "__main__":
    unittest.main()
