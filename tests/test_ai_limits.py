"""Tests for the Claude spend guards in netscan/ai.py.

    python -m unittest discover -s tests -t .

No network and no API key: a fake client answers, so what is under test is the
budget, the usage file, the audit event and the messages the user sees. Every
test runs against a temporary home, so a real install is never touched.
"""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import unittest

from netscan import ai, settings, store

DIAGNOSIS = json.dumps({
    "title": "Gateway unreachable",
    "severity": "high",
    "category": "firewall_gateway",
    "root_cause": "The default gateway stopped answering.",
    "confidence": 80,
    "evidence": ["gateway ping failed"],
    "alternative_causes": [],
    "user_impact": "no internet",
    "recommended_actions": ["check the router"],
    "needs_onsite_visit": False,
    "data_gaps": [],
})

CTX = {"device": {"ip": "10.0.0.5", "hostname": "printer-1"},
       "incident": {"id": "INC-0001"}}


class _Block:
    type = "text"

    def __init__(self, text):
        self.text = text


class _Usage:
    def __init__(self, tokens_in, tokens_out):
        self.input_tokens = tokens_in
        self.output_tokens = tokens_out


class _Response:
    stop_reason = "end_turn"

    def __init__(self, text, tokens=(900, 200)):
        self.content = [_Block(text)]
        self.usage = _Usage(*tokens)


class _Messages:
    def __init__(self, text):
        self._text = text

    def create(self, **kwargs):
        return _Response(self._text)


class _Beta:
    def __init__(self, text):
        self.messages = _Messages(text)


class FakeClient:
    """Stands in for anthropic.Anthropic: only beta.messages.create is used."""

    def __init__(self, text=DIAGNOSIS):
        self.beta = _Beta(text)


def _client(_key):
    return FakeClient()


def _drop_db_connection():
    """store keeps one connection per thread; drop it so a new DB_PATH takes effect."""
    conn = getattr(store._local, "conn", None)
    if conn is not None:
        try:
            conn.close()
        except Exception:
            pass
        store._local.conn = None
    store._schema_ready = False


class AiSpendTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="prahari-ai-")
        self.saved = (settings.CONFIG_PATH, ai.USAGE_PATH, store.DB_PATH)
        _drop_db_connection()
        settings.CONFIG_PATH = os.path.join(self.tmp, "config.json")
        ai.USAGE_PATH = os.path.join(self.tmp, "ai-usage.json")
        store.DB_PATH = os.path.join(self.tmp, "prahari.db")
        settings.reset()
        self.diagnoser = self._diagnoser()

    def tearDown(self):
        _drop_db_connection()
        settings.CONFIG_PATH, ai.USAGE_PATH, store.DB_PATH = self.saved
        settings.reset()
        shutil.rmtree(self.tmp, ignore_errors=True)

    # -- helpers ----------------------------------------------------------

    def _settings(self, **ai_cfg):
        cfg = {"enabled": True, "api_key": "sk-ant-test", "model": "claude-test",
               "effort": "high", "max_per_hour": 20, "max_per_month": 1000}
        cfg.update(ai_cfg)
        settings.save({"ai": cfg})

    def _diagnoser(self, **ai_cfg):
        self._settings(**ai_cfg)
        return ai.Diagnoser(log=lambda m: None, client_factory=_client)

    def _usage(self):
        with open(ai.USAGE_PATH, encoding="utf-8") as fh:
            return json.load(fh)

    # -- the hourly cap ---------------------------------------------------

    def test_hour_cap_blocks_and_survives_a_restart(self):
        dz = self._diagnoser(max_per_hour=2)
        self.assertTrue(dz.diagnose(CTX))
        self.assertTrue(dz.diagnose(CTX))
        self.assertIsNone(dz.diagnose(CTX))
        self.assertIn("hourly AI limit reached (2 per hour)", dz.last_error)

        # a new process (new Diagnoser, same disk) must not get a fresh allowance
        restarted = ai.Diagnoser(log=lambda m: None, client_factory=_client)
        self.assertIsNone(restarted.diagnose(CTX))
        self.assertIn("hourly AI limit reached", restarted.last_error)

    def test_hour_window_expires(self):
        dz = self._diagnoser(max_per_hour=1)
        self.assertTrue(dz.diagnose(CTX))
        self.assertIsNone(dz.diagnose(CTX))
        data = self._usage()
        data["calls"] = [t - 3601 for t in data["calls"]]      # an hour has passed
        with open(ai.USAGE_PATH, "w", encoding="utf-8") as fh:
            json.dump(data, fh)
        self.assertTrue(dz.diagnose(CTX))

    # -- the monthly cap --------------------------------------------------

    def test_month_cap_blocks(self):
        dz = self._diagnoser(max_per_hour=50, max_per_month=3)
        for _ in range(3):
            self.assertTrue(dz.diagnose(CTX))
        self.assertIsNone(dz.diagnose(CTX))
        self.assertIn("monthly AI limit reached (3 this month)", dz.last_error)

    def test_month_cap_is_exact_at_the_boundary(self):
        dz = self._diagnoser(max_per_hour=50, max_per_month=1)
        self.assertTrue(dz.diagnose(CTX))          # 1 of 1 used
        self.assertIsNone(dz.diagnose(CTX))        # 1 >= 1, blocked

    def test_new_month_starts_the_counters_again(self):
        self._diagnoser(max_per_hour=50, max_per_month=5)
        data = {"calls": [], "month": "2001-01", "month_calls": 5,
                "tokens_in": 100, "tokens_out": 20}
        with open(ai.USAGE_PATH, "w", encoding="utf-8") as fh:
            json.dump(data, fh)
        dz = ai.Diagnoser(log=lambda m: None, client_factory=_client)
        self.assertTrue(dz.diagnose(CTX))
        usage = self._usage()
        self.assertEqual(usage["month_calls"], 1)
        self.assertEqual(usage["tokens_in"], 900)
        self.assertEqual(usage["tokens_out"], 200)

    def test_ask_reports_the_cap_that_was_hit(self):
        dz = self._diagnoser(max_per_hour=50, max_per_month=1)
        dz.diagnose(CTX)
        answer, source = dz.ask("why is it slow?", {"devices": []})
        self.assertEqual(source, "limit")
        self.assertIn("monthly AI limit reached (1 this month)", answer)

    # -- usage and audit --------------------------------------------------

    def test_tokens_are_counted_per_month(self):
        dz = self._diagnoser()
        dz.diagnose(CTX)
        dz.ask("why?", {"devices": []})
        usage = self._usage()
        self.assertEqual(usage["month_calls"], 2)
        self.assertEqual(usage["tokens_in"], 1800)
        self.assertEqual(usage["tokens_out"], 400)

    def test_status_exposes_usage(self):
        dz = self._diagnoser(max_per_month=7)
        dz.diagnose(CTX)
        snap = dz.status()
        self.assertEqual(snap["month_calls"], 1)
        self.assertEqual(snap["max_per_month"], 7)
        self.assertEqual(snap["tokens_in"], 900)
        self.assertEqual(snap["model"], "claude-test")

    def test_one_audit_event_per_call(self):
        dz = self._diagnoser()
        dz.diagnose(CTX)
        dz.ask("why?", {"devices": []})
        events = [e for e in store.events(limit=20) if e.get("source") == "ai"]
        self.assertEqual(len(events), 2)
        text = " ".join(e["message"] for e in events)
        self.assertIn("Claude diagnosis", text)
        self.assertIn("Claude answer", text)
        self.assertIn("claude-test", text)
        self.assertIn("incident=INC-0001", text)
        self.assertIn("tokens 900/200", text)
        self.assertNotIn("gateway ping failed", text)     # the payload is never logged

    def test_nothing_is_spent_when_claude_is_off(self):
        dz = self._diagnoser(enabled=False)
        self.assertIsNone(dz.diagnose(CTX))
        self.assertFalse(os.path.exists(ai.USAGE_PATH))

    # -- settings ---------------------------------------------------------

    def test_month_cap_has_a_default_and_reaches_the_dashboard(self):
        self.assertEqual(settings.DEFAULTS["ai"]["max_per_month"], 1000)
        self._settings()
        view = settings.public_view()
        self.assertEqual(view["ai"]["max_per_month"], 1000)
        self.assertEqual(view["ai"]["api_key"], settings.MASK)     # never the key itself


if __name__ == "__main__":
    unittest.main()
