"""tools/prahari_agent.py against the real /api/v1 handler, with a stand-in scanner."""
import asyncio
import http.server
import contextlib
import csv
import importlib.util
import io
import json
import os
import pathlib
import tempfile
import threading
import time
import unittest
from argparse import Namespace
from unittest import mock

from tests import _env
from tests._fresh import FreshDB
from netscan import apitokens, licensing, sites, webui

_spec = importlib.util.spec_from_file_location(
    "prahari_agent", os.path.join(_env.ROOT, "tools", "prahari_agent.py"))
agent = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(agent)

HAS_MCP = importlib.util.find_spec("mcp") is not None


class FakeScanner:
    poller = None
    corp_health = {"down": 0, "degraded": 0, "monitored": 60}

    def __init__(self):
        self.devices = [{"ip": f"10.0.0.{i}", "state": "up"} for i in range(1, 61)]
        self.devices[54]["state"] = "down"

    def corp_summary(self):
        return {"health": self.corp_health, "devices": 60, "gateway": {"state": "up"}}

    def snapshot(self):
        return {"devices": self.devices, "incidents": [], "health": {}, "hosts": []}


def branch(**over):
    return {"ts": int(time.time()), "health": {"down": 0, "degraded": 0}, "gateway": "up", **over}


class _Console(FreshDB):
    """A real console handler on a free port, with this agent pointed at it."""

    def setUp(self):
        super().setUp()
        self._reset_cache()
        self.addCleanup(self._reset_cache)
        # the licence tests leave an expired licence behind; the API must be open here
        p = mock.patch.object(licensing, "allows", return_value=True)
        p.start()
        self.addCleanup(p.stop)
        self.httpd, _ = webui.serve(FakeScanner(), port=18790, open_browser=False)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.addCleanup(self.httpd.server_close)
        self.addCleanup(self.httpd.shutdown)
        for name, value in (("BASE", f"http://127.0.0.1:{self.httpd.dashboard_port}"),
                            ("TOKEN", apitokens.create("t", "read"))):
            p = mock.patch.object(agent, name, value)
            p.start()
            self.addCleanup(p.stop)

    @staticmethod
    def _reset_cache():
        sites._OVERVIEW_CACHE.update(ts=0.0, rows=None)



class AgentAgainstConsole(_Console):
    def summary(self):
        return agent.summarise({}, [], agent._request("/api/v1/sites"))

    def test_sites_api_includes_the_corporate_office(self):
        self.store.save_branch("Hotel A", branch())
        kinds = [r["kind"] for r in agent._request("/api/v1/sites")["branches"]]
        self.assertEqual(kinds, ["corp", "hotel"])

    def test_healthy_estate_has_no_worst_site(self):
        self.store.save_branch("Hotel A", branch())
        self.assertIsNone(self.summary()["worst_site"])

    def test_gateway_down_is_the_worst_site(self):
        self.store.save_branch("Hotel A", branch(health={"down": 9}))
        self.store.save_branch("Hotel B", branch(gateway="down", incidents=[{"severity": "critical"}]))
        self.assertEqual(self.summary()["worst_site"], "Hotel B:gateway down; 1 open (1 critical)")

    def test_silent_site_is_reported(self):
        self.store.save_branch("Hotel A", branch(ts=int(time.time()) - 7260))
        self.assertEqual(self.summary()["worst_site"], "Hotel A:not reporting for 121 min")

    def test_sick_corporate_office_is_reported(self):
        with mock.patch.object(FakeScanner, "corp_health", {"down": 2}):
            self.assertIn(":2 down", self.summary()["worst_site"])

    def test_trend_row_survives_a_comma_in_the_site_name(self):
        self.store.save_branch("Hotel A, Mysuru", branch(gateway="down"))
        with tempfile.TemporaryDirectory() as out, contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(agent.cmd_snapshot(Namespace(out=out, keep_days=14, webhook="")), 0)
            with open(os.path.join(out, "trend.csv"), encoding="utf-8", newline="") as f:
                header, row = list(csv.reader(f))
        self.assertEqual(len(row), len(header))
        self.assertEqual(row[-1], "Hotel A, Mysuru:gateway down")

    def test_check_never_prints_any_of_the_token(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(agent.cmd_check(Namespace()), 0)
        self.assertNotIn("nsk_", buf.getvalue())

    def call(self, tool, **args):
        result = asyncio.run(agent.build_server().call_tool(tool, args))
        content = getattr(result, "content", result)
        return json.loads(content[0].text)

    @unittest.skipUnless(HAS_MCP, "mcp SDK not installed")
    def test_down_device_beyond_the_row_limit_is_found(self):
        doc = self.call("prahari_devices", state="down")
        self.assertEqual([d["ip"] for d in doc["data"]], ["10.0.0.55"])

    @unittest.skipUnless(HAS_MCP, "mcp SDK not installed")
    def test_unreachable_console_is_explained(self):
        with mock.patch.object(agent, "BASE", "http://127.0.0.1:9"):
            doc = self.call("prahari_health")
        self.assertFalse(doc["ok"])
        self.assertIn("cannot reach", doc["error"])



class FakeSarvam(http.server.BaseHTTPRequestHandler):
    seen = []
    reply = {"choices": [{"message": {"content": "10.0.0.55 is down.", "reasoning_content": "..."}}]}
    status = 200

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        FakeSarvam.seen.append({"key": self.headers.get("api-subscription-key"), "body": body})
        data = json.dumps(FakeSarvam.reply).encode()
        self.send_response(FakeSarvam.status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass


class AskWithSarvam(_Console):
    def setUp(self):
        super().setUp()
        FakeSarvam.seen, FakeSarvam.status = [], 200
        FakeSarvam.reply = {"choices": [{"message": {"content": "10.0.0.55 is down."}}]}
        srv = http.server.HTTPServer(("127.0.0.1", 0), FakeSarvam)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        p = mock.patch.object(agent, "SARVAM_URL", f"http://127.0.0.1:{srv.server_port}/v1/chat/completions")
        p.start()
        self.addCleanup(p.stop)
        p = mock.patch.dict(os.environ, {"SARVAM_API_KEY": "sk_test"})
        p.start()
        self.addCleanup(p.stop)

    def ask(self, *question):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = agent.cmd_ask(Namespace(question=list(question)))
        return code, out.getvalue(), err.getvalue()

    def test_answer_comes_from_live_data_and_the_token_stays_home(self):
        self.store.save_branch("Hotel B", branch(gateway="down"))
        code, out, _ = self.ask("Is", "anything down?")
        self.assertEqual((code, out.strip()), (0, "10.0.0.55 is down."))
        sent = FakeSarvam.seen[0]
        self.assertEqual(sent["key"], "sk_test")
        text = json.dumps(sent["body"])
        self.assertIn("Question: Is anything down?", text)
        self.assertIn("10.0.0.55", text)
        self.assertIn("Hotel B", text)
        self.assertIn("gateway down", text)
        self.assertNotIn(agent.TOKEN, text)
        self.assertNotIn("nsk_", text)

    def test_missing_key_sends_nothing(self):
        with mock.patch.dict(os.environ, {"SARVAM_API_KEY": ""}):
            code, _, err = self.ask("hi")
        self.assertEqual(code, 1)
        self.assertIn("SARVAM_API_KEY is not set", err)
        self.assertEqual(FakeSarvam.seen, [])

    def test_out_of_credit_is_explained(self):
        FakeSarvam.status = 402
        code, _, err = self.ask("hi")
        self.assertEqual(code, 1)
        self.assertIn("out of credit", err)
        self.assertNotIn("sk_test", err)

    def test_reasoning_only_reply_is_not_shown_as_an_answer(self):
        FakeSarvam.reply = {"choices": [{"message": {"content": None, "reasoning_content": "thinking"}}]}
        code, out, err = self.ask("hi")
        self.assertEqual((code, out), (1, ""))
        self.assertIn("no answer", err)

    def test_unreachable_console_is_told_to_sarvam_not_hidden(self):
        with mock.patch.object(agent, "BASE", "http://127.0.0.1:9"):
            self.ask("hi")
        text = json.dumps(FakeSarvam.seen[0]["body"])
        self.assertIn("cannot reach", text)


class SettingsFile(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = pathlib.Path(tmp.name)

    def load(self, text, **environ):
        (self.dir / "prahari.env").write_text(text, encoding="utf-8-sig")
        with mock.patch.dict(os.environ, environ, clear=True):
            agent.load_config(self.dir)
            return dict(os.environ)

    def test_file_fills_gaps_and_the_environment_wins(self):
        env = self.load('# note\nPRAHARI_URL="http://file:8777"\nPRAHARI_TOKEN = nsk_a=b\n',
                        PRAHARI_URL="http://env:8777")
        self.assertEqual(env, {"PRAHARI_URL": "http://env:8777", "PRAHARI_TOKEN": "nsk_a=b"})

    def test_other_names_and_blank_values_are_ignored(self):
        self.assertEqual(self.load("PATH=/evil\nPRAHARI_TIMEOUT=\n# PRAHARI_TOKEN=x\n"), {})

    def test_no_file_is_fine(self):
        self.assertIsNone(agent.load_config(self.dir))

    def test_init_never_overwrites(self):
        out = io.StringIO()
        with mock.patch.object(agent, "_app_dir", return_value=self.dir), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            self.assertEqual(agent.cmd_init(Namespace()), 0)
            (self.dir / "prahari.env").write_text("PRAHARI_TOKEN=nsk_mine\n", encoding="utf-8")
            self.assertEqual(agent.cmd_init(Namespace()), 2)
        self.assertIn("nsk_mine", (self.dir / "prahari.env").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
