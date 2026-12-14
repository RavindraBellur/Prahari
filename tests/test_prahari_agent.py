"""tools/prahari_agent.py against the real /api/v1 handler, with a stand-in scanner."""
import asyncio
import contextlib
import csv
import importlib.util
import io
import json
import os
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


class AgentAgainstConsole(FreshDB):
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


if __name__ == "__main__":
    unittest.main()
