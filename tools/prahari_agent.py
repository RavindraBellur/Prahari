#!/usr/bin/env python3
"""
prahari_agent.py — one file, three jobs, no other file needed.

  prahari_agent.py serve                 MCP connector over stdio (default)
  prahari_agent.py check                 is the console reachable, is the token good
  prahari_agent.py snapshot --out DIR    write a timestamped snapshot + trend.csv
  prahari_agent.py ask ["question"]      answer from live data with Sarvam AI (no question: chat)

  prahari_agent.py init                  write a prahari.env settings file to fill in

Config (environment, or a prahari.env file beside this script/exe; the environment wins):
  PRAHARI_URL           console base URL, default http://127.0.0.1:8777
  PRAHARI_TOKEN         API token nsk_...  — run.bat --api-token-create noc-agent --api-token-scope read
  PRAHARI_TIMEOUT       seconds per request, default 15
  PRAHARI_INSECURE_TLS  1 to accept a self-signed cert (LAN/Tailscale only)
  PRAHARI_ALLOW_WRITE   1 to enable the single write tool (close/ack an incident)
  PRAHARI_MAX_ITEMS     max rows per tool response, default 40
  SARVAM_API_KEY        for `ask` only: key from indus.sarvam.ai -> API Keys
  SARVAM_MODEL          for `ask`, default sarvam-105b

Build a Windows .exe from this file (run on Windows, not here):
  python prahari_agent.py build-exe --run

Design
  * `check` and `snapshot` are stdlib-only; the MCP SDK is imported lazily by
    `serve`, so a broken install still diagnoses itself.
  * Every tool returns compact JSON with "_source" and "_read_at" (UTC) so the
    caller can judge freshness and tag the evidence.
  * Lists are trimmed with total/returned so one call cannot flood a context.
  * The token is never logged, echoed, or placed in an error message.
"""

from __future__ import annotations

import argparse
import csv
import functools
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

VERSION = "1.0.3"

GUIDE = r"""# Prahari agent — one file, everything in it

`prahari_agent.py` is the connector, the checker, the snapshotter, its own manual
and its own Windows build script. Nothing else needs to ship.

## Commands

    prahari_agent.py serve                 MCP connector over stdio (default)
    prahari_agent.py init                  write a prahari.env settings file to fill in
    prahari_agent.py check                 reachability + token + live summary
    prahari_agent.py snapshot --out DIR    snapshot + trend.csv into a synced folder
    prahari_agent.py ask ["question"]      answer from live data with Sarvam AI
    prahari_agent.py docs [--write FILE]   print this guide, or save it as markdown
    prahari_agent.py build-exe [--run]     write the Windows .bat that builds the exe

## 1. Get a token

On the Prahari PC, as administrator:

    run.bat --api-token-create noc-agent --api-token-scope read

The token (nsk_...) is shown once and stored as a SHA-256 hash. A write token is a
separate decision — see step 5.

## 2. Reachability

The console binds on your LAN. Whatever runs this file must route to it: run it on
the Prahari PC itself, on a machine inside that network, or over Tailscale at
https://<hub>.<tailnet>.ts.net:8777. Never port-forward 8777 to the internet —
Prahari's own security review ranks a publicly reachable dashboard as risk one.

## 3. Prove it works before wiring anything

    set PRAHARI_URL=http://10.0.0.5:8777
    set PRAHARI_TOKEN=nsk_...
    python prahari_agent.py check

Or keep the settings in a file instead of typing them each time:

    python prahari_agent.py init       (writes prahari.env beside this script or exe)
    notepad prahari.env                (fill in PRAHARI_URL and PRAHARI_TOKEN)
    icacls prahari.env /inheritance:r /grant:r "%USERNAME%:F"

The icacls line lets only your Windows account read the token. Never commit or email
prahari.env. A setting in the environment wins over the file.

One line tells you whether URL, token and licence are all good, plus how many
sites and open incidents the console reports. If it says licence, that is a
licence state and not a network fault — features and the API pause when a plan
lapses past its grace period.

## 4. Connect it to an agent

MCP client config (stdio):

    {
      "mcpServers": {
        "prahari": {
          "command": "python",
          "args": ["C:/path/to/prahari_agent.py", "serve"],
          "env": {
            "PRAHARI_URL": "http://10.0.0.5:8777",
            "PRAHARI_TOKEN": "nsk_...",
            "PRAHARI_ALLOW_WRITE": "0"
          }
        }
      }
    }

Tools exposed: prahari_health, prahari_incidents, prahari_devices, prahari_sites,
prahari_reports, prahari_traffic, prahari_close_incident (write scope only).

Every response carries _source: "prahari" and _read_at (UTC), so the agent can
quote freshness. Lists are trimmed with total/returned so one call cannot flood a
context window. The token is never logged or echoed.

## 5. Write scope, last

    run.bat --api-token-create noc-agent-w --api-token-scope write
    set PRAHARI_ALLOW_WRITE=1

That enables exactly one write: closing or acknowledging an incident. Prahari
exposes no failover, ACL or PoE API, so the agent's autonomy ends where Prahari's
does. Keep it at 0 until the read path has proved itself.

## 6. Snapshots for trend

    python prahari_agent.py snapshot --out "C:/Prahari/snapshots" --keep-days 14

Writes snap_<timestamp>.json and appends a row to trend.csv:

    captured_at,devices_total,up,degraded,down,unknown,open_incidents,sites_total,worst_site

Keep snapshots on a local disk or a company share, not a personal cloud drive: each
file holds the full device list, IP addresses and incident history.

Every 15 minutes (Windows):

    schtasks /create /tn "Prahari snapshot" /sc minute /mo 15 /tr ^
      "python C:/prahari/prahari_agent.py snapshot --out C:/prahari/snapshots"

Add --webhook <url> to also POST the one-line summary. Prefer the PRAHARI_TOKEN
environment variable over any flag, so the token stays out of task definitions.

## 6b. Ask Sarvam AI instead of Claude

`ask` needs no MCP and no Claude: it reads the console with the same read token, sends a
compact summary (health, open incidents, devices that are down or degraded, sites) and your
question to Sarvam AI, and prints the answer. Ask in English, Kannada, Hindi or any language
Sarvam reads; it answers in the same language.

    set SARVAM_API_KEY=sk_...          (indus.sarvam.ai -> API Keys)
    python prahari_agent.py ask "Is anything down?"
    python prahari_agent.py ask        (chat: one question after another, blank line quits)

What leaves the network: that summary (device names, IP addresses, incident titles) goes to
Sarvam with each question. The Prahari token never does. Each question costs Sarvam credit,
mostly for the model's reasoning (roughly 2,000-6,000 tokens).

## 7. Build a single .exe

Run ON WINDOWS (PyInstaller cannot cross-compile):

    python prahari_agent.py build-exe --run

Without --run it only writes build_prahari_exe.bat, to run yourself. Do not build with
--collect-all mcp: it pulls in mcp.cli, which exits when typer is missing and stops the build.

The result is dist\prahari-agent.exe — unsigned, so SmartScreen warns once. Then
the client config above uses "command": "C:/path/to/prahari-agent.exe" and
"args": ["serve"]. With a prahari.env beside the exe, the "env" block is not needed.

## 8. Settings

Set these in the environment or in prahari.env:

    PRAHARI_URL           default http://127.0.0.1:8777
    PRAHARI_TOKEN         nsk_..., required
    PRAHARI_TIMEOUT       seconds per request, default 15
    PRAHARI_INSECURE_TLS  1 accepts a self-signed cert (LAN/Tailscale only)
    PRAHARI_ALLOW_WRITE   1 enables prahari_close_incident
    PRAHARI_MAX_ITEMS     max rows per tool response, default 40
    SARVAM_API_KEY        for `ask`: Sarvam API key, required there
    SARVAM_MODEL          for `ask`: default sarvam-105b
    SARVAM_URL            for `ask`: default https://api.sarvam.ai/v1/chat/completions

## 9. Troubleshooting

    PRAHARI_TOKEN is not set      put it in prahari.env beside the script/exe, or in the client config env
    HTTP 401/403                  token wrong, revoked, or read-scope on a write call
    403 mentioning licence        plan lapsed past grace; features and API pause
    cannot reach ...              not on the LAN or tailnet; run it where it can route
    tool not listed               client not restarted after the config change
    traffic source: none          no NetFlow/sFlow export from the router; do not estimate
    devices show unknown          monitoring off, or device type not polled
    sites empty                   Prahari sends them under "branches"; this tool reads that key
    Corporate Office missing      Prahari 1.41.2 and earlier leave it out of the sites API; update Prahari
    worst site says "none"        every listed site is reporting, with no gateway, device or incident problem.
                                  It says nothing about a site that is not in the list
    ask: Sarvam HTTP 401/403      SARVAM_API_KEY wrong (real keys start sk_)
    ask: Sarvam HTTP 402/429      out of Sarvam credit, or too many questions at once
    close note not saved          this Prahari version ignores the note and closes outright; log the reason elsewhere

## 10. Security

Read token by default, write off by default, one write endpoint. The token is
never logged or placed in an error message. PRAHARI_INSECURE_TLS exists for
self-signed LAN certificates and must never be used across the public internet.
Everything returned is operational data from your own console; it leaves the
network only if the agent it feeds sends it somewhere.
"""

CONFIG_NAME = "prahari.env"

CONFIG_TEMPLATE = """\
# Settings for prahari_agent. Keep this file beside prahari_agent.py or prahari-agent.exe.
# It holds a token: never commit or email it. Let only your Windows account read it:
#   icacls prahari.env /inheritance:r /grant:r "%USERNAME%:F"

PRAHARI_URL=http://127.0.0.1:8777
PRAHARI_TOKEN=
PRAHARI_ALLOW_WRITE=0

# only for `ask`
SARVAM_API_KEY=
"""


def _app_dir() -> Path:
    """The folder this script, or the built exe, sits in."""
    return Path(sys.executable if getattr(sys, "frozen", False) else __file__).resolve().parent


def load_config(folder: Path) -> Path | None:
    """Fill gaps in the environment from prahari.env. Returns the file read, if any.

    Only the script's own folder is read, never the current directory: a prahari.env
    planted elsewhere could otherwise send the token to another address.
    """
    path = folder / CONFIG_NAME
    try:
        text = path.read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        return None
    for line in text.splitlines():
        key, eq, value = line.strip().partition("=")
        key, value = key.strip(), value.strip().strip("\"'")
        if eq and value and key.startswith(("PRAHARI_", "SARVAM_")) and not os.environ.get(key):
            os.environ[key] = value
    return path


CONFIG_FILE = load_config(_app_dir())

BASE = os.environ.get("PRAHARI_URL", "http://127.0.0.1:8777").rstrip("/")
TOKEN = os.environ.get("PRAHARI_TOKEN", "").strip()
TIMEOUT = float(os.environ.get("PRAHARI_TIMEOUT", "15"))
INSECURE = os.environ.get("PRAHARI_INSECURE_TLS", "0") == "1"
ALLOW_WRITE = os.environ.get("PRAHARI_ALLOW_WRITE", "0") == "1"
MAX_ITEMS = int(os.environ.get("PRAHARI_MAX_ITEMS", "40"))


class PrahariError(Exception):
    """A failure worth showing the caller verbatim, without leaking the token."""


# --------------------------------------------------------------------------- http


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _request(path: str, method: str = "GET", body: dict | None = None) -> Any:
    if not TOKEN:
        raise PrahariError(
            "PRAHARI_TOKEN is not set. Create one on the console with "
            "`run.bat --api-token-create noc-agent --api-token-scope read` and put it "
            "in prahari.env (see `init`) or the environment. No request was sent."
        )
    url = f"{BASE}{path}"
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Authorization", f"Bearer {TOKEN}")
    req.add_header("Accept", "application/json")
    if data:
        req.add_header("Content-Type", "application/json")

    ctx = None
    if url.startswith("https") and INSECURE:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT, context=ctx) as resp:
            raw = resp.read().decode("utf-8", "replace")
            return json.loads(raw) if raw.strip() else {}
    except urllib.error.HTTPError as e:
        detail = ""
        try:
            detail = e.read().decode("utf-8", "replace")[:400]
        except Exception:
            pass
        low = detail.lower()
        if "licen" in low:
            hint = (
                " The console mentions a licence. After a plan lapses and its 7-day grace, "
                "scanning, SNMP detail, sensors, topology, AI, config backup, SSO and the API "
                "pause — this is a licence state, not a network fault. Check the plan before "
                "diagnosing anything."
            )
        elif e.code in (401, 403):
            hint = (
                " The token is missing, wrong, revoked, or lacks the required scope. "
                "Re-mint it on the console; a read token cannot call write endpoints."
            )
        elif e.code == 404:
            hint = " This console version may not serve that endpoint. Check the Prahari version."
        else:
            hint = ""
        raise PrahariError(f"{method} {path} → HTTP {e.code}.{hint} {detail}".strip())
    except urllib.error.URLError as e:
        raise PrahariError(
            f"{method} {path} → cannot reach {BASE} ({e.reason}). The console is on your "
            "LAN: this process must run where it can route to it (same network, VPN, or "
            "Tailscale). No data was returned."
        )


def _rows(payload: Any, keys: tuple[str, ...] = ("branches", "sites", "items", "devices", "incidents", "hosts", "data", "rows", "locations")) -> list:
    """Find the list inside a response. Prahari sends sites under "branches"."""
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        for k in keys:
            if isinstance(payload.get(k), list):
                return payload[k]
    return []


def _items(payload: Any) -> tuple[list, int]:
    rows = _rows(payload)
    return rows[:MAX_ITEMS], len(rows)


def _out(payload: Any, **extra: Any) -> str:
    doc: dict[str, Any] = {"_source": "prahari", "_read_at": _now()}
    doc.update(extra)
    doc["data"] = payload
    return json.dumps(doc, indent=2, default=str)


def _guard(fn):
    """Return failures as the tool's *result*, not as an exception.

    MCP 2.3.0 turns a raised exception into a bare "Error executing tool", so the
    model never sees "console unreachable" or "licence lapsed". A returned payload
    always reaches it.
    """

    @functools.wraps(fn)
    def wrapper(*a, **k):
        try:
            return fn(*a, **k)
        except PrahariError as e:
            return json.dumps(
                {"_source": "prahari", "_read_at": _now(), "ok": False, "error": str(e),
                 "hint": "Report this gap plainly. Do not substitute a guess for the missing data."},
                indent=2)
        except Exception as e:  # unexpected — still show it rather than swallow it
            return json.dumps(
                {"_source": "prahari", "_read_at": _now(), "ok": False,
                 "error": f"{type(e).__name__}: {e}"}, indent=2)

    return wrapper


# --------------------------------------------------------------- snapshot pieces


def summarise(state, incidents, sites) -> dict:
    dev = _rows(state, ("devices", "items"))
    counts = {"up": 0, "degraded": 0, "down": 0, "unknown": 0}
    for d in dev:
        s = str(d.get("state", "unknown")).lower()
        counts[s if s in counts else "unknown"] += 1

    inc = _rows(incidents, ("incidents", "items"))
    sev: dict[str, int] = {}
    for i in inc:
        s = str(i.get("severity", "unknown")).lower()
        sev[s] = sev.get(s, 0) + 1

    st = _rows(sites)
    worst = None
    worst_key = None
    for s in st:
        key, label = _site_burden(s)
        if any(key) and (worst_key is None or key > worst_key):
            worst_key = key
            worst = f"{s.get('site') or s.get('name') or s.get('location')}:{label}"

    return {
        "captured_at": _now(),
        "devices_total": len(dev),
        "devices": counts,
        "open_incidents": len(inc),
        "incidents_by_severity": sev,
        "sites_total": len(st),
        "worst_site": worst,
    }


def _site_burden(s: dict) -> tuple[tuple, str]:
    """Rank one site row and say why. An all-zero key means nothing is wrong there.

    In Prahari's /api/v1/sites, "health" is a dict of counts ({"down": 3, ...}),
    "incidents" is a list, "gateway" is a state word, and "online" is False when the
    site has stopped reporting. A site that is cut off outranks one with sick devices.
    """
    health = s.get("health")
    word = health.lower() if isinstance(health, str) else ""
    counts = health if isinstance(health, dict) else {}

    def num(name: str) -> int:
        try:
            return int(counts.get(name) or 0)
        except (TypeError, ValueError):
            return 0

    down, degraded = num("down"), num("degraded")
    incidents = s.get("incidents")
    incidents = incidents if isinstance(incidents, list) else []
    opened = max(len(incidents), num("open_incidents"))
    critical = max(num("critical"), sum(
        1 for i in incidents if isinstance(i, dict) and str(i.get("severity", "")).lower() == "critical"))
    gateway = str(s.get("gateway") or "").lower()

    rank, why = 0, []
    if s.get("online") is False:
        rank = 3
        age = s.get("age")
        why.append(f"not reporting for {int(age) // 60} min" if isinstance(age, (int, float)) else "not reporting")
    if gateway == "down" or word in ("down", "critical", "offline"):
        rank = 3
        why.append("gateway down" if gateway == "down" else word)
    if down or critical:
        rank = max(rank, 2)
    if degraded or opened or gateway == "degraded" or word in ("degraded", "warning"):
        rank = max(rank, 1)
    if gateway == "degraded":
        why.append("gateway degraded")
    if word in ("degraded", "warning"):
        why.append(word)
    if down:
        why.append(f"{down} down")
    if degraded:
        why.append(f"{degraded} degraded")
    if opened:
        why.append(f"{opened} open" + (f" ({critical} critical)" if critical else ""))
    elif critical:
        why.append(f"{critical} critical")
    return (rank, critical, down, opened, degraded), "; ".join(why)


def _prune(out: Path, keep_days: int) -> int:
    cutoff = time.time() - keep_days * 86400
    n = 0
    for f in out.glob("snap_*.json"):
        if f.stat().st_mtime < cutoff:
            f.unlink()
            n += 1
    return n


def _post_json(url: str, payload: dict, timeout: float = 10) -> None:
    body = json.dumps({"text": "Prahari " + json.dumps(payload, sort_keys=True)}).encode()
    req = urllib.request.Request(url, data=body, method="POST")
    req.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(req, timeout=timeout):
        pass


def cmd_snapshot(a: argparse.Namespace) -> int:
    try:
        state = _request("/api/v1/state")
        incidents = _request("/api/v1/incidents?state=open")
        sites = _request("/api/v1/sites")
    except PrahariError as e:
        print(f"{e}\nNothing was written.", file=sys.stderr)
        return 1

    summary = summarise(state, incidents, sites)
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)

    stamp = summary["captured_at"].replace(":", "").replace("-", "")[:15]
    snap = out / f"snap_{stamp}.json"
    snap.write_text(json.dumps({"summary": summary, "state": state,
                                "incidents": incidents, "sites": sites}, indent=2), encoding="utf-8")

    trend = out / "trend.csv"
    new = not trend.exists()
    with trend.open("a", encoding="utf-8", newline="") as f:
        row = csv.writer(f, lineterminator="\n")      # quotes a site name containing a comma
        if new:
            row.writerow(["captured_at", "devices_total", "up", "degraded", "down", "unknown",
                          "open_incidents", "sites_total", "worst_site"])
        d = summary["devices"]
        row.writerow([
            summary["captured_at"], summary["devices_total"], d["up"], d["degraded"],
            d["down"], d["unknown"], summary["open_incidents"], summary["sites_total"],
            summary["worst_site"] or "",
        ])

    removed = _prune(out, a.keep_days)

    if a.webhook:
        try:
            _post_json(a.webhook, summary)
        except Exception as e:
            print(f"Webhook failed (snapshot still written): {e}", file=sys.stderr)

    print(json.dumps({"wrote": str(snap), "pruned": removed, "summary": summary}, indent=2))
    return 0


def cmd_check(_: argparse.Namespace) -> int:
    print(f"prahari_agent {VERSION}\n  config:  {CONFIG_FILE or 'environment only'}\n  console: {BASE}\n  token:   {'set' if TOKEN else 'MISSING'}"
          f"\n  write:   {'enabled' if ALLOW_WRITE else 'disabled'}")
    try:
        health = _request("/api/v1/health")
        sites = _request("/api/v1/sites")
        incidents = _request("/api/v1/incidents?state=open")
    except PrahariError as e:
        print(f"\nFAILED: {e}")
        return 1
    s = summarise({}, incidents, sites)
    print(f"\nOK — health: {json.dumps(health)[:200]}")
    print(f"  sites: {s['sites_total']}  worst: {s['worst_site'] or 'none'}")
    print(f"  open incidents: {s['open_incidents']} {json.dumps(s['incidents_by_severity'])}")
    return 0


# ------------------------------------------------------------------ mcp surface


def build_server():
    """Import the MCP SDK lazily so check/snapshot work without it."""
    try:
        from mcp.server.mcpserver import MCPServer
    except ImportError as e:  # pragma: no cover
        raise SystemExit(
            "The MCP SDK is not installed, so `serve` cannot start.\n"
            "  pip install mcp\n"
            "`check` and `snapshot` still work without it.\n"
            f"({e})"
        )

    server = MCPServer(
        name="prahari",
        instructions=(
            "Prahari network operations console. Read state, open incidents, devices, sites "
            "and reliability reports from the LAN console. Data is at most one poll interval "
            "old (60s by default). Never present a figure from here as newer than its "
            "_read_at stamp, and never infer bandwidth when traffic reports source=none."
        ),
    )

    @server.tool(description="Health summary of the whole console — good first call for 'is anything wrong'.")
    @_guard
    def prahari_health() -> str:
        return _out(_request("/api/v1/health"))

    @server.tool(description="Incidents with Prahari's own rule-based diagnosis. state='open' for live problems, 'all' for history.")
    @_guard
    def prahari_incidents(state: str = "open", limit: int = 40) -> str:
        q = {} if state in ("all", "") else {"state": state}
        payload = _request("/api/v1/incidents" + ("?" + urllib.parse.urlencode(q) if q else ""))
        rows, total = _items(payload)
        rows = rows[: max(1, min(limit, MAX_ITEMS))]
        return _out(rows, total=total, returned=len(rows), state_filter=state or "all")

    @server.tool(description="Device inventory with state, latency, loss and ports. Filter with state='down' or 'degraded'.")
    @_guard
    def prahari_devices(state: str = "", limit: int = 40) -> str:
        payload = _request("/api/v1/devices")
        all_rows = _rows(payload)          # filter the whole inventory, never a page of it
        counts: dict[str, int] = {}
        for r in all_rows:
            k = str(r.get("state", "unknown")).lower()
            counts[k] = counts.get(k, 0) + 1
        matched = all_rows
        if state:
            matched = [r for r in all_rows if str(r.get("state", "")).lower() == state.lower()]
        cap = max(1, min(limit, MAX_ITEMS))
        shown = matched[:cap]
        return _out(shown, total=len(all_rows), matched=len(matched), returned=len(shown),
                    state_filter=state or "all", state_counts=counts,
                    truncated=len(matched) > len(shown))

    @server.tool(description="Branch/site roll-up. Prahari returns these under 'branches'. Prahari 1.41.2 and earlier leave the Corporate Office out, so read the notes field before concluding anything.")
    @_guard
    def prahari_sites() -> str:
        payload = _request("/api/v1/sites")
        rows, total = _items(payload)
        notes: list[str] = []
        has_corp = any(str(r.get("kind", "")).lower() == "corp" for r in rows)
        if not has_corp:
            notes.append(
                "The Corporate Office is not in this response: Prahari 1.41.2 and earlier leave it out "
                "of the sites API. These are the branches only. Use prahari_health, prahari_devices "
                "and prahari_incidents for the Corporate Office."
            )
        if isinstance(payload, dict) and payload.get("enabled") is False:
            notes.append("The hub is not enabled on this console, so branch rows may be absent too.")
        extra: dict[str, Any] = {"total": total, "returned": len(rows)}
        if notes:
            extra["notes"] = notes
        if isinstance(payload, dict):
            for k in ("is_hub", "enabled", "expect_minutes", "totals"):
                if k in payload:
                    extra[k] = payload[k]
        return _out(rows, **extra)

    @server.tool(description="Availability, MTTR and incidents by severity over a window. For trend questions, not for 'is it down now'.")
    @_guard
    def prahari_reports(hours: int = 168) -> str:
        return _out(_request(f"/api/v1/reports?hours={int(hours)}"), window_hours=int(hours))

    @server.tool(description="Per-device internet usage. If it reports source='none', there is no flow export — say so, never estimate bandwidth.")
    @_guard
    def prahari_traffic() -> str:
        return _out(_request("/api/v1/traffic"))

    @server.tool(description="Close one incident. Write scope only; refused unless PRAHARI_ALLOW_WRITE=1. In this Prahari version close and acknowledge are the same action and any note is discarded — log the reason in the ticket or the incident timeline instead.")
    @_guard
    def prahari_close_incident(incident_id: str, note: str = "") -> str:
        if not ALLOW_WRITE:
            raise PrahariError(
                "Write is disabled on this connector (PRAHARI_ALLOW_WRITE is not 1). "
                "Nothing was sent. Present this as a runbook step for a human instead."
            )
        if not incident_id or not str(incident_id).strip():
            raise PrahariError("incident_id is required. Nothing was sent.")
        body = {"note": note} if note else {}
        result = _request(f"/api/v1/incidents/{urllib.parse.quote(str(incident_id))}/close", "POST", body)
        return _out(result, action="close_incident", incident_id=incident_id,
                    note_persisted=False,
                    warning=("This Prahari version ignores the note and treats acknowledge as a full "
                             "close, so the incident is now closed and the text was not stored. "
                             "Record the reason in the ticket or the incident timeline."))

    return server


def cmd_serve(_: argparse.Namespace) -> int:
    if not TOKEN:
        print(
            "PRAHARI_TOKEN is not set. Create one on the console:\n"
            "  run.bat --api-token-create noc-agent --api-token-scope read\n"
            "then set PRAHARI_TOKEN=nsk_... and PRAHARI_URL=http://<prahari-pc>:8777\n"
            "in prahari.env (`init` writes one) or in the environment",
            file=sys.stderr,
        )
        return 2
    build_server().run("stdio")
    return 0


# ------------------------------------------------------------------ ask (Sarvam)

SARVAM_URL = os.environ.get("SARVAM_URL", "https://api.sarvam.ai/v1/chat/completions")
SARVAM_MODEL = os.environ.get("SARVAM_MODEL", "sarvam-105b")
SARVAM_TIMEOUT = float(os.environ.get("SARVAM_TIMEOUT", "120"))
CONTEXT_CHARS = 16000

ASK_SYSTEM = (
    "You are the network assistant for an IT team. You answer only from the Prahari data "
    "supplied with each question: live health, open incidents, devices that are down or "
    "degraded, and sites. Prahari is the team's own network monitor. Rules: never invent a "
    "device, IP address, number or cause that is not in the data; when the data cannot answer, "
    "say so and say what to check in the Prahari dashboard. Use Prahari's own diagnosis when an "
    "incident has one. Mention how old the data is when it matters. If a part of the data has an "
    "\"error\", say that part could not be read. Keep answers short and practical: what is "
    "wrong, where, and what to check first. Reply in the language of the question."
)


def _clip(v: Any, n: int = 200) -> Any:
    return v[:n] if isinstance(v, str) else v


def gather() -> dict:
    """A compact picture of the console for a language model; a failed part says so."""
    ctx: dict[str, Any] = {"read_at_utc": _now()}

    def part(name: str, fn) -> None:
        try:
            ctx[name] = fn()
        except PrahariError as e:
            ctx[name] = {"error": str(e)[:300]}

    part("health", lambda: _request("/api/v1/health"))

    def incidents() -> dict:
        rows = _rows(_request("/api/v1/incidents?state=open"))
        keep = ("id", "title", "severity", "device_name", "device_ip", "device_type",
                "opened_human", "last_state", "last_latency", "last_loss")
        dkeep = ("category_label", "confidence", "root_cause", "user_impact")

        def one(r: dict) -> dict:
            item = {k: _clip(r.get(k)) for k in keep if r.get(k) not in (None, "", [])}
            d = r.get("diagnosis") if isinstance(r.get("diagnosis"), dict) else {}
            diag = {k: _clip(d.get(k), 300) for k in dkeep if d.get(k) not in (None, "", [])}
            for k in ("evidence", "recommended_actions"):
                if isinstance(d.get(k), list) and d[k]:
                    diag[k] = [_clip(x, 200) for x in d[k][:4]]
            if diag:
                item["prahari_diagnosis"] = diag
            return item

        return {"open": len(rows), "items": [one(r) for r in rows[:30]]}

    part("open_incidents", incidents)

    def devices() -> dict:
        rows = _rows(_request("/api/v1/devices"))
        counts: dict[str, int] = {}
        for r in rows:
            k = str(r.get("state", "unknown")).lower()
            counts[k] = counts.get(k, 0) + 1
        keep = ("ip", "label", "hostname", "type_label", "vendor", "state", "latency_ms",
                "loss_pct", "is_gateway")
        bad = [r for r in rows if str(r.get("state", "")).lower() in ("down", "degraded")]
        return {"total": len(rows), "by_state": counts, "down_or_degraded": [
            {k: _clip(r.get(k)) for k in keep if r.get(k) not in (None, "", [])} for r in bad[:40]]}

    part("devices", devices)

    def site_rows() -> list:
        out = []
        for row in _rows(_request("/api/v1/sites"))[:40]:
            _, why = _site_burden(row)
            out.append({"name": row.get("name"), "kind": row.get("kind"), "online": row.get("online"),
                        "minutes_since_report": int(row.get("age") or 0) // 60,
                        "gateway": row.get("gateway"), "devices": row.get("devices"),
                        "problems": why or "none"})
        return out

    part("sites", site_rows)
    return ctx


def _context_text(ctx: dict) -> str:
    text = json.dumps(ctx, separators=(",", ":"), default=str)
    if len(text) > CONTEXT_CHARS:
        text = text[:CONTEXT_CHARS] + " ...(cut to fit; ask about one site or device for detail)"
    return text


def sarvam_chat(messages: list[dict]) -> str:
    key = os.environ.get("SARVAM_API_KEY", "").strip()
    if not key:
        raise PrahariError("SARVAM_API_KEY is not set. Create a key at indus.sarvam.ai -> API Keys "
                           "and set it in this window. Nothing was sent.")
    body = json.dumps({"model": SARVAM_MODEL, "messages": messages, "max_tokens": 6000,
                       "temperature": 0.2}).encode()
    req = urllib.request.Request(SARVAM_URL, data=body, method="POST")
    req.add_header("Content-Type", "application/json")
    req.add_header("api-subscription-key", key)
    try:
        with urllib.request.urlopen(req, timeout=SARVAM_TIMEOUT) as resp:
            doc = json.loads(resp.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        hint = {401: " The Sarvam key is wrong (real keys start sk_).",
                403: " The Sarvam key is wrong or not allowed for this model.",
                402: " The Sarvam account is out of credit.",
                429: " Too many requests or out of credit; wait a minute."}.get(e.code, "")
        raise PrahariError(f"Sarvam HTTP {e.code}.{hint}")
    except urllib.error.URLError as e:
        raise PrahariError(f"Cannot reach Sarvam ({e.reason}). This PC needs internet access to api.sarvam.ai.")
    choice = (doc.get("choices") or [{}])[0]
    answer = ((choice.get("message") or {}).get("content") or "").strip()
    if not answer:
        raise PrahariError("Sarvam returned no answer (it may have used its whole budget on reasoning). "
                           "Ask a narrower question.")
    return answer


def cmd_ask(a: argparse.Namespace) -> int:
    question = " ".join(a.question).strip()
    history: list[dict] = []
    chat = not question
    if chat:
        print(f"prahari_agent {VERSION} - ask Sarvam about {BASE}. Blank line or Ctrl+C quits.")
    while True:
        if chat:
            try:
                question = input("\nYou: ").strip()
            except (EOFError, KeyboardInterrupt):
                print()
                return 0
            if not question:
                return 0
        if not TOKEN:
            print("PRAHARI_TOKEN is not set. Nothing was sent.", file=sys.stderr)
            return 2
        ctx = gather()
        messages = [{"role": "system", "content": ASK_SYSTEM}] + history[-6:] + [
            {"role": "user", "content": f"Prahari data now:\n{_context_text(ctx)}\n\nQuestion: {question}"}]
        try:
            answer = sarvam_chat(messages)
        except PrahariError as e:
            print(f"FAILED: {e}", file=sys.stderr)
            if not chat:
                return 1
            continue
        print(("\nSarvam: " if chat else "") + answer)
        if not chat:
            return 0
        history += [{"role": "user", "content": question}, {"role": "assistant", "content": answer}]


def cmd_init(_: argparse.Namespace) -> int:
    path = _app_dir() / CONFIG_NAME
    try:
        with path.open("x", encoding="utf-8") as f:
            f.write(CONFIG_TEMPLATE)
    except FileExistsError:
        print(f"{path} already exists; left as it is.", file=sys.stderr)
        return 2
    if os.name != "nt":
        path.chmod(0o600)
    print(f"Wrote {path}\nFill in PRAHARI_URL and PRAHARI_TOKEN, then run `check`.")
    return 0


def cmd_docs(a: argparse.Namespace) -> int:
    if a.write:
        p = Path(a.write)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(GUIDE, encoding="utf-8")
        print(f"Wrote {p} ({len(GUIDE)} bytes)")
    else:
        print(GUIDE)
    return 0


BAT = r"""@echo off
REM Build prahari-agent.exe from prahari_agent.py — run ON WINDOWS.
REM PyInstaller cannot cross-compile, so the exe must be built where it will run.
setlocal
where python >nul 2>nul || (echo Python not found. Install 3.10+ and tick "Add to PATH". & exit /b 1)
python --version
python -m pip install --upgrade pip >nul
python -m pip install --upgrade pyinstaller mcp || (echo pip failed. & exit /b 1)
REM Not --collect-all mcp: that imports mcp.cli, which exits without typer and fails the build.
python -m PyInstaller --onefile --clean --noconfirm --name prahari-agent ^
  --collect-submodules mcp.server --collect-submodules mcp.shared --collect-submodules anyio ^
  --hidden-import mcp.server.mcpserver --exclude-module mcp.cli prahari_agent.py || (echo Build failed. & exit /b 1)
dist\prahari-agent.exe --version || (echo Built but did not run - try --onedir instead of --onefile. & exit /b 1)
echo.
echo Done: dist\prahari-agent.exe
echo   verify first:  dist\prahari-agent.exe check
echo   MCP config:    "command": "C:\\path\\to\\prahari-agent.exe", "args": ["serve"]
echo   unsigned exe:  SmartScreen warns once on first run
endlocal
"""


def cmd_build(a: argparse.Namespace) -> int:
    out = Path(a.dir) / "build_prahari_exe.bat"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(BAT, encoding="utf-8", newline="\r\n")
    print(f"Wrote {out}")
    if not a.run:
        print("Run it on Windows, or re-run with --run to execute it here.")
        return 0
    if os.name != "nt":
        print(
            "Not Windows, so the .bat cannot run here. Copy it and prahari_agent.py into one "
            "folder on a Windows PC and run it there."
        )
        return 0
    import subprocess

    return subprocess.call([str(out)], shell=True)


# ------------------------------------------------------------------------ entry


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="prahari_agent", description="Prahari connector, checker and snapshotter in one file.")
    ap.add_argument("--version", action="version", version=f"prahari_agent {VERSION}")
    sub = ap.add_subparsers(dest="cmd")

    sub.add_parser("serve", help="run the MCP connector over stdio (default)")
    sub.add_parser("init", help="write a prahari.env settings file beside this script or exe")
    sub.add_parser("check", help="verify reachability and token, print a summary")

    kp = sub.add_parser("ask", help="answer a question from live data with Sarvam AI (no question: chat)")
    kp.add_argument("question", nargs="*", help='e.g. "Is anything down?"')

    dp = sub.add_parser("docs", help="print this guide, or save it as markdown")
    dp.add_argument("--write", default="", help="write the guide to this path instead of printing it")

    bp = sub.add_parser("build-exe", help="write the Windows .bat that builds a one-file exe")
    bp.add_argument("--dir", default=".", help="where to write build_prahari_exe.bat (default: here)")
    bp.add_argument("--run", action="store_true", help="execute the .bat (Windows only)")

    sp = sub.add_parser("snapshot", help="write a snapshot and append to trend.csv")
    sp.add_argument("--out", required=True, help="folder to write into (e.g. a Drive-synced folder)")
    sp.add_argument("--keep-days", type=int, default=14)
    sp.add_argument("--webhook", default="", help="optional: POST the summary here (Slack-style JSON)")

    a = ap.parse_args(argv)
    cmd = a.cmd or "serve"
    if cmd == "serve":
        return cmd_serve(a)
    if cmd == "init":
        return cmd_init(a)
    if cmd == "check":
        return cmd_check(a)
    if cmd == "ask":
        return cmd_ask(a)
    if cmd == "snapshot":
        return cmd_snapshot(a)
    if cmd == "docs":
        return cmd_docs(a)
    if cmd == "build-exe":
        return cmd_build(a)
    ap.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
