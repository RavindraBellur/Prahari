"""What this copy of Prahari may do: its licence.

A licence is a small JSON document signed with Ed25519 (the same primitive the updater uses):

    {"payload": "<compact JSON, exactly as signed>", "sig": "<base64 signature of the payload text>"}

    payload: v 1, id, customer, sites, edition "full", issued "YYYY-MM-DD", expires "YYYY-MM-DD",
             source "portal" | "file", optional machine (sha256 fingerprint; empty = any machine)

Where it comes from, first that applies:

  1. The Prahari portal. A copy connected with its organisation key gets its organisation's plan back,
     signed, with every report (portal-licence.json). The portal decides trial / paid / internal; the
     document carries the end date, so a site that loses internet keeps working until then.
  2. A licence file (licence.json) for a site that cannot reach the portal, issued with
     tools/make_licence.py and pasted on the Licence page or installed with --install-licence.
  3. A 30-day trial for a copy that has neither.

Then everything is on, or - after the end date and GRACE_DAYS more - only CORE: Prahari never goes dark.
It keeps watching the devices it knows and keeps alerting; scanning, SNMP detail, sensors, topology,
AI and the active features stop until a licence is back. Reporting to the portal never stops: it is how
a lapsed copy gets its renewed licence.

A clock wound back to dodge an end date is caught: the latest time ever seen is remembered (in the
database, with the trial start) and used for the test. Without the `cryptography` package no licence
can be verified, so such a copy stays on its trial and then on CORE - it does not fail open.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import platform
import time
import uuid

from .paths import DATA_DIR

# Public half of the Prahari licence key (private half: ~/.config/prahari-release/licence-signing-key.b64
# on the publisher's Mac, and the portal's LICENCE_KEY secret). Tests may replace it.
PUBLIC_KEY_B64 = "LHP1H4jridNk0EFjGG4IqE9o4ns2/RyUJhOTn+ODbHc="

LICENCE_PATH = os.path.join(DATA_DIR, "licence.json")
PORTAL_PATH = os.path.join(DATA_DIR, "portal-licence.json")

TRIAL_DAYS = 30
GRACE_DAYS = 7                       # the same grace the portal gives
CLOCK_TOLERANCE = 2 * 86400          # two days of clock drift are forgiven
DAY = 86400

CORE = frozenset({"uptime", "alerts", "history", "portal"})
FULL = CORE | frozenset({
    "discovery", "reports", "remote", "snmp", "bandwidth", "sensors", "sla_pdf", "ai",
    "remediation", "sso", "config_backup", "topology", "wifi", "api",
})

FEATURE_LABELS = {
    "uptime": "Uptime and latency monitoring", "alerts": "Alerts: email, Telegram, push",
    "history": "History and incidents", "portal": "Reporting to the Prahari portal",
    "discovery": "Network discovery and scanning", "reports": "Reports and exports",
    "remote": "Remote session launchers", "snmp": "SNMP identity, counters and switches",
    "bandwidth": "Who is using the internet", "sensors": "Sensors (http, tcp, dns, cert, snmp)",
    "sla_pdf": "SLA PDF", "ai": "Claude diagnosis and Ask AI",
    "remediation": "PoE power-cycle and factory-password check", "sso": "Single sign-on (OIDC)",
    "config_backup": "Device configuration backup", "topology": "Topology map (LLDP/CDP)",
    "wifi": "Wi-Fi counters", "api": "API tokens",
}

LICENSED, TRIAL, GRACE, EXPIRED, INVALID, CLOCK = "licensed", "trial", "grace", "expired", "invalid", "clock"


class LicenceError(RuntimeError):
    pass


def _now():
    return int(time.time())


def _end_of_day(text):
    """'2026-12-09' -> 23:59:59 UTC that day."""
    import calendar
    return calendar.timegm(time.strptime(str(text).strip() + " 23:59:59", "%Y-%m-%d %H:%M:%S"))


def _read(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return fh.read()
    except OSError:
        return None


def _write(path, data):
    tmp = path + ".tmp"
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)
        os.replace(tmp, path)
        return True
    except OSError:
        return False


def machine_fingerprint():
    """Stable id of this PC, used only by a licence file issued for one machine."""
    bits = [platform.node() or "", platform.machine() or ""]
    if os.name == "nt":
        try:
            import winreg
            key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography", 0,
                                 winreg.KEY_READ | winreg.KEY_WOW64_64KEY)
            bits.append(str(winreg.QueryValueEx(key, "MachineGuid")[0]))
            winreg.CloseKey(key)
        except OSError:
            pass
    else:
        for path in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
            text = _read(path)
            if text:
                bits.append(text.strip())
                break
    if len(bits) == 2:
        bits.append(str(uuid.getnode()))
    return hashlib.sha256("|".join(bits).encode("utf-8")).hexdigest()


# ---------------------------------------------------------------- signature

def verify(text, public_key_b64=None):
    """(payload, error) - checks the signature and shape only; dates are judged by status()."""
    key_b64 = PUBLIC_KEY_B64 if public_key_b64 is None else public_key_b64
    if not key_b64:
        return None, "this build has no licence key"
    try:
        doc = json.loads(text) if isinstance(text, str) else text
    except ValueError:
        return None, "that is not a licence (not JSON)"
    if not isinstance(doc, dict) or not isinstance(doc.get("payload"), str) or not isinstance(doc.get("sig"), str):
        return None, "that is not a licence (it needs 'payload' and 'sig')"
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        return None, "the 'cryptography' package is needed to check a licence"
    try:
        Ed25519PublicKey.from_public_bytes(base64.b64decode(key_b64)).verify(
            base64.b64decode(doc["sig"]), doc["payload"].encode("utf-8"))
    except (InvalidSignature, binascii.Error, ValueError):
        return None, "the licence signature does not check out - it was changed, or is not from Prahari"
    try:
        payload = json.loads(doc["payload"])
    except ValueError:
        return None, "the licence contents are damaged"
    return (payload, "") if isinstance(payload, dict) else (None, "the licence contents are damaged")


# ---------------------------------------------------------------- trial start and clock guard (in the database)

def _clock():
    """{'first_run', 'highest_seen'} - kept in the database, so deleting a file does not restart the trial."""
    from . import store
    now = _now()
    try:
        first = int(store.get_setting("licence_first_run") or 0)
        high = int(store.get_setting("licence_highest_seen") or 0)
    except (TypeError, ValueError):
        first, high = 0, 0
    if not first:
        first = now
        store.set_setting("licence_first_run", first)
    if now > high and now - high >= 300:      # written at most every 5 minutes
        store.set_setting("licence_highest_seen", now)
    return {"first_run": first, "highest_seen": max(high, now)}


def trial_days_left(clock=None):
    clock = clock or _clock()
    left = clock["first_run"] + TRIAL_DAYS * DAY - _now()
    return 0 if left <= 0 else -(-left // DAY)          # whole days, rounded up


# ---------------------------------------------------------------- install / portal

def install(path_or_text):
    """Install a licence file (path or the JSON text). Checked before saving: a bad file never replaces a good one."""
    text = path_or_text
    if isinstance(text, str) and len(text) < 1024 and os.path.isfile(text):
        text = _read(text) or ""
    payload, error = verify(text)
    if payload is None:
        return False, error
    if payload.get("machine") and payload["machine"] != machine_fingerprint():
        return False, "this licence was issued for a different PC"
    if not _write(LICENCE_PATH, json.loads(text)):
        return False, "could not save the licence"
    return True, f"licence {payload.get('id', '?')} installed for {payload.get('customer', '?')}, until {payload.get('expires', '?')}"


def remove():
    try:
        os.remove(LICENCE_PATH)
        return True
    except OSError:
        return False


def from_portal(doc):
    """Keep the signed licence the portal returned with a report. Returns True when it was accepted."""
    if not isinstance(doc, dict):
        return False
    payload, _err = verify(doc)
    if payload is None:
        return False
    current = _read(PORTAL_PATH)
    if current:
        try:
            old = json.loads(json.loads(current)["payload"])
            if old.get("issued_at", 0) > payload.get("issued_at", 0):
                return False                  # never step back to an older answer
            if json.loads(current) == doc:
                return True
        except (ValueError, KeyError, TypeError):
            pass
    return _write(PORTAL_PATH, doc)


# ---------------------------------------------------------------- status

def _judge(payload, source, clock):
    out = {"source": source, "customer": str(payload.get("customer", "")), "sites": int(payload.get("sites") or 1),
           "licence_id": str(payload.get("id", "")), "expires": str(payload.get("expires", "")),
           "plan": str(payload.get("plan", "")), "days_left": 0}
    if payload.get("machine") and payload["machine"] != machine_fingerprint():
        return dict(out, state=INVALID, message="this licence was issued for a different PC")
    try:
        expires = _end_of_day(payload["expires"])
        issued = _end_of_day(payload["issued"]) - 2 * DAY
    except (KeyError, ValueError):
        return dict(out, state=INVALID, message="the licence has no valid dates")
    if _now() + CLOCK_TOLERANCE < clock["highest_seen"]:
        return dict(out, state=CLOCK, message="this PC's clock is earlier than when Prahari last ran - fix the date and time")
    now = max(_now(), clock["highest_seen"] - CLOCK_TOLERANCE)
    if now < issued:
        return dict(out, state=INVALID, message=f"the licence starts on {payload.get('issued')}")
    who = out["customer"] or "your organisation"
    if now <= expires:
        days = int((expires - now) // DAY)
        word = "Free trial" if out["plan"] == "trial" else "Licensed"
        return dict(out, state=LICENSED, days_left=days, message=f"{word}: {who}, until {out['expires']} ({days} day(s) left)")
    if now <= expires + GRACE_DAYS * DAY:
        left = int((expires + GRACE_DAYS * DAY - now) // DAY)
        return dict(out, state=GRACE, message=f"the licence ended on {out['expires']} - renew within {left} day(s) to keep every feature")
    return dict(out, state=EXPIRED, message=f"the licence ended on {out['expires']}: Prahari keeps watching known devices and alerting; "
                                             "scanning, SNMP, sensors and the other features are paused until it is renewed")


def status():
    """Everything the console, the dashboard and the feature checks need."""
    clock = _clock()
    candidates = []
    for path, source in ((PORTAL_PATH, "portal"), (LICENCE_PATH, "file")):
        text = _read(path)
        if text is None:
            continue
        payload, error = verify(text)
        candidates.append(_judge(payload, source, clock) if payload else
                          {"source": source, "state": INVALID, "message": error, "days_left": 0})
    rank = {LICENSED: 0, GRACE: 1, EXPIRED: 2, CLOCK: 3, INVALID: 4}
    best = min(candidates, key=lambda c: (rank.get(c["state"], 9), -c.get("days_left", 0))) if candidates else None
    if best and best["state"] in (LICENSED, GRACE):
        out = best
    else:
        left = trial_days_left(clock)
        if left > 0 and not (best and best["state"] in (EXPIRED, CLOCK)):
            out = {"source": "trial", "state": TRIAL, "days_left": left, "customer": "", "sites": 1, "licence_id": "",
                   "expires": "", "plan": "trial",
                   "message": f"Free trial on this PC: {left} day(s) left. Connect it to the Prahari portal to use your plan."}
        elif best:
            out = best
        else:
            out = {"source": "", "state": EXPIRED, "days_left": 0, "customer": "", "sites": 0, "licence_id": "",
                   "expires": "", "plan": "",
                   "message": "the free trial has ended: Prahari keeps watching known devices and alerting. Connect it to "
                              "the Prahari portal with your organisation key, or install a licence file, to turn everything back on."}
    full = out["state"] in (LICENSED, TRIAL, GRACE)
    out["features"] = sorted(FULL if full else CORE)
    out["all_features"] = full
    out["trial_days_left"] = trial_days_left(clock)
    return out


_cache = {"at": 0.0, "snap": None}


def _snapshot():
    """status(), reused for 30 seconds: the checks sit in hot paths."""
    if _cache["snap"] is None or time.time() - _cache["at"] > 30:
        _cache.update(at=time.time(), snap=status())
    return _cache["snap"]


def refresh():
    _cache["snap"] = None


def allows(feature, snapshot=None):
    snap = snapshot or _snapshot()
    return bool(snap.get("all_features")) or feature in (snap.get("features") or ())


def require(feature):
    if not allows(feature):
        raise LicenceError(f"{FEATURE_LABELS.get(feature, feature)} needs a Prahari licence - {_snapshot()['message']}")


def summary():
    snap = _snapshot()
    return {k: snap.get(k) for k in ("state", "source", "customer", "sites", "expires", "days_left", "message", "all_features")}
