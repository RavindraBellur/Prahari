#!/usr/bin/env python3
"""Issue and check Prahari licence files - for a customer site that cannot reach the Prahari portal.

Sites connected to the portal need none of this: the portal signs their plan into every report reply.

    # a licence for 3 locations for 12 months
    python3 tools/make_licence.py issue --customer "Sunshine Hotels Pvt Ltd" --sites 3 --months 12 --id INV-0042

    # bind it to one PC (the customer runs  Prahari.exe --machine-id  and sends you the value)
    python3 tools/make_licence.py issue --customer "..." --sites 1 --months 12 --machine <fingerprint>

    # check a file before you email it, or one a customer sends back
    python3 tools/make_licence.py check licences/INV-0042.json

The customer pastes the file on Prahari's Licence page (dashboard -> /licence) or runs
Prahari.exe --install-licence INV-0042.json .

The private key (~/.config/prahari-release/licence-signing-key.b64) never leaves this Mac and the portal's
LICENCE_KEY secret. Anyone holding it can make licences. Nothing here uses the network.
"""
import argparse
import base64
import calendar
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

KEY = os.path.expanduser("~/.config/prahari-release/licence-signing-key.b64")


def add_months(ts, months):
    d = time.gmtime(ts)
    year, month = d.tm_year + (d.tm_mon - 1 + months) // 12, (d.tm_mon - 1 + months) % 12 + 1
    return calendar.timegm((year, month, min(d.tm_mday, calendar.monthrange(year, month)[1]), 12, 0, 0, 0, 0, 0))


def sign(payload, key_path=KEY):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    with open(key_path, encoding="ascii") as fh:
        key = Ed25519PrivateKey.from_private_bytes(base64.b64decode(fh.read().strip()))
    text = json.dumps(payload, separators=(",", ":"), sort_keys=True)
    return {"payload": text, "sig": base64.b64encode(key.sign(text.encode("utf-8"))).decode("ascii")}


def cmd_issue(a):
    if a.sites < 1 or a.months < 1:
        sys.exit("--sites and --months must be at least 1")
    now = int(time.time())
    payload = {"v": 1, "id": a.id or "PRH-" + time.strftime("%Y%m%d-%H%M%S"), "customer": a.customer, "sites": a.sites,
               "edition": "full", "plan": "paid", "source": "file", "issued": time.strftime("%Y-%m-%d", time.gmtime(now)),
               "expires": time.strftime("%Y-%m-%d", time.gmtime(add_months(now, a.months))), "issued_at": now,
               "machine": a.machine or ""}
    doc = sign(payload, a.key)
    out = a.out or os.path.join("licences", payload["id"] + ".json")
    os.makedirs(os.path.dirname(out) or ".", exist_ok=True)
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2)
    print(f"licence  : {payload['id']}\ncustomer : {a.customer} - {a.sites} location(s)\nvalid    : {payload['issued']} to {payload['expires']}"
          + (f"\nmachine  : {a.machine[:16]}..." if a.machine else "") + f"\nwritten  : {out}")


def cmd_check(a):
    from netscan import licensing
    with open(a.licence, encoding="utf-8") as fh:
        payload, err = licensing.verify(fh.read())
    if payload is None:
        sys.exit("NOT valid: " + err)
    print(json.dumps(payload, indent=2))
    left = (licensing._end_of_day(payload["expires"]) - time.time()) / 86400
    print(f"\nsignature OK - {int(left)} day(s) left" if left >= 0 else "\nsignature OK - ENDED")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    i = sub.add_parser("issue")
    i.add_argument("--customer", required=True)
    i.add_argument("--sites", type=int, default=1)
    i.add_argument("--months", type=int, default=12)
    i.add_argument("--id", default="", help="licence id, e.g. the invoice number")
    i.add_argument("--machine", default="", help="bind to one PC (its Prahari.exe --machine-id)")
    i.add_argument("--key", default=KEY)
    i.add_argument("--out", default="")
    c = sub.add_parser("check")
    c.add_argument("licence")
    a = p.parse_args()
    {"issue": cmd_issue, "check": cmd_check}[a.cmd](a)


if __name__ == "__main__":
    main()
