#!/usr/bin/env python3
"""Seed a running NEXORA instance with the synthetic logs in sample_logs/.

Usage (server already running, e.g. via ./run_local.sh or .\run_local.ps1):

    NEXORA_DEMO_PASSWORD='choose-a-demo-password' python scripts/seed_demo.py

The first registered user becomes admin, so on a fresh database this creates
the demo admin; on an existing database it simply logs in. The password is
read from the environment (or --password) and is never stored by this script.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SAMPLES = [
    ("ssh_brute_force.log", "server", "web-01"),
    ("sql_injection.log", "application", "web-01"),
    ("port_scan_firewall.log", "firewall", "edge-01"),
    ("benign.log", "application", "app-01"),
]


def call(base: str, method: str, path: str, body: dict, token: str | None = None):
    req = urllib.request.Request(
        base.rstrip("/") + path,
        data=json.dumps(body).encode(),
        method=method,
        headers={"Content-Type": "application/json", **({"Authorization": f"Bearer {token}"} if token else {})},
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--base-url", default="http://127.0.0.1:8000")
    ap.add_argument("--username", default="demo_admin")
    ap.add_argument("--email", default="demo_admin@nexora.local")
    ap.add_argument("--password", default=os.environ.get("NEXORA_DEMO_PASSWORD", ""))
    args = ap.parse_args()
    if not args.password:
        print("Set NEXORA_DEMO_PASSWORD or pass --password (demo account password).", file=sys.stderr)
        return 2

    status, _ = call(args.base_url, "POST", "/api/v1/auth/register",
                     {"username": args.username, "email": args.email, "password": args.password})
    print(f"register: HTTP {status} (201 = created demo admin, 409/401 = already exists)")
    status, body = call(args.base_url, "POST", "/api/v1/auth/login",
                        {"username": args.username, "password": args.password})
    if status != 200:
        print(f"login failed: HTTP {status} {body}", file=sys.stderr)
        return 1
    token = body["access_token"]

    incidents: set[str] = set()
    total_alerts = 0
    for filename, source_type, host in SAMPLES:
        for line in (REPO_ROOT / "sample_logs" / filename).read_text().splitlines():
            if not line.strip():
                continue
            status, body = call(args.base_url, "POST", "/api/v1/logs/ingest",
                                {"source_type": source_type, "host": host, "raw_message": line}, token)
            if status != 202:
                print(f"ingest failed ({filename}): HTTP {status} {body}", file=sys.stderr)
                return 1
            total_alerts += len(body.get("alerts", []))
            if body.get("incident_id"):
                incidents.add(body["incident_id"])
        print(f"seeded {filename}")
    print(f"Done: {total_alerts} alerts across {len(incidents)} incident(s).")
    print(f"Open {args.base_url}/dashboard and sign in as {args.username}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
