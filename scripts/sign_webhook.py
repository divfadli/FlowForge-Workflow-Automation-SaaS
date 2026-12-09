#!/usr/bin/env python3
"""
Sign a FlowForge webhook and print the curl command.

Usage:
    python scripts/sign_webhook.py --payload-file body.json
    python scripts/sign_webhook.py --payload '{"order_id":"x"}'
    echo '{}' | python scripts/sign_webhook.py

Environment overrides:
    WEBHOOK_SECRET   default: the seeded hook-main-a secret
    HOOK_URL         default: http://127.0.0.1:8080/hooks/tenant-a/hook-main-a
    IDEMPOTENCY_KEY  optional
    API_KEY          printed alongside so you can paste it into the studio
"""

import argparse
import hashlib
import hmac
import json
import os
import sys
import time

DEFAULT_SECRET = os.environ.get("WEBHOOK_SECRET", "whsec_local_main_a_2c4e6f8a1b3d5f70")
DEFAULT_URL = os.environ.get("HOOK_URL", "http://127.0.0.1:8080/hooks/tenant-a/hook-main-a")


def sign(secret: str, timestamp: str, body: bytes) -> str:
    """Must match backend/api-engine/crates/core-engine/src/security/signature.rs exactly."""
    msg = timestamp.encode() + b"." + body
    return "sha256=" + hmac.new(secret.encode(), msg, hashlib.sha256).hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--payload")
    ap.add_argument("--payload-file")
    ap.add_argument("--secret", default=DEFAULT_SECRET)
    ap.add_argument("--url", default=DEFAULT_URL)
    ap.add_argument("--idempotency-key")
    ap.add_argument("--skew", type=int, default=0, help="seconds to shift the timestamp (replay tests)")
    ap.add_argument("--no-signature", action="store_true")
    args = ap.parse_args()

    if args.payload_file:
        body = open(args.payload_file, "rb").read()
    elif args.payload:
        body = args.payload.encode()
    else:
        body = sys.stdin.read().encode()

    # Normalize so a malformed payload is still sent (that is the point of some tests).
    try:
        body = json.dumps(json.loads(body)).encode()
    except json.JSONDecodeError:
        pass

    ts = str(int(time.time()) + args.skew)
    parts = [
        "curl -sS -i",
        f"-X POST '{args.url}'",
        "-H 'content-type: application/json'",
        f"-H 'X-Timestamp: {ts}'",
        f"--data-raw '{body.decode(errors='replace').replace(chr(39), chr(39) + chr(92) + chr(39) + chr(39))}'",
    ]
    if not args.no_signature:
        parts.insert(4, f"-H 'X-Hub-Signature-256: {sign(args.secret, ts, body)}'")
    if args.idempotency_key:
        parts.insert(4, f"-H 'X-Idempotency-Key: {args.idempotency_key}'")

    print(" ".join(parts))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
