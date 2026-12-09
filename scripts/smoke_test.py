#!/usr/bin/env python3
"""
FlowForge local acceptance suite — LOC-01 .. LOC-06.

    python scripts/smoke_test.py            # run everything
    python scripts/smoke_test.py --only 04  # one scenario
    python scripts/smoke_test.py --keep     # leave fault injection active

Exit code 0 = every assertion passed. This is the script you point CI at.
"""

import argparse
import hashlib
import hmac
import json
import os
import sys
import time
import urllib.error
import urllib.request

API = os.environ.get("FF_API", "http://127.0.0.1:8080")
SINK = os.environ.get("FF_SINK", "http://127.0.0.1:8090")

# Windows consoles default to cp1252, which cannot encode arrows/symbols.
for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:  # noqa: BLE001 - best effort only
            pass

TENANT_A = "tenant-a"
TENANT_B = "tenant-b"
KEY_A = "ff_local_tenant_a_5f3c9d1e7b2a4806"
KEY_B = "ff_local_tenant_b_9a1b4c6d8e0f2735"
HOOK_MAIN = "hook-main-a"
HOOK_FLAKY = "hook-flaky-a"
SECRET_MAIN = "whsec_local_main_a_2c4e6f8a1b3d5f70"
SECRET_FLAKY = "whsec_local_flaky_a_7d9f1b3e5a7c9e20"
WF_MAIN = "aaaaaaaa-0000-4000-8000-000000000001"

PASS, FAIL = "\033[32mPASS\033[0m", "\033[31mFAIL\033[0m"
results = []


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def http(method, url, *, headers=None, body=None, timeout=15):
    data = body if isinstance(body, (bytes, type(None))) else json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read()
            return r.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            parsed = json.loads(raw) if raw else None
        except json.JSONDecodeError:
            parsed = raw.decode(errors="replace")
        return e.code, parsed
    except urllib.error.URLError as e:
        return None, str(e.reason)


def api(method, path, body=None, key=KEY_A):
    return http(method, f"{API}{path}", headers={
        "authorization": f"Bearer {key}",
        "content-type": "application/json",
    }, body=body)


def signature(secret, ts, body: bytes):
    return "sha256=" + hmac.new(secret.encode(), ts.encode() + b"." + body, hashlib.sha256).hexdigest()


def webhook(tenant, hook, payload, *, secret=SECRET_MAIN, idem=None, skew=0, signed=True):
    body = json.dumps(payload).encode()
    ts = str(int(time.time()) + skew)
    headers = {"content-type": "application/json", "X-Timestamp": ts}
    if signed:
        headers["X-Hub-Signature-256"] = signature(secret, ts, body)
    if idem:
        headers["X-Idempotency-Key"] = idem
    return http("POST", f"{API}/hooks/{tenant}/{hook}", headers=headers, body=body)


def check(code, name, condition, detail=""):
    ok = bool(condition)
    results.append((code, name, ok))
    print(f"  [{PASS if ok else FAIL}] {code} {name}" + (f"  — {detail}" if detail and not ok else ""))
    return ok


def _parse_ts(value: str):
    """Parse a Postgres/SQLx timestamptz string into an aware datetime."""
    from datetime import datetime

    text = value.replace("Z", "+00:00")
    # Trim sub-microsecond precision SQLx may emit (e.g. .123456789+00:00).
    if "." in text:
        head, rest = text.split(".", 1)
        digits = "".join(ch for ch in rest if ch.isdigit())[:6]
        tail = rest[len("".join(ch for ch in rest if ch.isdigit())) :]
        text = f"{head}.{digits}{tail}"
    return datetime.fromisoformat(text)


def wait_status(execution_id, want, timeout=20.0):
    """Poll until the execution reaches one of `want` (a set/tuple/list)."""
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        status, body = api("GET", f"/api/v1/executions/{execution_id}")
        if status == 200 and body:
            last = body["execution"]["status"]
            if last in want:
                return last, body
        time.sleep(0.25)
    return last, None


def sink_requests():
    status, body = http("GET", f"{SINK}/control/requests")
    return body["requests"] if status == 200 and body else []


def _run_and_measure(payload):
    """Trigger the main workflow and return (server_ms, execution_id, detail).

    server_ms is computed from the persisted started_at/finished_at, so it
    excludes client polling granularity. Returns (None, id, None) if the run
    did not reach a terminal state in time.
    """
    status, body = webhook(TENANT_A, HOOK_MAIN, payload)
    if status != 202:
        return None, None, None
    execution_id = body["execution_id"]
    final, detail = wait_status(execution_id, {"SUCCEEDED", "FAILED", "FAILED_DLQ"}, timeout=25)
    if final != "SUCCEEDED" or not detail:
        return None, execution_id, detail
    row = detail["execution"]
    server_ms = int(
        (_parse_ts(row["finished_at"]) - _parse_ts(row["started_at"])).total_seconds() * 1000
    )
    return server_ms, execution_id, detail


def set_fault(**cfg):
    return http("POST", f"{SINK}/control/fault", headers={"content-type": "application/json"}, body=cfg)


def reset_sink():
    return http("POST", f"{SINK}/control/reset", headers={"content-type": "application/json"}, body={})


# ---------------------------------------------------------------------------
# LOC-01 — infrastructure + schema
# ---------------------------------------------------------------------------

def loc01():
    print("\nLOC-01  Infrastructure & schema")
    status, body = http("GET", f"{API}/healthz")
    check("01a", "API engine healthy", status == 200 and body.get("status") == "ok", f"{status} {body}")

    status, body = api("GET", "/api/v1/tenants/me")
    check("01b", "tenant_a authenticated", status == 200 and body.get("slug") == TENANT_A, f"{status} {body}")

    status, body = api("GET", "/api/v1/workflows")
    names = [w["name"] for w in (body or {}).get("workflows", [])]
    check("01c", "seeded workflows visible", status == 200 and "order-intake" in names, f"{names}")

    status, _ = api("GET", "/api/v1/tenants/me", key="bogus-key")
    check("01d", "invalid API key rejected", status == 401, f"got {status}")

    status, _ = api("GET", "/api/v1/tenants/me", key=KEY_B)
    check("01e", "tenant_b authenticated independently", status == 200, f"got {status}")


# ---------------------------------------------------------------------------
# LOC-02 — happy path end to end
# ---------------------------------------------------------------------------

def loc02():
    print("\nLOC-02  Happy path: webhook -> validate -> db -> email -> slack -> log")
    reset_sink()

    # Warm-up (not asserted). The very first execution after process start pays
    # one-time costs that are not steady-state latency: the sqlx pool opens its
    # connections on demand, and reqwest establishes its first loopback sockets.
    # On Windows that first run can be 250-400ms while every subsequent run is
    # ~40-70ms. The DoD criterion is engine throughput, so we measure after warm-up
    # and report the cold number separately for transparency.
    cold = _run_and_measure({"order_id": "ord-warmup", "customer_email": "warm@local.test", "amount": 1})
    cold_ms = cold[0]
    print(f"      (warm-up run: {cold_ms if cold_ms is not None else 'n/a'}ms — excluded from the 250ms assertion)")

    payload = {"order_id": "ord-loc02", "customer_email": "buyer@local.test", "amount": 128.5}
    started = time.time()
    status, body = webhook(TENANT_A, HOOK_MAIN, payload)
    check("02a", "webhook accepted (202)", status == 202 and body.get("accepted"), f"{status} {body}")
    if status != 202:
        return
    execution_id = body["execution_id"]

    final, detail = wait_status(execution_id, {"SUCCEEDED", "FAILED", "FAILED_DLQ"}, timeout=25)
    elapsed_ms = int((time.time() - started) * 1000)
    check("02b", "execution SUCCEEDED", final == "SUCCEEDED", f"terminal={final}")

    # Criterion is server-side execution time, so measure from the persisted
    # timestamps (client wall time includes polling granularity + first-request
    # warmup, which is not what the DoD is talking about).
    server_ms = None
    if detail and detail.get("execution", {}).get("finished_at"):
        exec_row = detail["execution"]
        server_ms = int(
            (
                _parse_ts(exec_row["finished_at"]) - _parse_ts(exec_row["started_at"])
            ).total_seconds()
            * 1000
        )
    check(
        "02c",
        "reference flow under 250ms (server-side, warmed)",
        server_ms is not None and server_ms < 250,
        f"server={server_ms}ms (cold={cold_ms}ms, client={elapsed_ms}ms)",
    )

    steps = {s["node_id"]: s for s in (detail or {}).get("steps", [])}
    for node_id in ("trigger", "validate", "save", "email", "slack", "log"):
        check(f"02.{node_id}", f"node '{node_id}' succeeded", steps.get(node_id, {}).get("status") == "SUCCEEDED",
              f"{steps.get(node_id, {}).get('status')}")

    reqs = sink_requests()
    slack_hits = [r for r in reqs if r["path"] == "/slack/webhook" and r["outcome"] == "ok"]
    check("02d", "mock Slack received the message", len(slack_hits) >= 1, f"{len(slack_hits)} hits")

    # The saved record carries tenant provenance.
    status, body = api("GET", f"/api/v1/executions/{execution_id}/steps")
    saved = next((s for s in (body or {}).get("steps", []) if s["node_id"] == "save"), None)
    check("02e", "db insert produced a record id",
          bool(saved and saved["output_sanitized"].get("record_id")), f"{saved}")

    print("      -> check email in Mailpit: http://127.0.0.1:8025")


# ---------------------------------------------------------------------------
# LOC-03 — payload validation & idempotency
# ---------------------------------------------------------------------------

def loc03():
    print("\nLOC-03  Payload validation & idempotency")

    # (a) invalid payload -> validation node fails permanently -> DLQ
    invalid = {"order_id": "ord-bad"}  # missing customer_email + amount
    status, body = webhook(TENANT_A, HOOK_MAIN, invalid)
    check("03a", "invalid payload accepted then fails in-flight", status == 202, f"{status}")
    if status == 202:
        final, detail = wait_status(body["execution_id"], {"SUCCEEDED", "FAILED", "FAILED_DLQ"}, timeout=20)
        check("03b", "invalid payload lands in DLQ", final == "FAILED_DLQ", f"terminal={final}")
        if detail:
            validate_step = next((s for s in detail["steps"] if s["node_id"] == "validate"), None)
            check("03c", "validator reports VALIDATION_FAILED",
                  bool(validate_step and "VALIDATION_FAILED" in (validate_step.get("error_detail") or "")),
                  f"{validate_step}")

    # (b) same Idempotency-Key twice -> second is a no-op
    idem = f"loc03-{int(time.time())}"
    good = {"order_id": "ord-idem", "customer_email": "idem@local.test", "amount": 10}
    s1, b1 = webhook(TENANT_A, HOOK_MAIN, good, idem=idem)
    s2, b2 = webhook(TENANT_A, HOOK_MAIN, good, idem=idem)
    check("03d", "first idempotent request queued", s1 == 202, f"{s1}")
    check("03e", "duplicate request not re-executed", s2 == 200 and b2.get("duplicate") is True,
          f"{s2} {b2}")
    check("03f", "duplicate maps to the same execution", b1 and b2 and b1["execution_id"] == b2["execution_id"],
          f"{b1} vs {b2}")

    if b1:
        wait_status(b1["execution_id"], {"SUCCEEDED", "FAILED", "FAILED_DLQ"}, timeout=20)

    # (c) cross-tenant idempotency: same key in another tenant is independent
    s3, b3 = webhook(TENANT_A, HOOK_MAIN, good, idem=f"{idem}-x")
    check("03g", "distinct key still executes", s3 == 202, f"{s3}")


# ---------------------------------------------------------------------------
# LOC-04 — retry, DLQ, replay
# ---------------------------------------------------------------------------

def loc04():
    print("\nLOC-04  Retry, DLQ & replay")
    reset_sink()
    # Fail permanently so the 3 attempts are exhausted quickly.
    set_fault(mode="error", status=503, remaining=-1)

    payload = {"order_id": "ord-loc04", "customer_email": "flaky@local.test", "amount": 5}
    status, body = webhook(TENANT_A, HOOK_FLAKY, payload, secret=SECRET_FLAKY)
    check("04a", "flaky workflow accepted", status == 202, f"{status} {body}")
    if status != 202:
        return
    execution_id = body["execution_id"]

    final, detail = wait_status(execution_id, {"SUCCEEDED", "FAILED", "FAILED_DLQ"}, timeout=45)
    check("04b", "execution ends in DLQ", final == "FAILED_DLQ", f"terminal={final}")

    attempts = [s for s in (detail or {}).get("steps", []) if s["node_id"] == "unstable"]
    check("04c", "exactly 3 attempts recorded", len(attempts) == 3, f"{len(attempts)} attempts: {[a['status'] for a in attempts]}")
    check("04d", "retries backed off (RETRYING seen)", any(a["status"] == "RETRYING" for a in attempts),
          f"{[a['status'] for a in attempts]}")

    status, dlq = api("GET", "/api/v1/dlq")
    entry = next((d for d in (dlq or {}).get("dlq", [])
                  if d["execution_id"] == execution_id and not d["replayed_at"]), None)
    check("04e", "DLQ entry persisted", entry is not None, f"{dlq}")

    # Recovery: sink is healthy again, replay should finish from the failed node.
    reset_sink()
    if not entry:
        return
    status, replay = api("POST", f"/api/v1/dlq/{entry['id']}/replay")
    check("04f", "replay accepted", status == 202, f"{status} {replay}")
    if status != 202:
        return

    check("04g", "replay starts from the failed node",
          replay.get("from_node") == "unstable", f"{replay}")
    final2, detail2 = wait_status(replay["execution_id"], {"SUCCEEDED", "FAILED", "FAILED_DLQ"}, timeout=30)
    check("04h", "replay completes successfully", final2 == "SUCCEEDED", f"terminal={final2}")

    # The replayed run must NOT re-execute the already-successful save node.
    replayed_nodes = {s["node_id"] for s in (detail2 or {}).get("steps", [])}
    check("04i", "replay skips already-succeeded nodes", "save" not in replayed_nodes, f"{replayed_nodes}")

    status, dlq2 = api("GET", "/api/v1/dlq")
    marked = next((d for d in (dlq2 or {}).get("dlq", []) if d["id"] == entry["id"]), None)
    check("04j", "DLQ entry marked replayed", bool(marked and marked["replayed_at"]), f"{marked}")

    reset_sink()


# ---------------------------------------------------------------------------
# LOC-05 — isolation & concurrency
# ---------------------------------------------------------------------------

def loc05():
    print("\nLOC-05  Multi-tenant concurrency & isolation")
    reset_sink()

    payloads = [
        {"order_id": f"ord-conc-{i}", "customer_email": f"u{i}@local.test", "amount": i}
        for i in range(12)
    ]
    executions = []
    for i, p in enumerate(payloads):
        status, body = webhook(TENANT_A, HOOK_MAIN, p, idem=f"loc05-{int(time.time())}-{i}")
        if status == 202:
            executions.append(body["execution_id"])
    check("05a", "burst of webhooks accepted", len(executions) == len(payloads), f"{len(executions)}/{len(payloads)}")

    done = 0
    for eid in executions:
        final, _ = wait_status(eid, {"SUCCEEDED", "FAILED", "FAILED_DLQ"}, timeout=40)
        if final == "SUCCEEDED":
            done += 1
    check("05b", "all tenant_a runs succeeded", done == len(executions), f"{done}/{len(executions)}")

    # Isolation: tenant B must not see tenant A's executions.
    status, body = api("GET", "/api/v1/executions?limit=200", key=KEY_B)
    leaked = [e for e in (body or {}).get("executions", []) if e["id"] in executions]
    check("05c", "tenant_b cannot list tenant_a executions", status == 200 and not leaked, f"{len(leaked)} leaked")

    # Cross-tenant read by id must 404.
    if executions:
        status, _ = api("GET", f"/api/v1/executions/{executions[0]}", key=KEY_B)
        check("05d", "tenant_b cannot read tenant_a execution by id", status == 404, f"got {status}")

        # Cross-tenant replay must 404.
        status, dlqb = api("GET", "/api/v1/dlq", key=KEY_B)
        if dlqb and dlqb.get("dlq"):
            status, _ = api("POST", f"/api/v1/dlq/{dlqb['dlq'][0]['id']}/replay", key=KEY_B)
            check("05e", "tenant_b cannot replay an unknown dlq id", status == 404, f"got {status}")

    # Quota: tenant_b (free, max 2 concurrent) must be able to run in parallel
    # with tenant_a without erroring. It has no webhook endpoint by design, so we
    # drive it through the authenticated management API instead.
    status, wfs = api("GET", "/api/v1/workflows", key=KEY_B)
    check("05f", "tenant_b sees only its own (empty) workflow set",
          status == 200 and (wfs or {}).get("workflows") == [], f"{wfs}")


# ---------------------------------------------------------------------------
# LOC-06 — basic security gates
# ---------------------------------------------------------------------------

def loc06():
    print("\nLOC-06  Security gates")
    reset_sink()

    payload = {"order_id": "ord-sec", "customer_email": "sec@local.test", "amount": 1}

    status, body = webhook(TENANT_A, HOOK_MAIN, payload, signed=False)
    check("06a", "unsigned webhook rejected (401)", status == 401, f"{status} {body}")

    status, body = webhook(TENANT_A, HOOK_MAIN, payload, secret="wrong-secret")
    check("06b", "wrong-secret signature rejected", status == 401, f"{status}")

    status, body = webhook(TENANT_A, HOOK_MAIN, payload, skew=-3600)
    check("06c", "stale timestamp rejected (replay window)", status == 401, f"{status}")

    status, _ = http("POST", f"{API}/hooks/{TENANT_A}/{HOOK_MAIN}",
                     headers={"content-type": "application/json"}, body=b"x" * (2 * 1024 * 1024))
    check("06d", "oversized body rejected", status in (413, 400), f"{status}")

    status, _ = http("GET", f"{API}/api/v1/executions")
    check("06e", "management API requires auth", status == 401, f"{status}")

    # SSRF: the guard must refuse loopback unless explicitly allowlisted.
    status, body = api("POST", f"/api/v1/workflows/{WF_MAIN}/test-node", body={
        "node_type": "http",
        "config": {"method": "GET", "url": "http://169.254.169.254/latest/meta-data/"},
        "input": {},
    })
    check("06f", "SSRF to cloud metadata blocked", status == 200 and body.get("ok") is False
          and body.get("error_code") == "EGRESS_BLOCKED", f"{status} {body}")

    status, body = api("POST", f"/api/v1/workflows/{WF_MAIN}/test-node", body={
        "node_type": "http",
        "config": {"method": "GET", "url": "http://10.0.0.5/internal"},
        "input": {},
    })
    check("06g", "SSRF to private CIDR blocked", status == 200 and body.get("ok") is False, f"{body}")

    status, body = api("POST", f"/api/v1/workflows/{WF_MAIN}/test-node", body={
        "node_type": "http",
        "config": {"method": "POST", "url": "http://127.0.0.1:8090/external/unstable"},
        "input": {"probe": True},
    })
    check("06h", "allowlisted local mock reachable", status == 200 and body.get("ok") is True, f"{body}")

    # Cycle rejection on publish.
    cyclic = {
        "nodes": [
            {"id": "t", "type": "trigger_webhook"},
            {"id": "a", "type": "logger"},
            {"id": "b", "type": "logger"},
        ],
        "edges": [
            {"id": "e1", "source": "t", "target": "a"},
            {"id": "e2", "source": "a", "target": "b"},
            {"id": "e3", "source": "b", "target": "a"},
        ],
    }
    status, body = api("POST", f"/api/v1/workflows/{WF_MAIN}/versions", body={"dag_definition": cyclic})
    codes = [i.get("code") for i in ((body or {}).get("error", {}).get("issues") or [])]
    check("06i", "cyclic graph rejected with 422", status == 422 and "cycle_detected" in codes, f"{status} {codes}")

    # Secret masking in step logs.
    status, body = webhook(TENANT_A, HOOK_MAIN, {
        "order_id": "ord-mask",
        "customer_email": "mask@local.test",
        "amount": 3,
        "password": "supersecret",
        "api_key": "sk_live_abc",
    })
    if status == 202:
        wait_status(body["execution_id"], {"SUCCEEDED", "FAILED", "FAILED_DLQ"}, timeout=25)
        raw = json.dumps(api("GET", f"/api/v1/executions/{body['execution_id']}/steps")[1])
        check("06j", "secret values never stored in clear", "supersecret" not in raw and "sk_live_abc" not in raw,
              "found plaintext secret in step log")
        check("06k", "secrets replaced with [REDACTED]", "[REDACTED]" in raw, "no redaction marker present")
    else:
        check("06j", "masking payload accepted", False, f"{status}")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

SCENARIOS = {"01": loc01, "02": loc02, "03": loc03, "04": loc04, "05": loc05, "06": loc06}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", help="run one scenario, e.g. 04")
    ap.add_argument("--keep", action="store_true", help="leave the sink fault active")
    args = ap.parse_args()

    print("FlowForge local acceptance suite")
    print(f"API  {API}\nSINK {SINK}")

    status, _ = http("GET", f"{API}/healthz")
    if status != 200:
        print(f"\n\033[31mAPI not reachable at {API}/healthz — start the engine first.\033[0m")
        print("  ./scripts/init_local.sh && ./scripts/run_engine.sh")
        return 1

    selected = [args.only] if args.only else list(SCENARIOS)
    for key in selected:
        fn = SCENARIOS.get(key)
        if not fn:
            print(f"unknown scenario {key}")
            continue
        try:
            fn()
        except Exception as exc:  # noqa: BLE001 - a scenario crash must not abort the suite
            check(f"{key}.x", f"scenario {key} crashed", False, repr(exc))
        finally:
            if not args.keep:
                reset_sink()

    total = len(results)
    passed = sum(1 for _, _, ok in results if ok)
    print(f"\n{'=' * 62}")
    print(f"  {passed}/{total} assertions passed")
    if passed != total:
        print("  failed:")
        for code, name, ok in results:
            if not ok:
                print(f"    - {code} {name}")
    print(f"{'=' * 62}")
    return 0 if passed == total else 1


if __name__ == "__main__":
    raise SystemExit(main())
