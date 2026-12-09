#!/usr/bin/env python3
"""
FlowForge local seed generator.

Produces `infra/seed.sql` containing:
  * two tenants (tenant_a / tenant_b) with API keys and quotas
  * a reference workflow: webhook -> validate -> db_insert -> parallel(email, slack -> logger)
  * a "flaky" workflow used for the retry/DLQ/replay drill
  * envelope-encrypted webhook + integration secrets

Envelope encryption spec (MUST match backend/api-engine/crates/core-engine/src/security/crypto.rs):

    KEK        = base64-decode(FF_MASTER_KEY)            ; 32 bytes, AES-256-GCM
    per secret : DEK = random 32 bytes
                 dek_ct,  dek_nonce  = AES256GCM(KEK, dek_nonce, DEK, aad=tenant_id)
                 val_ct   = AES256GCM(DEK, val_nonce, VALUE, aad=key_name)
    storage    : dek_nonce | dek_ct | val_nonce | val_ct   (all BYTEA columns)

Usage:
    FF_MASTER_KEY=<base64> python scripts/gen_seed.py > infra/seed.sql
"""

import base64
import hashlib
import os
import sys

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MASTER_KEY_B64 = os.environ.get(
    "FF_MASTER_KEY", "Zmxvd2ZvcmdlLWxvY2FsLWRldi1tYXN0ZXIta2V5ISE="
)

# --- Fixed identifiers so test scripts can hardcode them -------------------
TENANT_A = "11111111-1111-4111-8111-111111111111"
TENANT_B = "22222222-2222-4222-8222-222222222222"

WF_MAIN = "aaaaaaaa-0000-4000-8000-000000000001"
WF_MAIN_V1 = "aaaaaaaa-0000-4000-8000-000000000011"
WF_FLAKY = "bbbbbbbb-0000-4000-8000-000000000002"
WF_FLAKY_V1 = "bbbbbbbb-0000-4000-8000-000000000022"

HOOK_MAIN = "hook-main-a"
HOOK_FLAKY = "hook-flaky-a"

API_KEY_A = "ff_local_tenant_a_5f3c9d1e7b2a4806"
API_KEY_B = "ff_local_tenant_b_9a1b4c6d8e0f2735"

# Webhook HMAC secrets (raw values the curl scripts will sign with).
WEBHOOK_SECRET_MAIN = "whsec_local_main_a_2c4e6f8a1b3d5f70"
WEBHOOK_SECRET_FLAKY = "whsec_local_flaky_a_7d9f1b3e5a7c9e20"


def kek() -> bytes:
    raw = base64.b64decode(MASTER_KEY_B64)
    if len(raw) != 32:
        raise SystemExit(f"FF_MASTER_KEY must decode to 32 bytes, got {len(raw)}")
    return raw


def seal(master: bytes, tenant_id: str, key_name: str, value: str):
    """Envelope-encrypt `value`; returns (dek_nonce, dek_ct, val_nonce, val_ct)."""
    dek = AESGCM.generate_key(bit_length=256)
    dek_nonce = os.urandom(12)
    dek_ct = AESGCM(master).encrypt(dek_nonce, dek, tenant_id.encode())

    val_nonce = os.urandom(12)
    val_ct = AESGCM(dek).encrypt(val_nonce, value.encode(), key_name.encode())
    return dek_nonce, dek_ct, val_nonce, val_ct


def hexb(b: bytes) -> str:
    return "'\\x" + b.hex() + "'::bytea"


def sha256_hex(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def json_lit(obj: str) -> str:
    # obj is already a JSON string; escape single quotes for SQL literal.
    return "'" + obj.replace("'", "''") + "'::jsonb"


def fill_placeholders(s: str) -> str:
    """Substitute host-level placeholders so the same seed works natively and
    inside the Docker network (where the sink is `mock-sink`, not loopback)."""
    sink = os.environ.get("MOCK_SINK_URL", "http://127.0.0.1:8090").rstrip("/")
    return s.replace("{{MOCK_SINK}}", sink)


DAG_MAIN = """{
  "nodes": [
    {"id":"trigger","type":"trigger_webhook","position":{"x":80,"y":220},
     "config":{"description":"Inbound order webhook"}},
    {"id":"validate","type":"validate","position":{"x":320,"y":220},
     "config":{"required":["order_id","customer_email","amount"],
               "types":{"order_id":"string","customer_email":"string","amount":"number"}}},
    {"id":"save","type":"db_insert","position":{"x":560,"y":220},
     "config":{"table":"ingested_records"}},
    {"id":"email","type":"email","position":{"x":820,"y":120},
     "config":{"to":"{{trigger.customer_email}}","subject":"Order {{trigger.order_id}} received",
               "body":"Thanks! We received your order of {{trigger.amount}}."}},
    {"id":"slack","type":"slack","position":{"x":820,"y":320},
     "config":{"channel":"#ops-alerts",
               "text":"New order {{trigger.order_id}} ({{trigger.amount}}) saved."}},
    {"id":"log","type":"logger","position":{"x":1080,"y":320},
     "config":{"level":"info","message":"flow complete"}}
  ],
  "edges": [
    {"id":"e1","source":"trigger","target":"validate"},
    {"id":"e2","source":"validate","target":"save","condition":"true"},
    {"id":"e3","source":"save","target":"email"},
    {"id":"e4","source":"save","target":"slack"},
    {"id":"e5","source":"slack","target":"log"}
  ]
}"""

DAG_FLAKY = """{
  "nodes": [
    {"id":"trigger","type":"trigger_webhook","position":{"x":80,"y":200},
     "config":{"description":"Flaky downstream drill"}},
    {"id":"save","type":"db_insert","position":{"x":320,"y":200},
     "config":{"table":"ingested_records"}},
    {"id":"unstable","type":"http","position":{"x":580,"y":200},
     "config":{"method":"POST","url":"{{MOCK_SINK}}/external/unstable",
               "timeout_ms":2000,
               "retry":{"max_retries":3,"base_delay_ms":200,"max_delay_ms":2000}}},
    {"id":"log","type":"logger","position":{"x":840,"y":200},
     "config":{"level":"info","message":"flaky flow complete"}}
  ],
  "edges": [
    {"id":"e1","source":"trigger","target":"save"},
    {"id":"e2","source":"save","target":"unstable"},
    {"id":"e3","source":"unstable","target":"log"}
  ]
}"""


def main() -> None:
    master = kek()
    out = sys.stdout
    w = out.write

    w("-- AUTO-GENERATED by scripts/gen_seed.py. Do not edit by hand.\n")
    w("-- Local development seed data: 2 tenants, 2 workflows, 2 webhook endpoints.\n")
    w("BEGIN;\n\n")

    # --- tenants ---------------------------------------------------------
    w("INSERT INTO tenants (id, slug, name, plan_tier, max_concurrency, monthly_quota, api_key_hash) VALUES\n")
    w(f"  ('{TENANT_A}', 'tenant-a', 'Acme Ops (tenant_a)', 'pro', 10, 5000, '{sha256_hex(API_KEY_A)}'),\n")
    w(f"  ('{TENANT_B}', 'tenant-b', 'Beta Logistics (tenant_b)', 'free', 2, 100, '{sha256_hex(API_KEY_B)}')\n")
    w("ON CONFLICT (id) DO UPDATE SET\n")
    w("  max_concurrency = EXCLUDED.max_concurrency,\n")
    w("  monthly_quota   = EXCLUDED.monthly_quota,\n")
    w("  api_key_hash    = EXCLUDED.api_key_hash;\n\n")

    # --- workflows -------------------------------------------------------
    w("INSERT INTO workflows (id, tenant_id, name, is_enabled) VALUES\n")
    w(f"  ('{WF_MAIN}',  '{TENANT_A}', 'order-intake', TRUE),\n")
    w(f"  ('{WF_FLAKY}', '{TENANT_A}', 'flaky-downstream', TRUE)\n")
    w("ON CONFLICT (tenant_id, name) DO NOTHING;\n\n")

    # --- versions (append-only; skip if the DB already has them) ---------
    w("INSERT INTO workflow_versions (id, workflow_id, tenant_id, version_num, dag_definition) VALUES\n")
    w(f"  ('{WF_MAIN_V1}',  '{WF_MAIN}',  '{TENANT_A}', 1, {json_lit(fill_placeholders(DAG_MAIN))}),\n")
    w(f"  ('{WF_FLAKY_V1}', '{WF_FLAKY}', '{TENANT_A}', 1, {json_lit(fill_placeholders(DAG_FLAKY))})\n")
    w("ON CONFLICT (workflow_id, version_num) DO NOTHING;\n\n")

    w("UPDATE workflows SET active_version_id = v.id\n")
    w("FROM workflow_versions v\n")
    w("WHERE v.workflow_id = workflows.id AND workflows.active_version_id IS NULL;\n\n")

    # --- webhook endpoints (envelope encrypted) --------------------------
    rows = []
    for hook_id, wf, secret in (
        (HOOK_MAIN, WF_MAIN, WEBHOOK_SECRET_MAIN),
        (HOOK_FLAKY, WF_FLAKY, WEBHOOK_SECRET_FLAKY),
    ):
        dn, dc, vn, vc = seal(master, TENANT_A, hook_id, secret)
        rows.append(
            f"  ('{TENANT_A}', '{wf}', '{hook_id}', {hexb(dc)}, {hexb(dn)}, {hexb(vc)}, {hexb(vn)})"
        )
    w("INSERT INTO webhook_endpoints (tenant_id, workflow_id, hook_id, secret_dek, secret_dek_nonce, secret_ciphertext, secret_nonce) VALUES\n")
    w(",\n".join(rows) + "\n")
    w("ON CONFLICT (tenant_id, hook_id) DO NOTHING;\n\n")

    # --- tenant secrets --------------------------------------------------
    rows = []
    for key_name, value in (
        ("slack_webhook_secret", "ffslack_local_secret_1a2b3c4d"),
        ("smtp_password", "mailpit-accepts-anything"),
    ):
        dn, dc, vn, vc = seal(master, TENANT_A, key_name, value)
        rows.append(
            f"  ('{TENANT_A}', '{key_name}', {hexb(dc)}, {hexb(dn)}, {hexb(vc)}, {hexb(vn)})"
        )
    w("INSERT INTO tenant_secrets (tenant_id, key_name, encrypted_dek, dek_nonce, ciphertext, nonce) VALUES\n")
    w(",\n".join(rows) + "\n")
    w("ON CONFLICT (tenant_id, key_name) DO NOTHING;\n\n")

    w("COMMIT;\n")

    # --- human-readable credentials -------------------------------------
    err = sys.stderr
    err.write("\n================ FlowForge local credentials ================\n")
    err.write(f"tenant_a  id={TENANT_A}\n")
    err.write(f"          api key = {API_KEY_A}\n")
    err.write(f"          hook    = {HOOK_MAIN}  secret = {WEBHOOK_SECRET_MAIN}\n")
    err.write(f"          hook    = {HOOK_FLAKY}  secret = {WEBHOOK_SECRET_FLAKY}\n")
    err.write(f"tenant_b  id={TENANT_B}\n")
    err.write(f"          api key = {API_KEY_B}\n")
    err.write(f"main workflow  = {WF_MAIN}\n")
    err.write(f"main version   = {WF_MAIN_V1}\n")
    err.write("============================================================\n")


if __name__ == "__main__":
    main()
