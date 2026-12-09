# FlowForge

Multi-tenant workflow automation on a concurrent DAG engine — Rust/Axum/Tokio,
PostgreSQL, NATS JetStream, Redis, MinIO, React Flow.

This repository is the **local development baseline**: everything needed to run,
exercise, and verify the platform on one machine, with no paid third-party
dependencies.

---

## 1. Architecture at a glance

```
                    ┌────────────────────────────────────────────────┐
   browser          │  frontend/web — React + React Flow             │
                    │  canvas · inspector · live trace · DLQ         │
                    └────────────┬─────────────────┬─────────────────┘
                       REST     │                  │  WebSocket (per-execution)
                                ▼                  ▼
                    ┌────────────────────────────────────────────────┐
                    │  backend/api-engine — Rust / Axum / Tokio      │
                    │                                                │
   inbound webhook  │  api ──────────► security ──────► connectors │
   POST /hooks/...  │  (HMAC, limit)   (SSRF, crypto,   (http,     │
                    │                    sanitize)        slack,   │
                    │                                     email)   │
                    │       │                              ▲       │
                    │       ▼                              │       │
                    │  bus (JetStream) ──► worker_pool ──► dag_    │
                    │                       (semaphore)   scheduler│
                    └───┬──────────┬────────────┬─────────────────┘
                        │          │            │
              ┌─────────▼──┐ ┌─────▼─────┐ ┌────▼──────────────┐
              │ PostgreSQL │ │   Redis   │ │ NATS JetStream    │
              │ state+audit│ │ idem+rate │ │ jobs + DLQ        │
              └────────────┘ └───────────┘ └───────────────────┘
```

**Reference flow** (seeded as `order-intake`):
`webhook → validate → db_insert → {email ∥ slack} → logger`

**Request path in one line:** signature verified → idempotency claimed →
execution row committed → job published to JetStream → worker resolves
in-degrees → ready nodes run in parallel under a per-tenant semaphore → every
attempt is sanitized and persisted → failures retry with exponential backoff,
then land in the DLQ with a replay entry point.

### Module boundaries

| Path | Responsibility |
|---|---|
| `api/` | Axum router, handlers, WebSocket hub |
| `dag_scheduler/` | Graph execution, parallelism, retry, DLQ, replay |
| `worker_pool/` | JetStream consumer driving the scheduler |
| `connectors/` | Node implementations + SMTP client |
| `security/` | Auth, HMAC, envelope crypto, sanitizer, SSRF, Redis limits |
| `domain/` | Graph model, DAG validation, event envelope |
| `db/` | Tenant-scoped SQLx repository |
| `bus.rs` | JetStream streams and consumers |

### Repository layout

Frontend and backend are separate top-level trees. Neither imports from the
other; the only contract between them is HTTP + WebSocket.

```
flowforge/
├── frontend/
│   └── web/                  React + TypeScript + React Flow studio
│       ├── src/components/     canvas node, inspector, timeline/DLQ
│       ├── src/api.ts          REST + WebSocket client (the only backend coupling)
│       └── src/{App,graph,store,styles}
│
├── backend/
│   └── api-engine/           Rust workspace (Cargo.toml + crates/core-engine)
│       ├── crates/core-engine/src/{api,dag_scheduler,worker_pool,connectors,security,domain,db}
│       └── Dockerfile
│
├── shared/                   Cross-cutting local-test assets
│   ├── migrations/             0001_init.sql (schema)
│   └── mock-sink/              Slack + flaky-API mock (Node, containerised)
│
├── infra/
│   └── docker-compose.yml    Local stack (postgres, nats, redis, minio, mailpit, mock-sink)
│
└── scripts/
    ├── init_local.sh         infra + schema + seed (LOC-01)
    ├── run_engine.sh         native backend runner
    ├── smoke_test.py         LOC-01…06 acceptance suite
    ├── sign_webhook.py       HMAC signer for manual curl
    └── gen_seed.py           seed generator (envelope-encrypted secrets)
```

`infra/` holds orchestration only; `shared/` holds assets both sides need at
runtime (the schema is applied by the backend, the mock sink is consumed by the
backend's connectors but lives outside both trees so frontend and backend stay
independent).

---

## 2. Tenant isolation model

Isolation is enforced at four independent layers — a bug in one is not a breach:

1. **Transport** — inbound webhooks resolve the tenant from `(slug, hook_id)`,
   never from a client-supplied header. Management calls derive it from the
   API key hash.
2. **Type system** — every repository function takes `&TenantContext`, so an
   unscoped query cannot be written without deliberately ignoring the argument.
3. **SQL** — each statement filters on `tenant_id`; composite indexes lead with
   `tenant_id`.
4. **Storage** — envelope encryption binds the tenant id into the DEK's AAD, so
   a row copied to another tenant fails to decrypt.

Cross-tenant access returns `404`, not `403` — the API does not confirm that a
foreign id exists.

---

## 3. Quick start

Prerequisites: Docker, and either Rust (with a C linker) or the containerised
engine profile.

```bash
# 1. Infrastructure + schema + seed
./scripts/init_local.sh

# 2. Engine — release build (do not use --debug for latency work)
./scripts/run_engine.sh
#    fully containerised instead:  docker compose --profile app up -d

# 3. Web studio
cd frontend/web && npm install && npm run dev

# 4. Verify everything
python scripts/smoke_test.py
```

| Service | URL |
|---|---|
| API engine | http://127.0.0.1:8080 |
| Web studio | http://127.0.0.1:5173 |
| Mailpit (email sink) | http://127.0.0.1:8025 |
| MinIO console | http://127.0.0.1:9001 |
| NATS monitoring | http://127.0.0.1:8222 |
| Mock sink (Slack + flaky API) | http://127.0.0.1:8090 |

### Local credentials (seeded)

| | |
|---|---|
| Tenant A | `tenant-a` · pro · 10 concurrent |
| Tenant A API key | `ff_local_tenant_a_5f3c9d1e7b2a4806` |
| Tenant B | `tenant-b` · free · 2 concurrent |
| Tenant B API key | `ff_local_tenant_b_9a1b4c6d8e0f2735` |
| Webhook | `POST /hooks/tenant-a/hook-main-a` |
| Webhook secret | `whsec_local_main_a_2c4e6f8a1b3d5f70` |
| Flaky webhook | `POST /hooks/tenant-a/hook-flaky-a` |
| Flaky secret | `whsec_local_flaky_a_7d9f1b3e5a7c9e20` |

The API key and secret are printed by `scripts/init_local.sh` and are also in
`scripts/gen_seed.py`.

### Sending a signed webhook manually

```bash
# prints a ready-to-run curl with a valid signature and timestamp
python scripts/sign_webhook.py --payload '{"order_id":"ord-1","customer_email":"a@b.c","amount":10}'

# eval it, or just run the output
eval "$(python scripts/sign_webhook.py --payload '{"order_id":"ord-1","customer_email":"a@b.c","amount":10}')"
```

Add `--idempotency-key demo-1` to test dedupe, `--no-signature` to test
rejection, and `--skew -3600` to test the replay window.

---

## 4. Data model

Ten tables, every operational one carrying `tenant_id`:

| Table | Purpose | Key constraint |
|---|---|---|
| `tenants` | Tenant profile + quota + API key hash | `UNIQUE(slug)`, `UNIQUE(api_key_hash)` |
| `workflows` | Workflow identity, active version pointer | `UNIQUE(tenant_id, name)` |
| `workflow_versions` | Immutable JSONB DAG snapshots | `UNIQUE(workflow_id, version_num)` + update/delete **trigger rejection** |
| `webhook_endpoints` | Per-hook HMAC secret (enveloped) | `UNIQUE(tenant_id, hook_id)` |
| `tenant_secrets` | Integration credentials (enveloped) | `UNIQUE(tenant_id, key_name)` |
| `workflow_executions` | One row per run | **partial** `UNIQUE(tenant_id, idempotency_key)` |
| `node_execution_steps` | One row per attempt | `INDEX(execution_id, node_id, attempt)` |
| `dead_letter_queue` | Terminal failures + replay marker | `INDEX(tenant_id, replayed_at)` |
| `audit_log` | Append-only state transitions | `INDEX(tenant_id, created_at DESC)` |
| `ingested_records` | Reference flow's DB-insert sink | `INDEX(tenant_id, created_at DESC)` |

Because a step row exists **per attempt**, retry history is auditable rather
than overwritten — that is what the timeline and the "exactly 3 attempts"
assertion read.

---

## 5. Event contract

The same envelope goes to NATS and down the WebSocket:

```json
{
  "event_id": "0194f1a2-7b3c-7000-8000-000000000001",
  "tenant_id": "11111111-1111-4111-8111-111111111111",
  "execution_id": "01a258b5-…",
  "workflow_version_id": "aaaaaaaa-0000-4000-8000-000000000011",
  "node_id": "slack",
  "attempt": 1,
  "status": "SUCCEEDED",
  "duration_ms": 5,
  "sanitized_output": { "channel": "#ops-alerts", "delivered": true, "status": 200 },
  "timestamp": "2026-12-09T02:49:00Z"
}
```

Node statuses: `PENDING RUNNING SUCCEEDED RETRYING FAILED FAILED_DLQ SKIPPED`.
A synthetic `node_id: "_run"` event carries the terminal execution status.

**`sanitized_output` is sanitized server-side before publication.** The
WebSocket layer forwards verbatim; it is not a second line of defence, it is
downstream of the one that matters.

---

## 6. Security controls

| Control | Implementation | Verified by |
|---|---|---|
| Webhook authenticity | HMAC-SHA256 over `"{timestamp}.{body}"`, constant-time compare | `06a`, `06b` |
| Replay resistance | ±300s timestamp window, signed *with* the body | `06c` |
| Idempotency | Redis `SET NX EX` claim + partial unique index | `03d`–`03f` |
| Body size | `DefaultBodyLimit` (1 MiB) before handler buffering | `06d` |
| Rate limiting | Redis fixed-window counter, per tenant | — |
| SSRF / egress | Scheme allowlist → host allowlist → DNS resolve → per-IP CIDR classification; fails closed | `06f`, `06g`, `06h` |
| Secret storage | AES-256-GCM envelope; tenant id + key name as AAD | unit tests |
| Log/stream masking | Recursive sanitizer at the single write choke point | `06j`, `06k` |
| Tenant isolation | `&TenantContext` in every repo fn + `tenant_id` in every predicate | `05c`, `05d`, `05e` |
| Graph integrity | Kahn's topological sort, orphan check, single-trigger check | `06i` |
| SQL injection | Parameterized `sqlx` everywhere; no string interpolation of input | — |

### SSRF semantics

`SSRF_ALLOW_PRIVATE=false` blocks loopback, RFC1918, CGNAT, link-local,
metadata, multicast and reserved ranges (v4 and v6, including IPv4-mapped v6).

Local dev sets `SSRF_ALLOW_PRIVATE=true` **with** an explicit
`SSRF_ALLOWED_HOSTS` allowlist, so the mock sinks are reachable but
`169.254.169.254` and arbitrary private ranges still are not — which is exactly
what `06f`/`06g`/`06h` assert.

---

## 7. Retry, DLQ and replay

Retry policy (`delay = min(max_delay, base_delay × 2^attempt) + jitter`,
jitter ≤ 25% of the capped delay):

| Error class | Behaviour |
|---|---|
| Timeout, connect error, `408`, `429`, `5xx` | Retry, then DLQ |
| Other `4xx`, schema validation failure | Straight to DLQ (deterministic, retrying is waste) |
| Egress blocked | Straight to DLQ (security — never retried) |

Replay resumes from the failed node: prior successes are rehydrated from
`node_execution_steps` and passed as `pre_succeeded` + `prior_outputs`, so
`slack` re-runs while `trigger`, `validate` and `save` do not. Asserted by
`04i`.

---

## 8. Test suite

```bash
python scripts/smoke_test.py             # all scenarios
python scripts/smoke_test.py --only 04   # just retry/DLQ/replay
```

49 assertions across six scenarios:

| Code | Scenario | What it proves |
|---|---|---|
| LOC-01 | Infrastructure & schema | Containers healthy, tenant auth works, invalid keys rejected, two tenants independent |
| LOC-02 | Happy path | 202 accepted, run succeeds < 250 ms server-side (after warm-up), all 6 nodes succeed, Slack + email delivered, DB row written |
| LOC-03 | Validation & idempotency | Invalid payload → DLQ at the validator; duplicate key → `duplicate:true` and the **same** execution id |
| LOC-04 | Retry, DLQ, replay | Exactly 3 attempts, RETRYING observed, DLQ row created, replay succeeds from the failed node without re-running prior nodes |
| LOC-05 | Concurrency & isolation | 12 concurrent runs all succeed; tenant B cannot list, read, or replay tenant A's data |
| LOC-06 | Security gates | Unsigned/bad-secret/stale webhooks 401; oversized body rejected; SSRF to metadata and private CIDR blocked while the allowlisted mock is reachable; cyclic graph 422; secrets masked in step logs |

### A note on the 250 ms criterion

LOC-02 measures **warmed** execution. The reason is worth recording because it
is easy to misdiagnose.

Measured on this machine (Windows, loopback, all sinks local):

| Build | Warmed total | Notes |
|---|---|---|
| `cargo build --release` | **33–40 ms** | queue latency 10–21 ms + graph 20–30 ms |
| `cargo build` (debug) | 250–450 ms | flapped the threshold |

The original failure was **not** cold start and **not** graph execution — it was
running an unoptimised binary. SQLx row decoding, serde, AES-GCM and HMAC are
all hot-path work, and a debug build of them is several times slower. Nothing
else about the engine changed.

`scripts/run_engine.sh` therefore builds **release by default**; pass `--debug`
when you want a fast recompile loop, but do not read latency numbers from it.

The suite still runs one unasserted warm-up execution and prints the cold
number, so a genuine cold-start regression stays visible rather than being
hidden behind a threshold that happens to pass.

### Why durations look noisy under load

`workflow_executions.started_at → finished_at` is wall-clock per run, so
concurrent runs inflate each other — 12 parallel runs in LOC-05 overlap and
their measured durations rise accordingly. LOC-02 runs *before* LOC-05 and reads
only its own execution, so it is unaffected. When profiling, always filter to a
single run rather than scanning the table.

Rust unit tests (36) cover DAG validation, backoff bounds, HMAC replay,
envelope crypto (cross-tenant move, tamper, wrong key name), sanitizer depth,
and SSRF IP classification:

```bash
cd backend/api-engine && cargo test
```

---

## 9. Fault injection

The mock sink exposes a control plane so retry/DLQ can be driven deterministically:

```bash
# every call to /external/unstable fails with 503
curl -X POST http://127.0.0.1:8090/control/fault \
     -H 'content-type: application/json' -d '{"mode":"error","status":503}'

# hang forever, to exercise the per-node timeout
curl -X POST http://127.0.0.1:8090/control/fault \
     -H 'content-type: application/json' -d '{"mode":"hang"}'

# fail only the next 2 calls, then recover
curl -X POST http://127.0.0.1:8090/control/fault \
     -H 'content-type: application/json' -d '{"mode":"error","status":503,"remaining":2}'

# inspect / reset
curl http://127.0.0.1:8090/control/requests
curl -X POST http://127.0.0.1:8090/control/reset
```

---

## 10. UI walkthrough

1. Paste a tenant API key into the header — the tenant badge and workflow
   selector populate.
2. The canvas loads the seeded graph with a minimap, snap-to-grid and
   auto-layout. Dragging a connection that would close a cycle is rejected
   client-side before any request is sent.
3. **Run** queues an execution; nodes light up live over the WebSocket
   (`idle → running → success`, or `retrying → dlq`), each showing duration.
4. Selecting a node opens the inspector: runtime facts, editable JSON config,
   the upstream payload it actually received, and **Test node** for an isolated
   step run.
5. A DLQ entry exposes **Replay from node**; the replay run resumes at the
   failed node and the entry is marked `replayed`.

---

## 11. Configuration

All settings live in `.env` (see `.env.example`). Notable knobs:

| Variable | Default | Notes |
|---|---|---|
| `FF_MASTER_KEY` | seeded dev key | 32-byte base64 KEK; replace for anything real |
| `NODE_TIMEOUT_MS` | 5000 | Per-attempt timeout |
| `RETRY_MAX_ATTEMPTS` / `RETRY_BASE_DELAY_MS` / `RETRY_MAX_DELAY_MS` | 3 / 200 / 5000 | Global retry policy, overridable per node |
| `WORKER_GLOBAL_CONCURRENCY` | 32 | Process-wide in-flight cap |
| `MAX_BODY_BYTES` | 1048576 | Inbound body limit |
| `RATE_LIMIT_PER_MINUTE` | 300 | Per tenant |
| `SSRF_ALLOW_PRIVATE` | true locally | Must be `false` in production |
| `SSRF_ALLOWED_HOSTS` | local sinks | Only honoured when the flag is on |

---

## 12. Known gaps (deliberately out of scope for the baseline)

- Payloads above the configured cap are rejected rather than offloaded to S3 —
  the MinIO bucket is provisioned and reachable, but the offload path is not wired.
- `frontend/web` edits graphs locally; publishing a new immutable version is
  implemented server-side (`POST /workflows/{id}/versions`) and verifiable by
  curl, but there is no save button in the canvas yet.
- Scheduled/cron triggers and the plugin marketplace are specified in the PRD
  but not built.
- The JWT/session model is replaced by per-tenant API keys, which is sufficient
  for local verification and keeps the trust boundary explicit.
- The SMTP client is plaintext (no AUTH/TLS) because Mailpit accepts that; a
  production deployment needs an authenticated submission client.
