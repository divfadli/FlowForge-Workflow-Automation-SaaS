-- FlowForge core schema (local baseline).
--
-- Design rules enforced here:
--   1. Every operational table carries tenant_id (IDOR / BOLA defence in depth).
--   2. Composite indexes lead with tenant_id so tenant-scoped queries stay fast.
--   3. Workflow versions are immutable (DB-level trigger, not just app convention).
--   4. Idempotency is enforced by a partial UNIQUE index, so a duplicated
--      webhook cannot create a second execution even under a race.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- ---------------------------------------------------------------------------
-- Tenants
-- ---------------------------------------------------------------------------
CREATE TABLE tenants (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    slug            TEXT        NOT NULL UNIQUE,          -- used in /hooks/:tenant_slug/:hook_id
    name            TEXT        NOT NULL,
    plan_tier       VARCHAR(32) NOT NULL DEFAULT 'free',
    max_concurrency INT         NOT NULL DEFAULT 5,
    monthly_quota   INT         NOT NULL DEFAULT 100,
    -- SHA-256 hex of the raw API key. Never store the key itself.
    api_key_hash    TEXT        NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT tenants_plan_tier_chk CHECK (plan_tier IN ('free','starter','pro','business','enterprise'))
);
CREATE UNIQUE INDEX tenants_api_key_hash_uniq ON tenants (api_key_hash);

-- ---------------------------------------------------------------------------
-- Workflows + immutable versions
-- ---------------------------------------------------------------------------
CREATE TABLE workflows (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id         UUID        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name              TEXT        NOT NULL,
    is_enabled        BOOLEAN     NOT NULL DEFAULT TRUE,
    active_version_id UUID,                                -- FK added after workflow_versions exists
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, name)
);
CREATE INDEX workflows_tenant_enabled_idx ON workflows (tenant_id, is_enabled);

CREATE TABLE workflow_versions (
    id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    workflow_id    UUID        NOT NULL REFERENCES workflows(id) ON DELETE CASCADE,
    tenant_id      UUID        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    version_num    INT         NOT NULL,
    dag_definition JSONB       NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (workflow_id, version_num),
    CONSTRAINT workflow_versions_version_num_chk CHECK (version_num > 0)
);
CREATE INDEX workflow_versions_tenant_idx ON workflow_versions (tenant_id, workflow_id);

ALTER TABLE workflows
    ADD CONSTRAINT workflows_active_version_fk
    FOREIGN KEY (active_version_id) REFERENCES workflow_versions(id) ON DELETE SET NULL;

-- Immutability: a published version may never be mutated. New config == new row.
CREATE OR REPLACE FUNCTION reject_workflow_version_update() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'workflow_versions is append-only (version % cannot be modified)', OLD.version_num
        USING ERRCODE = 'restrict_violation';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER workflow_versions_immutable
    BEFORE UPDATE OR DELETE ON workflow_versions
    FOR EACH ROW EXECUTE FUNCTION reject_workflow_version_update();

-- ---------------------------------------------------------------------------
-- Webhook endpoints (one HMAC secret per inbound hook)
-- ---------------------------------------------------------------------------
CREATE TABLE webhook_endpoints (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id         UUID        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    workflow_id       UUID        NOT NULL REFERENCES workflows(id) ON DELETE CASCADE,
    hook_id           TEXT        NOT NULL,
    -- secret is NOT stored in plaintext: AES-256-GCM envelope (see connectors/crypto.rs)
    secret_dek        BYTEA       NOT NULL,
    secret_dek_nonce  BYTEA       NOT NULL,
    secret_ciphertext BYTEA       NOT NULL,
    secret_nonce      BYTEA       NOT NULL,
    is_enabled        BOOLEAN     NOT NULL DEFAULT TRUE,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, hook_id)
);

-- ---------------------------------------------------------------------------
-- Tenant secrets (envelope encryption: DEK wrapped by local KEK)
-- ---------------------------------------------------------------------------
CREATE TABLE tenant_secrets (
    id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id      UUID        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    key_name       VARCHAR(128) NOT NULL,
    encrypted_dek  BYTEA       NOT NULL,
    dek_nonce      BYTEA       NOT NULL,
    ciphertext     BYTEA       NOT NULL,
    nonce          BYTEA       NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, key_name)
);

-- ---------------------------------------------------------------------------
-- Executions
-- ---------------------------------------------------------------------------
CREATE TABLE workflow_executions (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id        UUID        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    workflow_id      UUID        NOT NULL REFERENCES workflows(id) ON DELETE CASCADE,
    version_id       UUID        NOT NULL REFERENCES workflow_versions(id),
    hook_id          TEXT,
    idempotency_key  VARCHAR(200),
    status           VARCHAR(24) NOT NULL DEFAULT 'PENDING',
    trigger_payload  JSONB       NOT NULL DEFAULT '{}'::jsonb,
    replay_of        UUID        REFERENCES workflow_executions(id) ON DELETE SET NULL,
    replay_from_node TEXT,
    error_code       VARCHAR(64),
    error_detail     TEXT,
    started_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at      TIMESTAMPTZ,
    CONSTRAINT execution_status_chk CHECK (status IN
        ('PENDING','RUNNING','SUCCEEDED','FAILED','FAILED_DLQ','REPLAYING','CANCELLED'))
);

CREATE INDEX executions_tenant_status_idx ON workflow_executions (tenant_id, status, started_at DESC);
CREATE INDEX executions_workflow_idx      ON workflow_executions (tenant_id, workflow_id, started_at DESC);
-- Idempotency: one execution per (tenant, key). NULL keys are exempt.
CREATE UNIQUE INDEX executions_idempotency_uniq
    ON workflow_executions (tenant_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;

-- ---------------------------------------------------------------------------
-- Per-node steps (one row per attempt, so retries are auditable)
-- ---------------------------------------------------------------------------
CREATE TABLE node_execution_steps (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    execution_id     UUID        NOT NULL REFERENCES workflow_executions(id) ON DELETE CASCADE,
    tenant_id        UUID        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    node_id          VARCHAR(128) NOT NULL,
    node_type        VARCHAR(48),
    attempt          INT         NOT NULL DEFAULT 1,
    status           VARCHAR(24) NOT NULL,
    input_sanitized  JSONB       NOT NULL DEFAULT '{}'::jsonb,
    output_sanitized JSONB       NOT NULL DEFAULT '{}'::jsonb,
    error_code       VARCHAR(64),
    error_detail     TEXT,
    duration_ms      INT,
    started_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at      TIMESTAMPTZ,
    CONSTRAINT step_status_chk CHECK (status IN
        ('PENDING','RUNNING','SUCCEEDED','RETRYING','FAILED','SKIPPED','FAILED_DLQ'))
);

CREATE INDEX steps_execution_node_idx ON node_execution_steps (execution_id, node_id, attempt);
CREATE INDEX steps_tenant_idx         ON node_execution_steps (tenant_id, execution_id);

-- ---------------------------------------------------------------------------
-- Dead letter queue
-- ---------------------------------------------------------------------------
CREATE TABLE dead_letter_queue (
    id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id      UUID        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    execution_id   UUID        NOT NULL REFERENCES workflow_executions(id) ON DELETE CASCADE,
    failed_node_id VARCHAR(128) NOT NULL,
    error_code     VARCHAR(64),
    error_detail   TEXT,
    payload_ref    TEXT,                                   -- S3 key when payload was offloaded
    attempts       INT         NOT NULL DEFAULT 1,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    replayed_at    TIMESTAMPTZ
);
CREATE INDEX dlq_tenant_idx ON dead_letter_queue (tenant_id, replayed_at, created_at DESC);

-- ---------------------------------------------------------------------------
-- Audit log (append-only trail for every state transition)
-- ---------------------------------------------------------------------------
CREATE TABLE audit_log (
    id           BIGSERIAL PRIMARY KEY,
    tenant_id    UUID        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    execution_id UUID        REFERENCES workflow_executions(id) ON DELETE SET NULL,
    actor        TEXT        NOT NULL DEFAULT 'system',
    action       VARCHAR(96) NOT NULL,
    detail       JSONB       NOT NULL DEFAULT '{}'::jsonb,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX audit_tenant_idx ON audit_log (tenant_id, created_at DESC);

-- ---------------------------------------------------------------------------
-- Reference-flow sink table (the "DB Insert" node writes here)
-- ---------------------------------------------------------------------------
CREATE TABLE ingested_records (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id    UUID        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    workflow_id  UUID        NOT NULL REFERENCES workflows(id) ON DELETE CASCADE,
    execution_id UUID        NOT NULL REFERENCES workflow_executions(id) ON DELETE CASCADE,
    data         JSONB       NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX ingested_records_tenant_idx ON ingested_records (tenant_id, created_at DESC);
