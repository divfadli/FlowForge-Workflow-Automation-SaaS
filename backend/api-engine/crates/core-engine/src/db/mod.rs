//! PostgreSQL repository layer (SQLx).
//!
//! Every function takes `&TenantContext` so tenant scoping is not optional at
//! the call site. All statements are parameterized — no string interpolation of
//! user input anywhere in this module.

use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use uuid::Uuid;

use crate::error::{AppError, AppResult};
use crate::security::crypto::Envelope;
use crate::security::TenantContext;

#[derive(Debug, Clone)]
pub struct WebhookTarget {
    pub tenant_id: Uuid,
    pub tenant_slug: String,
    pub workflow_id: Uuid,
    pub version_id: Uuid,
    pub hook_id: String,
    pub secret: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutionRow {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub workflow_id: Uuid,
    pub workflow_name: String,
    pub version_id: Uuid,
    pub status: String,
    pub idempotency_key: Option<String>,
    pub trigger_payload: serde_json::Value,
    pub replay_of: Option<Uuid>,
    pub replay_from_node: Option<String>,
    pub error_code: Option<String>,
    pub error_detail: Option<String>,
    pub started_at: chrono::DateTime<chrono::Utc>,
    pub finished_at: Option<chrono::DateTime<chrono::Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StepRow {
    pub node_id: String,
    pub node_type: Option<String>,
    pub attempt: i32,
    pub status: String,
    pub input_sanitized: serde_json::Value,
    pub output_sanitized: serde_json::Value,
    pub error_code: Option<String>,
    pub error_detail: Option<String>,
    pub duration_ms: Option<i32>,
    pub started_at: chrono::DateTime<chrono::Utc>,
    pub finished_at: Option<chrono::DateTime<chrono::Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DlqRow {
    pub id: Uuid,
    pub execution_id: Uuid,
    pub failed_node_id: String,
    pub error_code: Option<String>,
    pub error_detail: Option<String>,
    pub attempts: i32,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub replayed_at: Option<chrono::DateTime<chrono::Utc>>,
}

#[derive(Clone)]
pub struct Store {
    pub pool: PgPool,
    pub envelope: Envelope,
}

impl Store {
    pub fn new(pool: PgPool, master_key: &[u8; 32]) -> Self {
        Self {
            pool,
            envelope: Envelope::new(master_key),
        }
    }

    // -----------------------------------------------------------------------
    // Webhook resolution
    // -----------------------------------------------------------------------

    /// Resolve `(tenant_slug, hook_id)` to a workflow version + decrypted
    /// secret. Deliberately returns NotFound for both "no such tenant" and
    /// "hook disabled" so the endpoint is not an enumeration oracle.
    pub async fn resolve_webhook(
        &self,
        tenant_slug: &str,
        hook_id: &str,
    ) -> AppResult<WebhookTarget> {
        let row = sqlx::query_as::<
            _,
            (
                Uuid,
                String,
                Uuid,
                Uuid,
                String,
                Vec<u8>,
                Vec<u8>,
                Vec<u8>,
                Vec<u8>,
            ),
        >(
            r#"
            SELECT t.id, t.slug, w.id, w.active_version_id, e.hook_id,
                   e.secret_dek, e.secret_dek_nonce, e.secret_ciphertext, e.secret_nonce
            FROM webhook_endpoints e
            JOIN tenants t   ON t.id = e.tenant_id
            JOIN workflows w ON w.id = e.workflow_id
            WHERE t.slug = $1
              AND e.hook_id = $2
              AND e.is_enabled = TRUE
              AND w.is_enabled = TRUE
              AND w.active_version_id IS NOT NULL
            "#,
        )
        .bind(tenant_slug)
        .bind(hook_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| AppError::Internal(e.into()))?
        .ok_or(AppError::NotFound("webhook endpoint"))?;

        let secret =
            self.envelope
                .open(&row.0.to_string(), &row.4, &row.6, &row.5, &row.8, &row.7)?;

        Ok(WebhookTarget {
            tenant_id: row.0,
            tenant_slug: row.1,
            workflow_id: row.2,
            version_id: row.3,
            hook_id: row.4,
            secret,
        })
    }

    pub async fn tenant_by_slug(&self, tenant_slug: &str) -> AppResult<TenantContext> {
        let row = sqlx::query_as::<_, (Uuid, String, String, i32)>(
            "SELECT id, slug, plan_tier, max_concurrency FROM tenants WHERE slug = $1",
        )
        .bind(tenant_slug)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| AppError::Internal(e.into()))?
        .ok_or(AppError::NotFound("tenant"))?;
        Ok(TenantContext {
            tenant_id: row.0,
            slug: row.1,
            plan_tier: row.2,
            max_concurrency: row.3,
        })
    }

    /// Verify a raw API key belongs to the tenant that owns the execution.
    /// Used for the WebSocket handshake (browsers cannot set custom headers).
    pub async fn authorize_execution_read(
        &self,
        execution_id: Uuid,
        api_key: &str,
    ) -> AppResult<Uuid> {
        let hash = crate::security::crypto::sha256_hex(api_key);
        let row = sqlx::query_as::<_, (Uuid,)>(
            r#"
            SELECT e.tenant_id
            FROM workflow_executions e
            JOIN tenants t ON t.id = e.tenant_id
            WHERE e.id = $1 AND t.api_key_hash = $2
            "#,
        )
        .bind(execution_id)
        .bind(&hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| AppError::Internal(e.into()))?
        .ok_or(AppError::NotFound("execution"))?;
        Ok(row.0)
    }

    /// Does this tenant already have an execution with this idempotency key?
    pub async fn find_by_idempotency(
        &self,
        ctx: &TenantContext,
        key: &str,
    ) -> AppResult<Option<Uuid>> {
        let row = sqlx::query_as::<_, (Uuid,)>(
            "SELECT id FROM workflow_executions WHERE tenant_id = $1 AND idempotency_key = $2",
        )
        .bind(ctx.tenant_id)
        .bind(key)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| AppError::Internal(e.into()))?;
        Ok(row.map(|r| r.0))
    }

    // -----------------------------------------------------------------------
    // Workflow version resolution
    // -----------------------------------------------------------------------

    pub async fn dag_definition(
        &self,
        tenant_id: Uuid,
        version_id: Uuid,
    ) -> AppResult<serde_json::Value> {
        let row = sqlx::query_as::<_, (serde_json::Value,)>(
            "SELECT dag_definition FROM workflow_versions WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_id)
        .bind(version_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| AppError::Internal(e.into()))?
        .ok_or(AppError::NotFound("workflow version"))?;
        Ok(row.0)
    }

    // -----------------------------------------------------------------------
    // Executions
    // -----------------------------------------------------------------------

    pub async fn create_execution(
        &self,
        ctx: &TenantContext,
        workflow_id: Uuid,
        version_id: Uuid,
        hook_id: Option<&str>,
        idempotency_key: Option<&str>,
        payload: &serde_json::Value,
    ) -> AppResult<Uuid> {
        let id = Uuid::now_v7();
        // ON CONFLICT on the idempotency partial index makes this safe under a
        // concurrent double-submit: the loser gets 0 rows and we return the
        // existing id. Belt-and-braces alongside the Redis claim.
        let inserted = sqlx::query_as::<_, (Uuid,)>(
            r#"
            INSERT INTO workflow_executions
                (id, tenant_id, workflow_id, version_id, hook_id, idempotency_key, status, trigger_payload)
            VALUES ($1, $2, $3, $4, $5, $6, 'PENDING', $7)
            ON CONFLICT (tenant_id, idempotency_key) WHERE idempotency_key IS NOT NULL
            DO NOTHING
            RETURNING id
            "#,
        )
        .bind(id)
        .bind(ctx.tenant_id)
        .bind(workflow_id)
        .bind(version_id)
        .bind(hook_id)
        .bind(idempotency_key)
        .bind(payload)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| AppError::Internal(e.into()))?;

        if let Some(row) = inserted {
            return Ok(row.0);
        }
        // Duplicate: return the pre-existing execution.
        let key = idempotency_key
            .ok_or_else(|| AppError::Internal(anyhow::anyhow!("conflict without key")))?;
        self.find_by_idempotency(ctx, key).await?.ok_or_else(|| {
            AppError::Internal(anyhow::anyhow!("idempotency conflict but row missing"))
        })
    }

    pub async fn mark_execution_status(
        &self,
        tenant_id: Uuid,
        execution_id: Uuid,
        status: &str,
        error: Option<(&str, &str)>,
    ) -> AppResult<()> {
        let terminal = matches!(status, "SUCCEEDED" | "FAILED" | "FAILED_DLQ" | "CANCELLED");
        sqlx::query(
            r#"
            UPDATE workflow_executions
            SET status = $3,
                finished_at = CASE WHEN $4 THEN now() ELSE finished_at END,
                error_code  = COALESCE($5, error_code),
                error_detail = COALESCE($6, error_detail)
            WHERE tenant_id = $1 AND id = $2
            "#,
        )
        .bind(tenant_id)
        .bind(execution_id)
        .bind(status)
        .bind(terminal)
        .bind(error.map(|e| e.0))
        .bind(error.map(|e| e.1))
        .execute(&self.pool)
        .await
        .map_err(|e| AppError::Internal(e.into()))?;
        Ok(())
    }

    pub async fn get_execution(&self, ctx: &TenantContext, id: Uuid) -> AppResult<ExecutionRow> {
        let r = sqlx::query_as::<
            _,
            (
                Uuid,
                Uuid,
                Uuid,
                String,
                Uuid,
                String,
                Option<String>,
                serde_json::Value,
                Option<Uuid>,
                Option<String>,
                Option<String>,
                Option<String>,
                chrono::DateTime<chrono::Utc>,
                Option<chrono::DateTime<chrono::Utc>>,
            ),
        >(
            r#"
            SELECT e.id, e.tenant_id, e.workflow_id, w.name, e.version_id, e.status,
                   e.idempotency_key, e.trigger_payload, e.replay_of, e.replay_from_node,
                   e.error_code, e.error_detail, e.started_at, e.finished_at
            FROM workflow_executions e
            JOIN workflows w ON w.id = e.workflow_id
            WHERE e.tenant_id = $1 AND e.id = $2
            "#,
        )
        .bind(ctx.tenant_id)
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| AppError::Internal(e.into()))?
        .ok_or(AppError::NotFound("execution"))?;

        Ok(ExecutionRow {
            id: r.0,
            tenant_id: r.1,
            workflow_id: r.2,
            workflow_name: r.3,
            version_id: r.4,
            status: r.5,
            idempotency_key: r.6,
            trigger_payload: r.7,
            replay_of: r.8,
            replay_from_node: r.9,
            error_code: r.10,
            error_detail: r.11,
            started_at: r.12,
            finished_at: r.13,
        })
    }

    pub async fn list_executions(
        &self,
        ctx: &TenantContext,
        limit: i64,
    ) -> AppResult<Vec<ExecutionRow>> {
        let rows = sqlx::query_as::<
            _,
            (
                Uuid,
                Uuid,
                Uuid,
                String,
                Uuid,
                String,
                Option<String>,
                serde_json::Value,
                Option<Uuid>,
                Option<String>,
                Option<String>,
                Option<String>,
                chrono::DateTime<chrono::Utc>,
                Option<chrono::DateTime<chrono::Utc>>,
            ),
        >(
            r#"
            SELECT e.id, e.tenant_id, e.workflow_id, w.name, e.version_id, e.status,
                   e.idempotency_key, '{}'::jsonb, e.replay_of, e.replay_from_node,
                   e.error_code, e.error_detail, e.started_at, e.finished_at
            FROM workflow_executions e
            JOIN workflows w ON w.id = e.workflow_id
            WHERE e.tenant_id = $1
            ORDER BY e.started_at DESC
            LIMIT $2
            "#,
        )
        .bind(ctx.tenant_id)
        .bind(limit.clamp(1, 200))
        .fetch_all(&self.pool)
        .await
        .map_err(|e| AppError::Internal(e.into()))?;

        Ok(rows
            .into_iter()
            .map(|r| ExecutionRow {
                id: r.0,
                tenant_id: r.1,
                workflow_id: r.2,
                workflow_name: r.3,
                version_id: r.4,
                status: r.5,
                idempotency_key: r.6,
                trigger_payload: r.7,
                replay_of: r.8,
                replay_from_node: r.9,
                error_code: r.10,
                error_detail: r.11,
                started_at: r.12,
                finished_at: r.13,
            })
            .collect())
    }

    // -----------------------------------------------------------------------
    // Steps
    // -----------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    pub async fn record_step(
        &self,
        tenant_id: Uuid,
        execution_id: Uuid,
        node_id: &str,
        node_type: Option<&str>,
        attempt: u32,
        status: &str,
        input: &serde_json::Value,
        output: &serde_json::Value,
        error: Option<(&str, &str)>,
        duration_ms: Option<u64>,
    ) -> AppResult<()> {
        sqlx::query(
            r#"
            INSERT INTO node_execution_steps
                (execution_id, tenant_id, node_id, node_type, attempt, status,
                 input_sanitized, output_sanitized, error_code, error_detail, duration_ms,
                 started_at, finished_at)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,
                    now() - make_interval(secs => COALESCE($12,0)::double precision / 1000.0), now())
            "#,
        )
        .bind(execution_id)
        .bind(tenant_id)
        .bind(node_id)
        .bind(node_type)
        .bind(attempt as i32)
        .bind(status)
        .bind(input)
        .bind(output)
        .bind(error.map(|e| e.0))
        .bind(error.map(|e| e.1))
        .bind(duration_ms.map(|d| d as i32))
        .bind(duration_ms.map(|d| d as f64))
        .execute(&self.pool)
        .await
        .map_err(|e| AppError::Internal(e.into()))?;
        Ok(())
    }

    /// Latest non-superseded step per node — what the UI timeline renders.
    pub async fn list_steps(
        &self,
        ctx: &TenantContext,
        execution_id: Uuid,
    ) -> AppResult<Vec<StepRow>> {
        let rows = sqlx::query_as::<
            _,
            (
                String,
                Option<String>,
                i32,
                String,
                serde_json::Value,
                serde_json::Value,
                Option<String>,
                Option<String>,
                Option<i32>,
                chrono::DateTime<chrono::Utc>,
                Option<chrono::DateTime<chrono::Utc>>,
            ),
        >(
            r#"
            SELECT node_id, node_type, attempt, status, input_sanitized, output_sanitized,
                   error_code, error_detail, duration_ms, started_at, finished_at
            FROM node_execution_steps
            WHERE tenant_id = $1 AND execution_id = $2
            ORDER BY started_at ASC, attempt ASC
            "#,
        )
        .bind(ctx.tenant_id)
        .bind(execution_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| AppError::Internal(e.into()))?;

        Ok(rows
            .into_iter()
            .map(|r| StepRow {
                node_id: r.0,
                node_type: r.1,
                attempt: r.2,
                status: r.3,
                input_sanitized: r.4,
                output_sanitized: r.5,
                error_code: r.6,
                error_detail: r.7,
                duration_ms: r.8,
                started_at: r.9,
                finished_at: r.10,
            })
            .collect())
    }

    /// Nodes that already succeeded in an execution (used to seed a replay).
    pub async fn succeeded_nodes(
        &self,
        tenant_id: Uuid,
        execution_id: Uuid,
    ) -> AppResult<Vec<String>> {
        let rows = sqlx::query_as::<_, (String,)>(
            r#"
            SELECT DISTINCT node_id FROM node_execution_steps
            WHERE tenant_id = $1 AND execution_id = $2 AND status = 'SUCCEEDED'
            "#,
        )
        .bind(tenant_id)
        .bind(execution_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| AppError::Internal(e.into()))?;
        Ok(rows.into_iter().map(|r| r.0).collect())
    }

    /// Sanitized output of the last successful attempt for a node — the data a
    /// downstream node sees as its input on replay.
    pub async fn last_success_output(
        &self,
        tenant_id: Uuid,
        execution_id: Uuid,
        node_id: &str,
    ) -> AppResult<Option<serde_json::Value>> {
        let row = sqlx::query_as::<_, (serde_json::Value,)>(
            r#"
            SELECT output_sanitized FROM node_execution_steps
            WHERE tenant_id = $1 AND execution_id = $2 AND node_id = $3 AND status = 'SUCCEEDED'
            ORDER BY attempt DESC LIMIT 1
            "#,
        )
        .bind(tenant_id)
        .bind(execution_id)
        .bind(node_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| AppError::Internal(e.into()))?;
        Ok(row.map(|r| r.0))
    }

    // -----------------------------------------------------------------------
    // DLQ
    // -----------------------------------------------------------------------

    pub async fn push_dlq(
        &self,
        tenant_id: Uuid,
        execution_id: Uuid,
        failed_node_id: &str,
        error_code: &str,
        error_detail: &str,
        attempts: i32,
    ) -> AppResult<Uuid> {
        let id = Uuid::now_v7();
        sqlx::query(
            r#"
            INSERT INTO dead_letter_queue
                (id, tenant_id, execution_id, failed_node_id, error_code, error_detail, attempts)
            VALUES ($1,$2,$3,$4,$5,$6,$7)
            "#,
        )
        .bind(id)
        .bind(tenant_id)
        .bind(execution_id)
        .bind(failed_node_id)
        .bind(error_code)
        .bind(error_detail)
        .bind(attempts)
        .execute(&self.pool)
        .await
        .map_err(|e| AppError::Internal(e.into()))?;
        Ok(id)
    }

    pub async fn list_dlq(&self, ctx: &TenantContext, limit: i64) -> AppResult<Vec<DlqRow>> {
        let rows = sqlx::query_as::<_, (Uuid, Uuid, String, Option<String>, Option<String>, i32, chrono::DateTime<chrono::Utc>, Option<chrono::DateTime<chrono::Utc>>)>(
            r#"
            SELECT id, execution_id, failed_node_id, error_code, error_detail, attempts, created_at, replayed_at
            FROM dead_letter_queue
            WHERE tenant_id = $1
            ORDER BY created_at DESC
            LIMIT $2
            "#,
        )
        .bind(ctx.tenant_id)
        .bind(limit.clamp(1, 200))
        .fetch_all(&self.pool)
        .await
        .map_err(|e| AppError::Internal(e.into()))?;

        Ok(rows
            .into_iter()
            .map(|r| DlqRow {
                id: r.0,
                execution_id: r.1,
                failed_node_id: r.2,
                error_code: r.3,
                error_detail: r.4,
                attempts: r.5,
                created_at: r.6,
                replayed_at: r.7,
            })
            .collect())
    }

    pub async fn get_dlq(&self, ctx: &TenantContext, dlq_id: Uuid) -> AppResult<DlqRow> {
        let row = sqlx::query_as::<_, (Uuid, Uuid, String, Option<String>, Option<String>, i32, chrono::DateTime<chrono::Utc>, Option<chrono::DateTime<chrono::Utc>>)>(
            r#"
            SELECT id, execution_id, failed_node_id, error_code, error_detail, attempts, created_at, replayed_at
            FROM dead_letter_queue
            WHERE tenant_id = $1 AND id = $2
            "#,
        )
        .bind(ctx.tenant_id)
        .bind(dlq_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| AppError::Internal(e.into()))?
        .ok_or(AppError::NotFound("dlq entry"))?;

        Ok(DlqRow {
            id: row.0,
            execution_id: row.1,
            failed_node_id: row.2,
            error_code: row.3,
            error_detail: row.4,
            attempts: row.5,
            created_at: row.6,
            replayed_at: row.7,
        })
    }

    pub async fn mark_dlq_replayed(&self, tenant_id: Uuid, dlq_id: Uuid) -> AppResult<()> {
        sqlx::query(
            "UPDATE dead_letter_queue SET replayed_at = now() WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_id)
        .bind(dlq_id)
        .execute(&self.pool)
        .await
        .map_err(|e| AppError::Internal(e.into()))?;
        Ok(())
    }

    /// Clone an execution into a new REPLAYING run that resumes from a node.
    pub async fn create_replay(
        &self,
        ctx: &TenantContext,
        parent: &ExecutionRow,
        from_node: &str,
    ) -> AppResult<Uuid> {
        let id = Uuid::now_v7();
        sqlx::query(
            r#"
            INSERT INTO workflow_executions
                (id, tenant_id, workflow_id, version_id, hook_id, status, trigger_payload,
                 replay_of, replay_from_node)
            VALUES ($1,$2,$3,$4,NULL,'REPLAYING',$5,$6,$7)
            "#,
        )
        .bind(id)
        .bind(ctx.tenant_id)
        .bind(parent.workflow_id)
        .bind(parent.version_id)
        .bind(&parent.trigger_payload)
        .bind(parent.id)
        .bind(from_node)
        .execute(&self.pool)
        .await
        .map_err(|e| AppError::Internal(e.into()))?;
        Ok(id)
    }

    // -----------------------------------------------------------------------
    // Reference-flow sink + audit
    // -----------------------------------------------------------------------

    pub async fn insert_ingested_record(
        &self,
        tenant_id: Uuid,
        workflow_id: Uuid,
        execution_id: Uuid,
        data: &serde_json::Value,
    ) -> AppResult<Uuid> {
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO ingested_records (id, tenant_id, workflow_id, execution_id, data)
             VALUES ($1,$2,$3,$4,$5)",
        )
        .bind(id)
        .bind(tenant_id)
        .bind(workflow_id)
        .bind(execution_id)
        .bind(data)
        .execute(&self.pool)
        .await
        .map_err(|e| AppError::Internal(e.into()))?;
        Ok(id)
    }

    pub async fn audit(
        &self,
        tenant_id: Uuid,
        execution_id: Option<Uuid>,
        action: &str,
        detail: &serde_json::Value,
    ) -> AppResult<()> {
        sqlx::query(
            "INSERT INTO audit_log (tenant_id, execution_id, action, detail) VALUES ($1,$2,$3,$4)",
        )
        .bind(tenant_id)
        .bind(execution_id)
        .bind(action)
        .bind(detail)
        .execute(&self.pool)
        .await
        .map_err(|e| AppError::Internal(e.into()))?;
        Ok(())
    }

    /// Workflow + active version lookup, tenant-scoped (management API).
    pub async fn workflow_active_version(
        &self,
        ctx: &TenantContext,
        workflow_id: Uuid,
    ) -> AppResult<(String, Uuid, Uuid)> {
        let row = sqlx::query_as::<_, (String, Uuid, Uuid)>(
            r#"
            SELECT w.name, w.id, w.active_version_id
            FROM workflows w
            WHERE w.tenant_id = $1 AND w.id = $2 AND w.is_enabled = TRUE
              AND w.active_version_id IS NOT NULL
            "#,
        )
        .bind(ctx.tenant_id)
        .bind(workflow_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| AppError::Internal(e.into()))?
        .ok_or(AppError::NotFound("workflow"))?;
        Ok(row)
    }

    pub async fn list_workflows(&self, ctx: &TenantContext) -> AppResult<Vec<serde_json::Value>> {
        let rows =
            sqlx::query_as::<_, (Uuid, String, bool, Uuid, i32, chrono::DateTime<chrono::Utc>)>(
                r#"
            SELECT w.id, w.name, w.is_enabled, w.active_version_id, v.version_num, w.created_at
            FROM workflows w
            LEFT JOIN workflow_versions v ON v.id = w.active_version_id
            WHERE w.tenant_id = $1
            ORDER BY w.created_at DESC
            "#,
            )
            .bind(ctx.tenant_id)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| AppError::Internal(e.into()))?;

        Ok(rows
            .into_iter()
            .map(|r| {
                serde_json::json!({
                    "id": r.0, "name": r.1, "is_enabled": r.2,
                    "active_version_id": r.3, "version_num": r.4, "created_at": r.5
                })
            })
            .collect())
    }
}
