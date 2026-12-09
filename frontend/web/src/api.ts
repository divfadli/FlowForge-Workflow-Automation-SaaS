// Typed API client for the FlowForge engine.
// The API key is kept in localStorage so a reload does not lose the session.

export const API_BASE: string =
    (import.meta as unknown as {env?: Record<string, string>}).env?.VITE_API_BASE ?? "http://127.0.0.1:8080";

const KEY_STORAGE = "flowforge.apiKey";

export function getApiKey(): string {
    return localStorage.getItem(KEY_STORAGE) ?? "";
}

export function setApiKey(key: string): void {
    localStorage.setItem(KEY_STORAGE, key);
}

export interface ExecutionRow {
    id: string;
    tenant_id: string;
    workflow_id: string;
    workflow_name: string;
    version_id: string;
    status: string;
    idempotency_key: string | null;
    trigger_payload: unknown;
    replay_of: string | null;
    replay_from_node: string | null;
    error_code: string | null;
    error_detail: string | null;
    started_at: string;
    finished_at: string | null;
}

export interface StepRow {
    node_id: string;
    node_type: string | null;
    attempt: number;
    status: string;
    input_sanitized: unknown;
    output_sanitized: unknown;
    error_code: string | null;
    error_detail: string | null;
    duration_ms: number | null;
    started_at: string;
    finished_at: string | null;
}

export interface DlqRow {
    id: string;
    execution_id: string;
    failed_node_id: string;
    error_code: string | null;
    error_detail: string | null;
    attempts: number;
    created_at: string;
    replayed_at: string | null;
}

export interface WorkflowRow {
    id: string;
    name: string;
    is_enabled: boolean;
    active_version_id: string | null;
    version_num: number | null;
    created_at: string;
}

export class ApiError extends Error {
    constructor(readonly status: number, readonly code: string, message: string, readonly issues: unknown[] = []) {
        super(message);
    }
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
    const res = await fetch(`${API_BASE}${path}`, {
        ...init,
        headers: {
            "content-type": "application/json",
            ...(getApiKey() ? {authorization: `Bearer ${getApiKey()}`} : {}),
            ...(init.headers ?? {}),
        },
    });

    const text = await res.text();
    const body = text ? JSON.parse(text) : null;

    if (!res.ok) {
        const err = body?.error ?? {};
        throw new ApiError(res.status, err.code ?? "unknown_error", err.message ?? res.statusText, err.issues ?? []);
    }
    return body as T;
}

export const api = {
    me: () =>
        request<{tenant_id: string; slug: string; plan_tier: string; max_concurrency: number}>("/api/v1/tenants/me"),

    workflows: () => request<{workflows: WorkflowRow[]}>("/api/v1/workflows"),

    executions: (limit = 50) => request<{executions: ExecutionRow[]}>(`/api/v1/executions?limit=${limit}`),

    execution: (id: string) => request<{execution: ExecutionRow; steps: StepRow[]}>(`/api/v1/executions/${id}`),

    dlq: (limit = 50) => request<{dlq: DlqRow[]}>(`/api/v1/dlq?limit=${limit}`),

    replay: (dlqId: string) =>
        request<{execution_id: string; replay_of: string; from_node: string; status: string}>(
            `/api/v1/dlq/${dlqId}/replay`,
            {method: "POST"}
        ),

    run: (workflowId: string, payload: unknown) =>
        request<{execution_id: string; status: string}>(`/api/v1/workflows/${workflowId}/run`, {
            method: "POST",
            body: JSON.stringify({payload}),
        }),

    publishVersion: (workflowId: string, dag: unknown) =>
        request<{version_id: string; version_num: number; topological_order: string[]}>(
            `/api/v1/workflows/${workflowId}/versions`,
            {method: "POST", body: JSON.stringify({dag_definition: dag})}
        ),

    testNode: (workflowId: string, body: {node_type: string; config?: unknown; input?: unknown}) =>
        request<{ok: boolean; duration_ms: number; output?: unknown; error?: string}>(
            `/api/v1/workflows/${workflowId}/test-node`,
            {method: "POST", body: JSON.stringify(body)}
        ),
};

// ---------------------------------------------------------------------------
// Live execution trace via WebSocket
// ---------------------------------------------------------------------------

export interface ExecutionEvent {
    event_id: string;
    tenant_id: string;
    execution_id: string;
    workflow_version_id: string;
    node_id: string;
    attempt: number;
    status: string;
    duration_ms?: number;
    sanitized_output?: unknown;
    error_code?: string;
    error_detail?: string;
    timestamp: string;
}

export function openTrace(
    executionId: string,
    onEvent: (e: ExecutionEvent) => void,
    onState: (state: "connecting" | "open" | "closed") => void
): () => void {
    let closed = false;
    let retry = 0;
    let socket: WebSocket | null = null;
    let reconnectTimer: number | undefined;

    const connect = () => {
        if (closed) return;
        onState("connecting");
        const url = `${API_BASE.replace(
            /^http/,
            "ws"
        )}/api/v1/ws/executions/${executionId}?api_key=${encodeURIComponent(getApiKey())}`;
        socket = new WebSocket(url);

        socket.onopen = () => {
            retry = 0;
            onState("open");
        };
        socket.onmessage = (msg) => {
            try {
                onEvent(JSON.parse(msg.data as string) as ExecutionEvent);
            } catch {
                /* ignore malformed frame */
            }
        };
        socket.onclose = () => {
            onState("closed");
            if (closed) return;
            // Exponential backoff, capped: the canvas resyncs via REST on reconnect.
            const delay = Math.min(8000, 500 * 2 ** retry++);
            reconnectTimer = window.setTimeout(connect, delay);
        };
        socket.onerror = () => socket?.close();
    };

    connect();

    return () => {
        closed = true;
        window.clearTimeout(reconnectTimer);
        socket?.close();
    };
}
