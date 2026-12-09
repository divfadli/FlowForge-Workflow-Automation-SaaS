// Node palette + the seed workflow, so the canvas is non-empty on first load.

import type {Node, Edge} from "@xyflow/react";

export interface PaletteItem {
    type: string;
    label: string;
    color: string;
    hint: string;
    defaultConfig: Record<string, unknown>;
}

export const PALETTE: PaletteItem[] = [
    {
        type: "trigger_webhook",
        label: "Trigger Webhook",
        color: "#0ea5e9",
        hint: "Inbound HTTP entry point",
        defaultConfig: {description: "Inbound webhook trigger"},
    },
    {
        type: "validate",
        label: "Validator",
        color: "#14b8a6",
        hint: "Check required fields & types",
        defaultConfig: {required: ["order_id"], types: {order_id: "string"}},
    },
    {
        type: "db_insert",
        label: "DB Insert",
        color: "#6366f1",
        hint: "Persist payload to PostgreSQL",
        defaultConfig: {table: "ingested_records"},
    },
    {
        type: "conditional",
        label: "Conditional Branch",
        color: "#f59e0b",
        hint: "true / false routing",
        defaultConfig: {field: "amount", op: "gt", value: 0},
    },
    {
        type: "parallel_split",
        label: "Parallel Split",
        color: "#8b5cf6",
        hint: "Fan out independent branches",
        defaultConfig: {},
    },
    {
        type: "email",
        label: "Email",
        color: "#ec4899",
        hint: "Send via local SMTP (Mailpit)",
        defaultConfig: {
            to: "{{trigger.customer_email}}",
            subject: "Order {{trigger.order_id}} received",
            body: "Thanks for your order.",
        },
    },
    {
        type: "slack",
        label: "Slack",
        color: "#22c55e",
        hint: "Post to mock Slack sink",
        defaultConfig: {channel: "#ops-alerts", text: "New order {{trigger.order_id}}"},
    },
    {
        type: "http",
        label: "HTTP Request",
        color: "#ef4444",
        hint: "Outbound call (SSRF-guarded)",
        defaultConfig: {method: "POST", url: "http://127.0.0.1:8090/external/unstable"},
    },
    {
        type: "logger",
        label: "Logger",
        color: "#64748b",
        hint: "Audit log entry",
        defaultConfig: {level: "info", message: "flow complete"},
    },
];

export function paletteByType(type: string): PaletteItem | undefined {
    return PALETTE.find((p) => p.type === type);
}

/** Mirrors the seeded `order-intake` workflow served by the engine. */
export const SEED_NODES: Node[] = [
    {
        id: "trigger",
        type: "flowforge",
        position: {x: 60, y: 200},
        data: {label: "Trigger Webhook", nodeType: "trigger_webhook", config: {description: "Inbound order webhook"}},
    },
    {
        id: "validate",
        type: "flowforge",
        position: {x: 300, y: 200},
        data: {
            label: "Validator",
            nodeType: "validate",
            config: {
                required: ["order_id", "customer_email", "amount"],
                types: {order_id: "string", customer_email: "string", amount: "number"},
            },
        },
    },
    {
        id: "save",
        type: "flowforge",
        position: {x: 540, y: 200},
        data: {label: "DB Insert", nodeType: "db_insert", config: {table: "ingested_records"}},
    },
    {
        id: "email",
        type: "flowforge",
        position: {x: 800, y: 100},
        data: {
            label: "Email",
            nodeType: "email",
            config: {
                to: "{{trigger.customer_email}}",
                subject: "Order {{trigger.order_id}} received",
                body: "Thanks! We received your order of {{trigger.amount}}.",
            },
        },
    },
    {
        id: "slack",
        type: "flowforge",
        position: {x: 800, y: 300},
        data: {
            label: "Slack",
            nodeType: "slack",
            config: {
                channel: "#ops-alerts",
                text: "New order {{trigger.order_id}} ({{trigger.amount}}) saved.",
            },
        },
    },
    {
        id: "log",
        type: "flowforge",
        position: {x: 1060, y: 300},
        data: {label: "Logger", nodeType: "logger", config: {level: "info", message: "flow complete"}},
    },
];

export const SEED_EDGES: Edge[] = [
    {id: "e1", source: "trigger", target: "validate"},
    {id: "e2", source: "validate", target: "save", label: "true"},
    {id: "e3", source: "save", target: "email"},
    {id: "e4", source: "save", target: "slack"},
    {id: "e5", source: "slack", target: "log"},
];

// ---------------------------------------------------------------------------
// Client-side cycle prevention (TRD §7) — reacts on every connection drag.
// ---------------------------------------------------------------------------

export function wouldCreateCycle(edges: Edge[], source: string, target: string): boolean {
    if (source === target) return true;
    // Walk forward from `target`; if we can reach `source`, the new edge closes a loop.
    const adjacency = new Map<string, string[]>();
    for (const e of edges) {
        const list = adjacency.get(e.source) ?? [];
        list.push(e.target);
        adjacency.set(e.source, list);
    }
    const stack = [target];
    const seen = new Set<string>();
    while (stack.length) {
        const current = stack.pop()!;
        if (current === source) return true;
        if (seen.has(current)) continue;
        seen.add(current);
        for (const next of adjacency.get(current) ?? []) stack.push(next);
    }
    return false;
}

/** Simple layered auto-layout: depth = longest path from a root. */
export function autoLayout(nodes: Node[], edges: Edge[]): Node[] {
    const indegree = new Map<string, number>();
    nodes.forEach((n) => indegree.set(n.id, 0));
    edges.forEach((e) => indegree.set(e.target, (indegree.get(e.target) ?? 0) + 1));

    const depth = new Map<string, number>();
    const queue = nodes.filter((n) => (indegree.get(n.id) ?? 0) === 0).map((n) => n.id);
    queue.forEach((id) => depth.set(id, 0));

    const out = new Map<string, string[]>();
    edges.forEach((e) => {
        const list = out.get(e.source) ?? [];
        list.push(e.target);
        out.set(e.source, list);
    });

    const remaining = new Map(indegree);
    while (queue.length) {
        const id = queue.shift()!;
        for (const next of out.get(id) ?? []) {
            depth.set(next, Math.max(depth.get(next) ?? 0, (depth.get(id) ?? 0) + 1));
            const left = (remaining.get(next) ?? 1) - 1;
            remaining.set(next, left);
            if (left <= 0) queue.push(next);
        }
    }

    const perDepth = new Map<number, number>();
    return nodes.map((n) => {
        const d = depth.get(n.id) ?? 0;
        const index = perDepth.get(d) ?? 0;
        perDepth.set(d, index + 1);
        return {...n, position: {x: 60 + d * 260, y: 80 + index * 170}};
    });
}
