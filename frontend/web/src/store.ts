// Zustand store.
//
// Key design decision (TRD §7): graph definition and live execution state are
// kept in *separate* slices. A status tick from the WebSocket therefore only
// re-renders the nodes whose status changed — the graph itself is untouched.

import {create} from "zustand";
import type {Node, Edge} from "@xyflow/react";
import type {ExecutionEvent} from "./api";

export type NodeStatus = "idle" | "running" | "success" | "retrying" | "failed" | "dlq" | "skipped";

export interface NodeRuntime {
    status: NodeStatus;
    attempt: number;
    durationMs?: number;
    errorCode?: string;
    errorDetail?: string;
    output?: unknown;
}

export const NODE_STATUS_COLORS: Record<NodeStatus, string> = {
    idle: "#94a3b8",
    running: "#3b82f6",
    success: "#22c55e",
    retrying: "#f59e0b",
    failed: "#ef4444",
    dlq: "#a855f7",
    skipped: "#475569",
};

interface GraphSlice {
    nodes: Node[];
    edges: Edge[];
    setNodes: (nodes: Node[]) => void;
    setEdges: (edges: Edge[]) => void;
    selectedNodeId: string | null;
    selectNode: (id: string | null) => void;
    updateNodeConfig: (id: string, config: Record<string, unknown>) => void;
    addNode: (node: Node) => void;
    resetGraph: (nodes: Node[], edges: Edge[]) => void;
}

interface RuntimeSlice {
    statusByNode: Record<string, NodeRuntime>;
    applyEvent: (e: ExecutionEvent) => void;
    resetRuntime: () => void;
}

const STATUS_MAP: Record<string, NodeStatus> = {
    PENDING: "idle",
    RUNNING: "running",
    SUCCEEDED: "success",
    RETRYING: "retrying",
    FAILED: "failed",
    FAILED_DLQ: "dlq",
    SKIPPED: "skipped",
    REPLAYING: "running",
};

export const useStore = create<GraphSlice & RuntimeSlice>((set, get) => ({
    // --- graph ---------------------------------------------------------------
    nodes: [],
    edges: [],

    setNodes: (nodes) => set({nodes}),
    setEdges: (edges) => set({edges}),
    resetGraph: (nodes, edges) => set({nodes, edges, statusByNode: {}}),

    selectedNodeId: null,
    selectNode: (id) => set({selectedNodeId: id}),

    updateNodeConfig: (id, config) =>
        set({
            nodes: get().nodes.map((n) => (n.id === id ? {...n, data: {...n.data, config}} : n)),
        }),

    addNode: (node) => set({nodes: [...get().nodes, node]}),

    // --- live runtime -------------------------------------------------------
    statusByNode: {},

    applyEvent: (e) => {
        // `_run` is the synthetic execution-level event.
        if (e.node_id === "_run") return;
        const status = STATUS_MAP[e.status] ?? "idle";
        const prev = get().statusByNode[e.node_id];
        set({
            statusByNode: {
                ...get().statusByNode,
                [e.node_id]: {
                    status,
                    // Keep the highest attempt we have seen for this node.
                    attempt: Math.max(prev?.attempt ?? 0, e.attempt),
                    durationMs: e.duration_ms ?? prev?.durationMs,
                    errorCode: e.error_code ?? prev?.errorCode,
                    errorDetail: e.error_detail ?? prev?.errorDetail,
                    output: e.sanitized_output ?? prev?.output,
                },
            },
        });
    },

    resetRuntime: () => set({statusByNode: {}}),
}));
