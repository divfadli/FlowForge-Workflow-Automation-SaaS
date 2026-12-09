// FlowForge Studio — main shell.
//
// Layout:
//   ┌ header: tenant + workflow + Run ─────────────────────────────┐
//   ├ palette │ canvas (React Flow)                 │ inspector     │
//   ├ execution timeline / DLQ (collapsible) ────────────────────┤
//
// The canvas is the source of truth for the graph; runtime status lives in the
// store's separate runtime slice and is fed by the WebSocket trace.

import {useCallback, useEffect, useMemo, useRef, useState} from "react";
import {
    Background,
    BackgroundVariant,
    Controls,
    MiniMap,
    ReactFlow,
    ReactFlowProvider,
    addEdge,
    useEdgesState,
    useNodesState,
    type Connection,
    type Edge,
    type Node,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";

import FlowNode from "./components/FlowNode";
import NodeInspector from "./components/NodeInspector";
import ExecutionTimeline from "./components/ExecutionTimeline";
import {PALETTE, SEED_EDGES, SEED_NODES, autoLayout, wouldCreateCycle} from "./graph";
import {useStore} from "./store";
import {api, getApiKey, openTrace, setApiKey, ApiError, type DlqRow, type ExecutionRow, type StepRow} from "./api";

const nodeTypes = {flowforge: FlowNode};

function Studio() {
    const [nodes, setNodes, onNodesChange] = useNodesState<Node>(SEED_NODES);
    const [edges, setEdges, onEdgesChange] = useEdgesState<Edge>(SEED_EDGES);

    const [apiKey, setKey] = useState(getApiKey());
    const [me, setMe] = useState<{slug: string; plan_tier: string; max_concurrency: number} | null>(null);

    const [workflows, setWorkflows] = useState<Array<{id: string; name: string; version_num: number | null}>>([]);
    const [workflowId, setWorkflowId] = useState<string | null>(null);

    const [executions, setExecutions] = useState<ExecutionRow[]>([]);
    const [selectedExecutionId, setSelectedExecutionId] = useState<string | null>(null);
    const [steps, setSteps] = useState<StepRow[]>([]);
    const [dlq, setDlq] = useState<DlqRow[]>([]);

    const [traceState, setTraceState] = useState<"connecting" | "open" | "closed" | "off">("off");
    const [showInspector, setShowInspector] = useState(true);
    const [banner, setBanner] = useState<{kind: "info" | "error"; text: string} | null>(null);
    const [running, setRunning] = useState(false);

    const selectedNodeId = useStore((s) => s.selectedNodeId);
    const selectNode = useStore((s) => s.selectNode);
    const applyEvent = useStore((s) => s.applyEvent);
    const resetRuntime = useStore((s) => s.resetRuntime);
    const syncNodes = useStore((s) => s.setNodes);

    // Keep the store's graph mirror in sync so the inspector can read config.
    useEffect(() => {
        syncNodes(nodes);
    }, [nodes, syncNodes]);

    const closeTrace = useRef<(() => void) | null>(null);

    // --- bootstrap ----------------------------------------------------------
    const refreshLists = useCallback(async () => {
        try {
            const [execs, d] = await Promise.all([api.executions(50), api.dlq(50)]);
            setExecutions(execs.executions);
            setDlq(d.dlq);
        } catch {
            /* surfaced by the individual actions */
        }
    }, []);

    const bootstrap = useCallback(async () => {
        if (!getApiKey()) {
            setBanner({kind: "info", text: "Paste a tenant API key to connect."});
            return;
        }
        try {
            const [profile, wfs] = await Promise.all([api.me(), api.workflows()]);
            setMe(profile);
            setWorkflows(wfs.workflows);
            if (wfs.workflows.length > 0) setWorkflowId((cur) => cur ?? wfs.workflows[0].id);
            setBanner(null);
            await refreshLists();
        } catch (e) {
            const msg = e instanceof ApiError ? `${e.code}: ${e.message}` : String(e);
            setBanner({kind: "error", text: `Could not connect: ${msg}`});
        }
    }, [refreshLists]);

    useEffect(() => {
        void bootstrap();
    }, [bootstrap]);

    // --- live trace ---------------------------------------------------------
    const subscribe = useCallback(
        (executionId: string) => {
            closeTrace.current?.();
            resetRuntime();
            closeTrace.current = openTrace(
                executionId,
                (ev) => applyEvent(ev),
                (state) => setTraceState(state === "connecting" ? "connecting" : state === "open" ? "open" : "closed")
            );
        },
        [applyEvent, resetRuntime]
    );

    useEffect(() => () => closeTrace.current?.(), []);

    // Poll while a run is in flight so the timeline and DLQ stay fresh.
    useEffect(() => {
        if (!selectedExecutionId) return;
        let active = true;
        const tick = async () => {
            try {
                const detail = await api.execution(selectedExecutionId);
                if (!active) return;
                setSteps(detail.steps);
                if (["SUCCEEDED", "FAILED", "FAILED_DLQ"].includes(detail.execution.status)) {
                    await refreshLists();
                }
            } catch {
                /* ignore transient errors */
            }
        };
        void tick();
        const handle = window.setInterval(tick, 1200);
        return () => {
            active = false;
            window.clearInterval(handle);
        };
    }, [selectedExecutionId, refreshLists]);

    // --- graph interactions -------------------------------------------------
    const onConnect = useCallback(
        (connection: Connection) => {
            if (!connection.source || !connection.target) return;
            if (wouldCreateCycle(edges, connection.source, connection.target)) {
                setBanner({kind: "error", text: "That connection would create a cycle — blocked."});
                return;
            }
            setBanner(null);
            setEdges((eds) =>
                addEdge({...connection, id: `e-${Date.now()}`, label: connection.sourceHandle ?? undefined}, eds)
            );
        },
        [edges, setEdges]
    );

    const onDrop = useCallback(
        (event: React.DragEvent) => {
            event.preventDefault();
            const type = event.dataTransfer.getData("application/flowforge-node");
            if (!type) return;
            const item = PALETTE.find((p) => p.type === type);
            if (!item) return;

            const bounds = (event.currentTarget as HTMLElement).getBoundingClientRect();
            const position = {
                x: event.clientX - bounds.left - 90,
                y: event.clientY - bounds.top - 30,
            };
            const id = `${type}-${Math.random().toString(36).slice(2, 7)}`;

            setNodes((nds) => [
                ...nds,
                {
                    id,
                    type: "flowforge",
                    position,
                    data: {label: item.label, nodeType: item.type, config: {...item.defaultConfig}},
                },
            ]);
        },
        [setNodes]
    );

    const onDragOver = useCallback((event: React.DragEvent) => {
        event.preventDefault();
        event.dataTransfer.dropEffect = "move";
    }, []);

    // --- actions ------------------------------------------------------------
    const runWorkflow = async () => {
        if (!workflowId) {
            setBanner({kind: "error", text: "No workflow loaded."});
            return;
        }
        setRunning(true);
        try {
            const payload = {
                order_id: `ord-${Date.now()}`,
                customer_email: "buyer@local.test",
                amount: 42.5,
            };
            const res = await api.run(workflowId, payload);
            setBanner({kind: "info", text: `Execution ${res.execution_id.slice(0, 8)} queued.`});
            resetRuntime();
            subscribe(res.execution_id);
            setSelectedExecutionId(res.execution_id);
            await refreshLists();
        } catch (e) {
            const msg = e instanceof ApiError ? `${e.code}: ${e.message}` : String(e);
            setBanner({kind: "error", text: `Run failed: ${msg}`});
        } finally {
            setRunning(false);
        }
    };

    const selectExecution = async (id: string) => {
        setSelectedExecutionId(id);
        resetRuntime();
        try {
            const detail = await api.execution(id);
            setSteps(detail.steps);
            // Backfill the canvas from persisted steps before the socket catches up.
            for (const step of detail.steps) {
                applyEvent({
                    event_id: `${step.node_id}-${step.attempt}`,
                    tenant_id: "",
                    execution_id: id,
                    workflow_version_id: "",
                    node_id: step.node_id,
                    attempt: step.attempt,
                    status: step.status,
                    duration_ms: step.duration_ms ?? undefined,
                    sanitized_output: step.output_sanitized,
                    error_code: step.error_code ?? undefined,
                    error_detail: step.error_detail ?? undefined,
                    timestamp: step.started_at,
                });
            }
            subscribe(id);
        } catch (e) {
            setBanner({kind: "error", text: String(e)});
        }
    };

    const minimapColor = useMemo(
        () => (n: Node) => {
            const d = n.data as {nodeType?: string};
            return PALETTE.find((p) => p.type === d.nodeType)?.color ?? "#94a3b8";
        },
        []
    );

    return (
        <div className="ff-app">
            <header className="ff-header">
                <div className="ff-brand">
                    <span className="ff-logo">◆</span>
                    <div>
                        <div className="ff-brand__name">FlowForge Studio</div>
                        <div className="ff-brand__sub">
                            {me
                                ? `${me.slug} · ${me.plan_tier} · max ${me.max_concurrency} concurrent`
                                : "not connected"}
                        </div>
                    </div>
                </div>

                <div className="ff-header__controls">
                    <label className="ff-field">
                        <span>API key</span>
                        <input
                            type="password"
                            value={apiKey}
                            placeholder="ff_local_tenant_a_…"
                            onChange={(e) => setKey(e.target.value)}
                            onBlur={() => {
                                setApiKey(apiKey.trim());
                                void bootstrap();
                            }}
                        />
                    </label>

                    <label className="ff-field">
                        <span>Workflow</span>
                        <select
                            value={workflowId ?? ""}
                            onChange={(e) => setWorkflowId(e.target.value)}
                            disabled={workflows.length === 0}
                        >
                            {workflows.length === 0 && <option value="">—</option>}
                            {workflows.map((w) => (
                                <option key={w.id} value={w.id}>
                                    {w.name} (v{w.version_num ?? "?"})
                                </option>
                            ))}
                        </select>
                    </label>

                    <button className="ff-btn ff-btn--accent" onClick={runWorkflow} disabled={running || !workflowId}>
                        {running ? "Queuing…" : "▶ Run"}
                    </button>
                </div>
            </header>

            {banner && (
                <div className={`ff-banner ff-banner--${banner.kind}`}>
                    {banner.text}
                    <button className="ff-btn ff-btn--ghost ff-btn--sm" onClick={() => setBanner(null)}>
                        ✕
                    </button>
                </div>
            )}

            <div className="ff-main">
                <aside className="ff-palette">
                    <h3>Nodes</h3>
                    <p className="ff-muted ff-small">Drag onto the canvas.</p>
                    {PALETTE.map((item) => (
                        <div
                            key={item.type}
                            className="ff-palette__item"
                            draggable
                            onDragStart={(e) => {
                                e.dataTransfer.setData("application/flowforge-node", item.type);
                                e.dataTransfer.effectAllowed = "move";
                            }}
                            title={item.hint}
                        >
                            <span className="ff-palette__dot" style={{background: item.color}} />
                            <span>{item.label}</span>
                        </div>
                    ))}

                    <div className="ff-palette__tools">
                        <button
                            className="ff-btn ff-btn--ghost ff-btn--sm"
                            onClick={() => setNodes((n) => autoLayout(n, edges))}
                        >
                            ⇲ Auto-layout
                        </button>
                        <button
                            className="ff-btn ff-btn--ghost ff-btn--sm"
                            onClick={() => {
                                setNodes(SEED_NODES);
                                setEdges(SEED_EDGES);
                                resetRuntime();
                            }}
                        >
                            ↺ Reset graph
                        </button>
                    </div>
                </aside>

                <div className="ff-canvas" onDrop={onDrop} onDragOver={onDragOver}>
                    <ReactFlow
                        nodes={nodes}
                        edges={edges}
                        onNodesChange={onNodesChange}
                        onEdgesChange={onEdgesChange}
                        onConnect={onConnect}
                        onNodeClick={(_, n) => {
                            selectNode(n.id);
                            setShowInspector(true);
                        }}
                        onPaneClick={() => selectNode(null)}
                        nodeTypes={nodeTypes}
                        fitView
                        snapToGrid
                        snapGrid={[20, 20]}
                        defaultEdgeOptions={{animated: false, style: {strokeWidth: 2}}}
                        proOptions={{hideAttribution: true}}
                    >
                        <Background variant={BackgroundVariant.Dots} gap={20} size={1} color="#1e293b" />
                        <Controls />
                        <MiniMap
                            pannable
                            zoomable
                            nodeColor={minimapColor}
                            maskColor="rgba(2,6,23,0.7)"
                            style={{background: "#0f172a"}}
                        />
                    </ReactFlow>

                    <div className={`ff-trace ff-trace--${traceState}`}>
                        <span className="ff-trace__dot" />
                        trace: {traceState}
                    </div>
                </div>

                {showInspector && (
                    <NodeInspector
                        workflowId={workflowId}
                        steps={steps}
                        onClose={() => {
                            setShowInspector(false);
                            selectNode(null);
                        }}
                    />
                )}
            </div>

            <ExecutionTimeline
                executions={executions}
                selectedExecutionId={selectedExecutionId}
                onSelect={selectExecution}
                steps={steps}
                dlq={dlq}
                onReplay={(newId) => {
                    setBanner({kind: "info", text: `Replay queued: ${newId.slice(0, 8)}`});
                    void selectExecution(newId);
                }}
                onRefresh={refreshLists}
            />

            <footer className="ff-footer">
                <span className="ff-mono ff-small">
                    {selectedNodeId ? `selected: ${selectedNodeId}` : "no node selected"}
                </span>
                <span className="ff-muted ff-small">local dev · secrets are masked in every log and stream</span>
            </footer>
        </div>
    );
}

export default function App() {
    return (
        <ReactFlowProvider>
            <Studio />
        </ReactFlowProvider>
    );
}
