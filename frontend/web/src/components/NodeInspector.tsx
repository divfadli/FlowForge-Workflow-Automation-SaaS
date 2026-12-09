// Node Inspector — right-hand panel.
//
// Three jobs, per the PRD:
//   1. Edit node config as JSON (schema-driven forms are a later polish step).
//   2. Show upstream input schema so users know what data is available.
//   3. Step Debug: run *just this node* against a sample payload.

import { useEffect, useMemo, useState } from "react";
import { useStore } from "../store";
import { paletteByType } from "../graph";
import { api, ApiError, type StepRow } from "../api";

interface Props {
  workflowId: string | null;
  steps: StepRow[];
  onClose: () => void;
}

export default function NodeInspector({ workflowId, steps, onClose }: Props) {
  const selectedNodeId = useStore((s) => s.selectedNodeId);
  const nodes = useStore((s) => s.nodes);
  const updateNodeConfig = useStore((s) => s.updateNodeConfig);
  const runtime = useStore((s) => (selectedNodeId ? s.statusByNode[selectedNodeId] : undefined));

  const node = nodes.find((n) => n.id === selectedNodeId);
  const data = (node?.data ?? {}) as { label?: string; nodeType?: string; config?: Record<string, unknown> };
  const meta = paletteByType(data.nodeType ?? "");

  const [draft, setDraft] = useState("{}");
  const [jsonError, setJsonError] = useState<string | null>(null);
  const [sampleInput, setSampleInput] = useState(
    '{\n  "order_id": "ord-demo-1",\n  "customer_email": "buyer@local.test",\n  "amount": 42\n}',
  );
  const [testResult, setTestResult] = useState<unknown>(null);
  const [testing, setTesting] = useState(false);

  useEffect(() => {
    setDraft(JSON.stringify(data.config ?? {}, null, 2));
    setTestResult(null);
    setJsonError(null);
    // Re-seed only when the selected node changes.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedNodeId]);

  const nodeSteps = useMemo(
    () => steps.filter((s) => s.node_id === selectedNodeId),
    [steps, selectedNodeId],
  );

  if (!node || !selectedNodeId) {
    return (
      <aside className="ff-inspector ff-inspector--empty">
        <p>Select a node to inspect and configure it.</p>
      </aside>
    );
  }

  const applyConfig = () => {
    try {
      const parsed = JSON.parse(draft) as Record<string, unknown>;
      updateNodeConfig(selectedNodeId, parsed);
      setJsonError(null);
    } catch (e) {
      setJsonError((e as Error).message);
    }
  };

  const runTest = async () => {
    if (!workflowId || !data.nodeType) return;
    setTesting(true);
    setTestResult(null);
    try {
      const input = JSON.parse(sampleInput);
      const config = JSON.parse(draft);
      const res = await api.testNode(workflowId, { node_type: data.nodeType, config, input });
      setTestResult(res);
    } catch (e) {
      setTestResult(
        e instanceof ApiError
          ? { ok: false, error_code: e.code, error: e.message }
          : { ok: false, error: String(e) },
      );
    } finally {
      setTesting(false);
    }
  };

  return (
    <aside className="ff-inspector">
      <header className="ff-inspector__head">
        <div>
          <div className="ff-inspector__eyebrow" style={{ color: meta?.color }}>
            {data.nodeType}
          </div>
          <h2>{data.label ?? node.id}</h2>
          <code className="ff-inspector__id">{node.id}</code>
        </div>
        <button className="ff-btn ff-btn--ghost" onClick={onClose} aria-label="Close inspector">
          ✕
        </button>
      </header>

      {runtime && (
        <section className="ff-section">
          <h3>Runtime</h3>
          <dl className="ff-kv">
            <dt>status</dt>
            <dd>{runtime.status}</dd>
            <dt>attempt</dt>
            <dd>{runtime.attempt || "—"}</dd>
            <dt>duration</dt>
            <dd>{runtime.durationMs != null ? `${runtime.durationMs} ms` : "—"}</dd>
            {runtime.errorCode && (
              <>
                <dt>error</dt>
                <dd className="ff-error">{runtime.errorCode}</dd>
              </>
            )}
          </dl>
          {runtime.errorDetail && <pre className="ff-pre ff-pre--error">{runtime.errorDetail}</pre>}
        </section>
      )}

      <section className="ff-section">
        <h3>Configuration</h3>
        <textarea
          className="ff-code"
          value={draft}
          spellCheck={false}
          rows={12}
          onChange={(e) => setDraft(e.target.value)}
        />
        {jsonError && <p className="ff-error">Invalid JSON: {jsonError}</p>}
        <button className="ff-btn" onClick={applyConfig}>
          Apply configuration
        </button>
      </section>

      <section className="ff-section">
        <h3>Upstream input</h3>
        {nodeSteps.length === 0 ? (
          <p className="ff-muted">No recorded steps for this node in the selected execution.</p>
        ) : (
          <pre className="ff-pre">
            {JSON.stringify(nodeSteps[nodeSteps.length - 1].input_sanitized, null, 2)}
          </pre>
        )}
      </section>

      <section className="ff-section">
        <h3>Step Debug</h3>
        <p className="ff-muted">Run this node in isolation with a sample payload.</p>
        <textarea
          className="ff-code"
          value={sampleInput}
          spellCheck={false}
          rows={6}
          onChange={(e) => setSampleInput(e.target.value)}
        />
        <button className="ff-btn ff-btn--accent" onClick={runTest} disabled={testing || !workflowId}>
          {testing ? "Running…" : "▶ Test node"}
        </button>
        {testResult != null && (
          <pre className={`ff-pre${(testResult as { ok?: boolean }).ok ? "" : " ff-pre--error"}`}>
            {JSON.stringify(testResult, null, 2)}
          </pre>
        )}
        {!workflowId && <p className="ff-muted">Load a workflow first.</p>}
      </section>
    </aside>
  );
}
