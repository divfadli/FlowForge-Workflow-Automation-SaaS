// Execution timeline + DLQ panel. Doubles as the replay control surface.

import { useState } from "react";
import { api, ApiError, type DlqRow, type ExecutionRow, type StepRow } from "../api";

interface Props {
  executions: ExecutionRow[];
  selectedExecutionId: string | null;
  onSelect: (id: string) => void;
  steps: StepRow[];
  dlq: DlqRow[];
  onReplay: (newExecutionId: string) => void;
  onRefresh: () => void;
}

const STATUS_CLASS: Record<string, string> = {
  SUCCEEDED: "ff-pill--ok",
  RUNNING: "ff-pill--run",
  REPLAYING: "ff-pill--run",
  PENDING: "ff-pill--idle",
  RETRYING: "ff-pill--warn",
  FAILED: "ff-pill--err",
  FAILED_DLQ: "ff-pill--dlq",
};

export default function ExecutionTimeline({
  executions,
  selectedExecutionId,
  onSelect,
  steps,
  dlq,
  onReplay,
  onRefresh,
}: Props) {
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const replay = async (row: DlqRow) => {
    setBusy(row.id);
    setError(null);
    try {
      const res = await api.replay(row.id);
      onReplay(res.execution_id);
    } catch (e) {
      setError(e instanceof ApiError ? `${e.code}: ${e.message}` : String(e));
    } finally {
      setBusy(null);
    }
  };

  return (
    <section className="ff-timeline">
      <div className="ff-timeline__col">
        <header className="ff-timeline__head">
          <h3>Executions</h3>
          <button className="ff-btn ff-btn--ghost" onClick={onRefresh}>
            ⟳
          </button>
        </header>
        <ul className="ff-list">
          {executions.length === 0 && <li className="ff-muted">No executions yet.</li>}
          {executions.map((x) => (
            <li
              key={x.id}
              className={`ff-list__item${x.id === selectedExecutionId ? " is-active" : ""}`}
              onClick={() => onSelect(x.id)}
            >
              <div className="ff-list__row">
                <span className={`ff-pill ${STATUS_CLASS[x.status] ?? "ff-pill--idle"}`}>{x.status}</span>
                <span className="ff-mono ff-muted">{x.id.slice(0, 8)}</span>
              </div>
              <div className="ff-list__sub">
                {x.workflow_name}
                {x.replay_of && <span className="ff-tag">replay</span>}
              </div>
            </li>
          ))}
        </ul>
      </div>

      <div className="ff-timeline__col ff-timeline__col--wide">
        <header className="ff-timeline__head">
          <h3>Node timeline</h3>
        </header>
        {steps.length === 0 ? (
          <p className="ff-muted">Select an execution to see per-node steps.</p>
        ) : (
          <table className="ff-table">
            <thead>
              <tr>
                <th>Node</th>
                <th>Attempt</th>
                <th>Status</th>
                <th>Duration</th>
                <th>Output</th>
              </tr>
            </thead>
            <tbody>
              {steps.map((s, i) => (
                <tr key={`${s.node_id}-${s.attempt}-${i}`}>
                  <td>
                    <span className="ff-mono">{s.node_id}</span>
                    <div className="ff-muted ff-small">{s.node_type}</div>
                  </td>
                  <td>×{s.attempt}</td>
                  <td>
                    <span className={`ff-pill ${STATUS_CLASS[s.status] ?? "ff-pill--idle"}`}>{s.status}</span>
                  </td>
                  <td>{s.duration_ms != null ? `${s.duration_ms} ms` : "—"}</td>
                  <td className="ff-cell-json">
                    <pre className="ff-pre ff-pre--tight">
                      {JSON.stringify(s.output_sanitized ?? {}, null, 2)}
                    </pre>
                    {s.error_detail && <div className="ff-error ff-small">{s.error_detail}</div>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      <div className="ff-timeline__col">
        <header className="ff-timeline__head">
          <h3>Dead Letter Queue</h3>
        </header>
        {error && <p className="ff-error">{error}</p>}
        <ul className="ff-list">
          {dlq.length === 0 && <li className="ff-muted">DLQ is empty.</li>}
          {dlq.map((row) => (
            <li key={row.id} className="ff-list__item">
              <div className="ff-list__row">
                <span className="ff-mono">{row.failed_node_id}</span>
                {row.replayed_at ? (
                  <span className="ff-pill ff-pill--ok">replayed</span>
                ) : (
                  <span className="ff-pill ff-pill--dlq">{row.error_code ?? "FAILED"}</span>
                )}
              </div>
              <div className="ff-list__sub ff-small">{row.error_detail?.slice(0, 120)}</div>
              <div className="ff-list__row">
                <span className="ff-muted ff-small">attempts: {row.attempts}</span>
                {!row.replayed_at && (
                  <button
                    className="ff-btn ff-btn--accent ff-btn--sm"
                    disabled={busy === row.id}
                    onClick={() => replay(row)}
                  >
                    {busy === row.id ? "Replaying…" : "↻ Replay from node"}
                  </button>
                )}
              </div>
            </li>
          ))}
        </ul>
      </div>
    </section>
  );
}
