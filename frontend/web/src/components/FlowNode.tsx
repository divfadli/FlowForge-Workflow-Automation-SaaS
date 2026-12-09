// Custom React Flow node.
//
// Ergonomic requirements from the PRD:
//   * high-contrast per-status ring + badge (idle/running/success/retrying/failed/dlq)
//   * duration in ms once finished
//   * retry attempts shown as "×n"
//   * condition branches labelled on the handle so true/false is unambiguous

import { Handle, Position, type NodeProps } from "@xyflow/react";
import { NODE_STATUS_COLORS, useStore, type NodeStatus } from "../store";
import { paletteByType } from "../graph";

const STATUS_LABEL: Record<NodeStatus, string> = {
  idle: "idle",
  running: "running",
  success: "success",
  retrying: "retrying",
  failed: "failed",
  dlq: "DLQ",
  skipped: "skipped",
};

export interface FlowNodeData {
  label?: string;
  nodeType?: string;
  config?: Record<string, unknown>;
  [key: string]: unknown;
}

export default function FlowNode({ id, data, selected }: NodeProps) {
  const d = data as FlowNodeData;
  const runtime = useStore((s) => s.statusByNode[id]);
  const status: NodeStatus = runtime?.status ?? "idle";
  const meta = paletteByType(d.nodeType ?? "");
  const color = meta?.color ?? "#64748b";
  const statusColor = NODE_STATUS_COLORS[status];
  const isConditional = d.nodeType === "conditional";
  const pulsing = status === "running" || status === "retrying";

  return (
    <div
      className={`ff-node${selected ? " ff-node--selected" : ""}${pulsing ? " ff-node--pulse" : ""}`}
      style={{ borderColor: selected ? color : undefined, boxShadow: `0 0 0 2px ${statusColor}55` }}
      data-status={status}
    >
      <Handle type="target" position={Position.Left} className="ff-handle" />

      <div className="ff-node__head" style={{ background: color }}>
        <span className="ff-node__title">{d.label ?? "Node"}</span>
        <span className="ff-node__badge" style={{ background: statusColor }} title={STATUS_LABEL[status]}>
          {STATUS_LABEL[status]}
        </span>
      </div>

      <div className="ff-node__body">
        <div className="ff-node__type">{d.nodeType}</div>
        <div className="ff-node__meta">
          {runtime?.durationMs != null && <span>{runtime.durationMs} ms</span>}
          {runtime && runtime.attempt > 1 && <span className="ff-node__attempt">attempt ×{runtime.attempt}</span>}
          {runtime?.errorCode && <span className="ff-node__error">{runtime.errorCode}</span>}
        </div>
      </div>

      {isConditional ? (
        <>
          <Handle
            type="source"
            id="true"
            position={Position.Right}
            className="ff-handle ff-handle--true"
            style={{ top: "35%" }}
          />
          <span className="ff-branch-label ff-branch-label--true">true</span>
          <Handle
            type="source"
            id="false"
            position={Position.Right}
            className="ff-handle ff-handle--false"
            style={{ top: "70%" }}
          />
          <span className="ff-branch-label ff-branch-label--false">false</span>
        </>
      ) : (
        <Handle type="source" position={Position.Right} className="ff-handle" />
      )}
    </div>
  );
}
