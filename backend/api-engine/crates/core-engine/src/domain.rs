//! Workflow graph domain model + DAG validation.
//!
//! Validation is the security boundary for the whole engine: an invalid graph
//! must never be persisted, because the scheduler assumes acyclicity and full
//! reachability when it computes in-degrees.

use std::collections::{HashMap, HashSet, VecDeque};

use serde::{Deserialize, Serialize};

use crate::error::ValidationIssue;

// ---------------------------------------------------------------------------
// Node vocabulary
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeType {
    TriggerWebhook,
    Validate,
    DbInsert,
    Conditional,
    ParallelSplit,
    Email,
    Slack,
    Http,
    Logger,
}

impl NodeType {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "trigger_webhook" => Self::TriggerWebhook,
            "validate" => Self::Validate,
            "db_insert" => Self::DbInsert,
            "conditional" => Self::Conditional,
            "parallel_split" => Self::ParallelSplit,
            "email" => Self::Email,
            "slack" => Self::Slack,
            "http" => Self::Http,
            "logger" => Self::Logger,
            _ => return None,
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::TriggerWebhook => "trigger_webhook",
            Self::Validate => "validate",
            Self::DbInsert => "db_insert",
            Self::Conditional => "conditional",
            Self::ParallelSplit => "parallel_split",
            Self::Email => "email",
            Self::Slack => "slack",
            Self::Http => "http",
            Self::Logger => "logger",
        }
    }

    /// Only triggers may have zero in-degree.
    pub fn is_trigger(self) -> bool {
        matches!(self, Self::TriggerWebhook)
    }

    /// Nodes that perform outbound network I/O are SSRF-relevant.
    pub fn does_egress(self) -> bool {
        matches!(self, Self::Http | Self::Slack | Self::Email)
    }
}

// ---------------------------------------------------------------------------
// Graph structures
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeDef {
    pub id: String,
    #[serde(rename = "type")]
    pub node_type: String,
    #[serde(default)]
    pub position: Option<Position>,
    #[serde(default)]
    pub config: serde_json::Value,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct Position {
    pub x: f64,
    pub y: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EdgeDef {
    pub id: String,
    pub source: String,
    pub target: String,
    /// `"true"` / `"false"` on edges leaving a Conditional node.
    #[serde(default)]
    pub condition: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DagDefinition {
    pub nodes: Vec<NodeDef>,
    #[serde(default)]
    pub edges: Vec<EdgeDef>,
}

/// Topologically ordered plan produced once per execution.
#[derive(Debug, Clone)]
pub struct DagPlan {
    pub nodes: HashMap<String, NodeDef>,
    pub successors: HashMap<String, Vec<EdgeDef>>,
    pub predecessors: HashMap<String, Vec<String>>,
    pub topological_order: Vec<String>,
    pub trigger_id: String,
}

impl DagPlan {
    pub fn node_type(&self, id: &str) -> Option<NodeType> {
        self.nodes
            .get(id)
            .and_then(|n| NodeType::parse(&n.node_type))
    }

    /// Nodes whose predecessors have all succeeded (or that are the trigger).
    pub fn ready_nodes(
        &self,
        succeeded: &HashSet<String>,
        scheduled: &HashSet<String>,
    ) -> Vec<String> {
        self.topological_order
            .iter()
            .filter(|id| !succeeded.contains(*id) && !scheduled.contains(*id))
            .filter(|id| {
                if **id == self.trigger_id {
                    return true;
                }
                self.predecessors
                    .get(*id)
                    .map(|preds| preds.iter().all(|p| succeeded.contains(p)))
                    .unwrap_or(false)
            })
            .cloned()
            .collect()
    }
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

pub fn validate_dag(dag: &DagDefinition) -> Result<DagPlan, Vec<ValidationIssue>> {
    let mut issues = Vec::new();

    if dag.nodes.is_empty() {
        issues.push(ValidationIssue::new(
            "empty_graph",
            "workflow must contain at least one node",
        ));
        return Err(issues);
    }
    if dag.nodes.len() > 500 {
        issues.push(ValidationIssue::new(
            "graph_too_large",
            "workflow exceeds 500 nodes",
        ));
    }

    // --- unique ids + known types -----------------------------------------
    let mut nodes = HashMap::new();
    for n in &dag.nodes {
        if n.id.trim().is_empty() {
            issues.push(ValidationIssue::new(
                "empty_node_id",
                "node id must not be empty",
            ));
            continue;
        }
        if nodes.insert(n.id.clone(), n.clone()).is_some() {
            issues.push(ValidationIssue::at(
                "duplicate_node_id",
                "duplicate node id",
                n.id.clone(),
            ));
        }
        if NodeType::parse(&n.node_type).is_none() {
            issues.push(ValidationIssue::at(
                "unknown_node_type",
                format!("unknown node type '{}'", n.node_type),
                n.id.clone(),
            ));
        }
    }

    // --- edge endpoints ----------------------------------------------------
    let mut successors: HashMap<String, Vec<EdgeDef>> = HashMap::new();
    let mut predecessors: HashMap<String, Vec<String>> = HashMap::new();
    let mut indegree: HashMap<String, usize> = nodes.keys().map(|k| (k.clone(), 0)).collect();
    let mut seen_edges = HashSet::new();

    for e in &dag.edges {
        if !nodes.contains_key(&e.source) {
            issues.push(ValidationIssue::at(
                "dangling_edge",
                format!("edge source '{}' does not exist", e.source),
                e.source.clone(),
            ));
            continue;
        }
        if !nodes.contains_key(&e.target) {
            issues.push(ValidationIssue::at(
                "dangling_edge",
                format!("edge target '{}' does not exist", e.target),
                e.target.clone(),
            ));
            continue;
        }
        if e.source == e.target {
            issues.push(ValidationIssue::at(
                "self_loop",
                "node cannot connect to itself",
                e.source.clone(),
            ));
            continue;
        }
        if !seen_edges.insert((e.source.clone(), e.target.clone())) {
            issues.push(ValidationIssue::at(
                "duplicate_edge",
                "duplicate edge between the same nodes",
                e.source.clone(),
            ));
            continue;
        }
        successors
            .entry(e.source.clone())
            .or_default()
            .push(e.clone());
        predecessors
            .entry(e.target.clone())
            .or_default()
            .push(e.source.clone());
        *indegree.entry(e.target.clone()).or_insert(0) += 1;
        indegree.entry(e.source.clone()).or_insert(0);
    }

    // --- exactly one trigger, and it must have in-degree 0 -----------------
    let triggers: Vec<&NodeDef> = dag
        .nodes
        .iter()
        .filter(|n| NodeType::parse(&n.node_type) == Some(NodeType::TriggerWebhook))
        .collect();

    if triggers.is_empty() {
        issues.push(ValidationIssue::new(
            "missing_trigger",
            "workflow needs exactly one trigger_webhook node",
        ));
    } else if triggers.len() > 1 {
        for t in triggers.iter().skip(1) {
            issues.push(ValidationIssue::at(
                "multiple_triggers",
                "only one trigger node is allowed",
                t.id.clone(),
            ));
        }
    }

    let trigger_id = triggers.first().map(|t| t.id.clone()).unwrap_or_default();

    // --- Kahn's topological sort => cycle detection ------------------------
    let mut queue: VecDeque<String> = indegree
        .iter()
        .filter(|(_, d)| **d == 0)
        .map(|(k, _)| k.clone())
        .collect();
    let mut order = Vec::with_capacity(nodes.len());

    while let Some(n) = queue.pop_front() {
        order.push(n.clone());
        if let Some(succ) = successors.get(&n) {
            for e in succ {
                if let Some(d) = indegree.get_mut(&e.target) {
                    *d = d.saturating_sub(1);
                    if *d == 0 {
                        queue.push_back(e.target.clone());
                    }
                }
            }
        }
    }

    if order.len() != nodes.len() {
        let cyclic: Vec<String> = nodes
            .keys()
            .filter(|k| !order.contains(*k))
            .cloned()
            .collect();
        for id in cyclic {
            issues.push(ValidationIssue::at(
                "cycle_detected",
                "node participates in a cycle; workflows must be acyclic",
                id,
            ));
        }
    }

    // --- connectivity: every node reachable from the trigger ---------------
    if !trigger_id.is_empty() && order.len() == nodes.len() {
        let mut reachable = HashSet::new();
        let mut stack = vec![trigger_id.clone()];
        while let Some(n) = stack.pop() {
            if !reachable.insert(n.clone()) {
                continue;
            }
            if let Some(succ) = successors.get(&n) {
                for e in succ {
                    stack.push(e.target.clone());
                }
            }
        }
        for id in nodes.keys() {
            if !reachable.contains(id) {
                issues.push(ValidationIssue::at(
                    "orphaned_node",
                    "node is not reachable from the trigger",
                    id.clone(),
                ));
            }
        }
    }

    // --- conditional nodes need true/false branches ------------------------
    for n in &dag.nodes {
        if NodeType::parse(&n.node_type) == Some(NodeType::Conditional) {
            let out = successors.get(&n.id).map(|v| v.as_slice()).unwrap_or(&[]);
            let has_true = out.iter().any(|e| e.condition.as_deref() == Some("true"));
            let has_false = out.iter().any(|e| e.condition.as_deref() == Some("false"));
            if !has_true || !has_false {
                issues.push(ValidationIssue::at(
                    "conditional_branching",
                    "conditional node needs both a 'true' and a 'false' outgoing edge",
                    n.id.clone(),
                ));
            }
        }
    }

    if !issues.is_empty() {
        return Err(issues);
    }

    Ok(DagPlan {
        nodes,
        successors,
        predecessors,
        topological_order: order,
        trigger_id,
    })
}

// ---------------------------------------------------------------------------
// Event envelope (TRD §5.2) — identical shape on NATS and the WebSocket.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutionEvent {
    pub event_id: String,
    pub tenant_id: String,
    pub execution_id: String,
    pub workflow_version_id: String,
    pub node_id: String,
    pub attempt: u32,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sanitized_output: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_detail: Option<String>,
    pub timestamp: chrono::DateTime<chrono::Utc>,
}

pub mod status {
    pub const PENDING: &str = "PENDING";
    pub const RUNNING: &str = "RUNNING";
    pub const SUCCEEDED: &str = "SUCCEEDED";
    pub const RETRYING: &str = "RETRYING";
    pub const FAILED: &str = "FAILED";
    pub const FAILED_DLQ: &str = "FAILED_DLQ";
    pub const SKIPPED: &str = "SKIPPED";
    pub const REPLAYING: &str = "REPLAYING";
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dag(json: &str) -> DagDefinition {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn accepts_valid_dag() {
        let d = dag(r#"{
            "nodes":[
              {"id":"t","type":"trigger_webhook"},
              {"id":"l","type":"logger"}
            ],
            "edges":[{"id":"e","source":"t","target":"l"}]
        }"#);
        let plan = validate_dag(&d).expect("should validate");
        assert_eq!(plan.trigger_id, "t");
        assert_eq!(plan.topological_order, vec!["t", "l"]);
    }

    #[test]
    fn rejects_cycle() {
        let d = dag(r#"{
            "nodes":[
              {"id":"t","type":"trigger_webhook"},
              {"id":"a","type":"logger"},
              {"id":"b","type":"logger"}
            ],
            "edges":[
              {"id":"e1","source":"t","target":"a"},
              {"id":"e2","source":"a","target":"b"},
              {"id":"e3","source":"b","target":"a"}
            ]
        }"#);
        let issues = validate_dag(&d).unwrap_err();
        assert!(issues.iter().any(|i| i.code == "cycle_detected"));
    }

    #[test]
    fn rejects_orphan() {
        let d = dag(r#"{
            "nodes":[
              {"id":"t","type":"trigger_webhook"},
              {"id":"lonely","type":"logger"}
            ],
            "edges":[]
        }"#);
        let issues = validate_dag(&d).unwrap_err();
        assert!(issues.iter().any(|i| i.code == "orphaned_node"));
    }

    #[test]
    fn rejects_missing_trigger() {
        let d = dag(r#"{"nodes":[{"id":"a","type":"logger"}],"edges":[]}"#);
        let issues = validate_dag(&d).unwrap_err();
        assert!(issues.iter().any(|i| i.code == "missing_trigger"));
    }

    #[test]
    fn rejects_conditional_without_both_branches() {
        let d = dag(r#"{
            "nodes":[
              {"id":"t","type":"trigger_webhook"},
              {"id":"c","type":"conditional"},
              {"id":"y","type":"logger"}
            ],
            "edges":[
              {"id":"e1","source":"t","target":"c"},
              {"id":"e2","source":"c","target":"y","condition":"true"}
            ]
        }"#);
        let issues = validate_dag(&d).unwrap_err();
        assert!(issues.iter().any(|i| i.code == "conditional_branching"));
    }

    #[test]
    fn backoff_grows_and_is_capped() {
        let p = crate::config::RetryPolicy {
            max_attempts: 3,
            base_delay_ms: 200,
            max_delay_ms: 1000,
        };
        let d0 = p.delay_for(0).as_millis();
        let d1 = p.delay_for(1).as_millis();
        let d9 = p.delay_for(9).as_millis();
        // base * 2^attempt, plus up to 25% jitter.
        assert!((200..=251).contains(&d0), "d0={d0}");
        assert!((400..=501).contains(&d1), "d1={d1}");
        // Capped at max_delay (1000) + at most 25% jitter.
        assert!((1000..=1251).contains(&d9), "d9={d9}");
    }
}
