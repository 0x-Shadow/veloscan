//! Typed graph + bounded pathfinding (roadmap C2, ChatGPT review §2).
//!
//! Semantics first: an `observed` edge (evidence-backed), an `inferred`
//! edge (rule-derived), a `hypothesis` edge (needs validation), and a
//! `validated` edge (independently re-proven) are DIFFERENT claims and
//! are scored differently. A guessy long path must never outrank a short
//! evidence-backed one. No graph DB: SQLite rows → adjacency lists →
//! bounded DFS (depth ≤ 5, no cycles), top-3 by score.

use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone)]
pub struct GraphNode {
    pub id: String,
    /// asset | finding | chain
    pub kind: String,
    pub label: String,
}

#[derive(Debug, Clone)]
pub struct GraphEdge {
    pub from: String,
    pub to: String,
    /// observed_on | hypothesizes | …
    pub relation: String,
    /// observed | inferred | hypothesis | validated
    pub status: String,
    /// Edge confidence, separate from finding confidence.
    pub confidence: f32,
    /// Fingerprint of the evidence behind this edge (clickable proof).
    pub evidence: String,
}

#[derive(Debug, Clone)]
pub struct PathCandidate {
    pub node_ids: Vec<String>,
    pub labels: Vec<String>,
    pub confidence: f32,
    pub impact: u8,
    pub score: f32,
    /// Weakest link status along the path.
    pub status: String,
}

fn status_rank(status: &str) -> u8 {
    match status {
        "validated" => 0,
        "observed" => 1,
        "inferred" => 2,
        _ => 3, // hypothesis or unknown: treat as weakest
    }
}

fn status_penalty(status: &str) -> f32 {
    match status {
        "inferred" => 0.85,
        "hypothesis" => 0.55,
        _ => 1.0,
    }
}

/// Enumerate asset → … → chain paths and rank them.
/// `impact_by_label` maps chain titles to impact 1–5 (from severity).
pub fn rank_paths(
    nodes: &[GraphNode],
    edges: &[GraphEdge],
    impact_by_label: &HashMap<String, u8>,
    max_depth: usize,
    top_n: usize,
) -> Vec<PathCandidate> {
    let by_id: HashMap<&str, &GraphNode> = nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let mut adjacency: HashMap<&str, Vec<&GraphEdge>> = HashMap::new();
    for edge in edges {
        adjacency.entry(edge.from.as_str()).or_default().push(edge);
    }

    let mut candidates: Vec<PathCandidate> = Vec::new();
    for start in nodes.iter().filter(|n| n.kind == "asset") {
        // Iterative DFS carrying (node, visited, edges-so-far).
        let mut stack: Vec<(String, Vec<String>, Vec<GraphEdge>)> =
            vec![(start.id.clone(), vec![start.id.clone()], Vec::new())];
        while let Some((current, path_nodes, path_edges)) = stack.pop() {
            if path_edges.len() >= max_depth {
                continue;
            }
            let Some(outgoing) = adjacency.get(current.as_str()) else {
                continue;
            };
            for edge in outgoing {
                if path_nodes.contains(&edge.to) {
                    continue; // no cycles
                }
                let mut next_nodes = path_nodes.clone();
                next_nodes.push(edge.to.clone());
                let mut next_edges = path_edges.clone();
                next_edges.push((*edge).clone());

                if let Some(target) = by_id.get(edge.to.as_str()) {
                    if target.kind == "chain" {
                        let confidence: f32 =
                            next_edges.iter().map(|e| e.confidence).product::<f32>()
                                * next_edges
                                    .iter()
                                    .map(|e| status_penalty(&e.status))
                                    .product::<f32>();
                        let impact = impact_by_label.get(&target.label).copied().unwrap_or(1);
                        let n = next_edges.len().max(1) as f32;
                        let score = impact as f32 * confidence / (1.0 + 0.15 * (n - 1.0));
                        let status = next_edges
                            .iter()
                            .max_by_key(|e| status_rank(&e.status))
                            .map(|e| e.status.clone())
                            .unwrap_or_else(|| "observed".into());
                        let labels = next_nodes
                            .iter()
                            .map(|id| {
                                by_id
                                    .get(id.as_str())
                                    .map(|n| n.label.clone())
                                    .unwrap_or_default()
                            })
                            .collect();
                        candidates.push(PathCandidate {
                            node_ids: next_nodes.clone(),
                            labels,
                            confidence,
                            impact,
                            score,
                            status,
                        });
                    }
                }
                stack.push((edge.to.clone(), next_nodes, next_edges));
            }
        }
    }

    candidates.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    let mut seen = HashSet::new();
    candidates.retain(|c| seen.insert(c.node_ids.join(">")));
    candidates.truncate(top_n);
    candidates
}

/// Convert ranked paths into report chains (hypotheses, honestly labelled).
pub fn paths_to_chains(paths: &[PathCandidate]) -> Vec<crate::model::Chain> {
    paths
        .iter()
        .map(|p| {
            let severity = match p.impact {
                5 => "critical",
                4 => "high",
                3 => "medium",
                2 => "low",
                _ => "info",
            };
            crate::model::Chain {
                title: format!("Graph path: {}", p.labels.join(" → ")),
                severity: severity.to_string(),
                steps: p.labels.clone(),
                conclusion: format!(
                    "Evidence-linked path ({} links, confidence {:.2}). Strongest next move: validate the weakest unproven link before treating this as confirmed.",
                    p.status, p.confidence
                ),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(id: &str, kind: &str, label: &str) -> GraphNode {
        GraphNode {
            id: id.into(),
            kind: kind.into(),
            label: label.into(),
        }
    }
    fn edge(from: &str, to: &str, status: &str, confidence: f32) -> GraphEdge {
        GraphEdge {
            from: from.into(),
            to: to.into(),
            relation: "observed_on".into(),
            status: status.into(),
            confidence,
            evidence: "fp1".into(),
        }
    }

    #[test]
    fn observed_short_path_outranks_hypothesis_path() {
        let nodes = vec![
            node("a1", "asset", "http://lab/"),
            node("f1", "finding", "missing_security_header"),
            node("c1", "chain", "hardening"),
            node("f2", "finding", "cookie_missing_flags"),
            node("c2", "chain", "session"),
        ];
        let edges = vec![
            edge("a1", "f1", "observed", 1.0),
            edge("f1", "c1", "hypothesis", 0.85),
            edge("a1", "f2", "observed", 1.0),
            edge("f2", "c2", "inferred", 0.9),
        ];
        let impacts: HashMap<String, u8> = [("hardening".into(), 2), ("session".into(), 2)]
            .into_iter()
            .collect();
        let ranked = rank_paths(&nodes, &edges, &impacts, 5, 3);
        assert_eq!(ranked.len(), 2);
        // inferred (0.85 penalty) must beat hypothesis (0.55 penalty)
        assert_eq!(ranked[0].labels.last().unwrap(), "session");
        assert_eq!(ranked[0].status, "inferred");
        assert_eq!(ranked[1].status, "hypothesis");
    }

    #[test]
    fn cycles_and_depth_are_bounded() {
        let nodes = vec![
            node("a1", "asset", "x"),
            node("f1", "finding", "k1"),
            node("f2", "finding", "k2"),
            node("c1", "chain", "t"),
        ];
        let edges = vec![
            edge("a1", "f1", "observed", 1.0),
            edge("f1", "f2", "inferred", 0.9),
            edge("f2", "f1", "inferred", 0.9),
            edge("f2", "c1", "hypothesis", 0.85),
        ];
        let ranked = rank_paths(&nodes, &edges, &HashMap::new(), 5, 3);
        assert_eq!(ranked.len(), 1);
        assert_eq!(ranked[0].node_ids.len(), 4);
    }
}
