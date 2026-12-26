//! Persistent memory (SQLite) — evidence v2.
//!
//! Every scan appends findings (deduped by a stable, normalised
//! fingerprint), typed graph nodes/edges (observed → hypothesis), chains,
//! and a full job lifecycle per step execution. Later runs query compact
//! summaries and previous findings. Workers never connect here — only
//! the trusted orchestrator core reads/writes.

use crate::model::{Chain, Finding, ScanReport};
use rusqlite::{params, Connection};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub struct MemoryStore {
    conn: Connection,
}

#[derive(Debug, Clone, Default)]
pub struct MemorySummary {
    pub scans: i64,
    pub findings: i64,
    pub chains: i64,
    /// Last few non-completed step outcomes (dead ends / skips), short form.
    pub dead_ends: Vec<String>,
}

/// One step EXECUTION (a planned step may execute many times).
#[derive(Debug, Clone)]
pub struct StepRunRecord {
    pub job_id: String,
    pub scan_id: String,
    pub step_id: String,
    pub attempt: u32,
    pub status: String,
    pub detail: String,
    pub started_ms: i64,
    pub finished_ms: i64,
    pub output_digest: String,
    pub error_code: String,
}

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn add_column_if_missing(
    conn: &Connection,
    table: &str,
    column: &str,
    ddl: &str,
) -> rusqlite::Result<()> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let cols: Vec<String> = stmt
        .query_map([], |r| r.get::<_, String>(1))?
        .flatten()
        .collect();
    if !cols.iter().any(|c| c == column) {
        conn.execute(&format!("ALTER TABLE {table} ADD COLUMN {ddl}"), [])?;
    }
    Ok(())
}

impl MemoryStore {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).ok();
            }
        }
        let conn = Connection::open(path)?;
        conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000;")?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS findings(
                scan_id TEXT NOT NULL, fingerprint TEXT NOT NULL,
                kind TEXT NOT NULL, asset TEXT NOT NULL, severity TEXT NOT NULL,
                evidence TEXT NOT NULL, confidence REAL NOT NULL,
                provenance TEXT NOT NULL DEFAULT 'builtin', status TEXT NOT NULL DEFAULT 'observed',
                UNIQUE(scan_id, fingerprint));
             CREATE TABLE IF NOT EXISTS chains(
                scan_id TEXT NOT NULL, title TEXT NOT NULL, severity TEXT NOT NULL,
                conclusion TEXT NOT NULL, steps_json TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS nodes(
                id TEXT PRIMARY KEY, scan_id TEXT NOT NULL, kind TEXT NOT NULL, label TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS edges(
                scan_id TEXT NOT NULL, from_id TEXT NOT NULL, to_id TEXT NOT NULL,
                relation TEXT NOT NULL, evidence_fingerprint TEXT,
                confidence REAL NOT NULL DEFAULT 1.0, status TEXT NOT NULL DEFAULT 'observed');
             CREATE TABLE IF NOT EXISTS step_runs(
                scan_id TEXT NOT NULL, step_id TEXT NOT NULL, status TEXT NOT NULL,
                detail TEXT NOT NULL, ts_ms INTEGER NOT NULL,
                job_id TEXT NOT NULL DEFAULT '', attempt INTEGER NOT NULL DEFAULT 1,
                started_ms INTEGER NOT NULL DEFAULT 0, finished_ms INTEGER NOT NULL DEFAULT 0,
                output_digest TEXT NOT NULL DEFAULT '', error_code TEXT NOT NULL DEFAULT '');
             CREATE TABLE IF NOT EXISTS events(
                scan_id TEXT NOT NULL, kind TEXT NOT NULL, payload TEXT NOT NULL, ts_ms INTEGER NOT NULL);",
        )?;
        // v0.2 → v0.3 column migrations for existing databases.
        add_column_if_missing(
            &conn,
            "findings",
            "provenance",
            "provenance TEXT NOT NULL DEFAULT 'builtin'",
        )?;
        add_column_if_missing(
            &conn,
            "findings",
            "status",
            "status TEXT NOT NULL DEFAULT 'observed'",
        )?;
        add_column_if_missing(
            &conn,
            "edges",
            "confidence",
            "confidence REAL NOT NULL DEFAULT 1.0",
        )?;
        add_column_if_missing(
            &conn,
            "edges",
            "status",
            "status TEXT NOT NULL DEFAULT 'observed'",
        )?;
        add_column_if_missing(
            &conn,
            "step_runs",
            "job_id",
            "job_id TEXT NOT NULL DEFAULT ''",
        )?;
        add_column_if_missing(
            &conn,
            "step_runs",
            "attempt",
            "attempt INTEGER NOT NULL DEFAULT 1",
        )?;
        add_column_if_missing(
            &conn,
            "step_runs",
            "started_ms",
            "started_ms INTEGER NOT NULL DEFAULT 0",
        )?;
        add_column_if_missing(
            &conn,
            "step_runs",
            "finished_ms",
            "finished_ms INTEGER NOT NULL DEFAULT 0",
        )?;
        add_column_if_missing(
            &conn,
            "step_runs",
            "output_digest",
            "output_digest TEXT NOT NULL DEFAULT ''",
        )?;
        add_column_if_missing(
            &conn,
            "step_runs",
            "error_code",
            "error_code TEXT NOT NULL DEFAULT ''",
        )?;
        Ok(Self { conn })
    }

    /// Persist one report: findings + typed graph edges + chains (deduped).
    pub fn record_report(&self, report: &ScanReport) -> rusqlite::Result<()> {
        for finding in &report.findings {
            self.conn.execute(
                "INSERT OR IGNORE INTO findings(scan_id,fingerprint,kind,asset,severity,evidence,confidence,provenance,status)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                params![
                    report.scan_id,
                    finding.fingerprint(),
                    finding.kind,
                    finding.asset,
                    finding.severity,
                    finding.evidence,
                    finding.confidence as f64,
                    finding.provenance,
                    finding.status
                ],
            )?;
            let asset_node = format!("{}|asset|{}", report.scan_id, finding.asset);
            let finding_node = format!(
                "{}|{}|{}",
                report.scan_id,
                finding.kind,
                finding.fingerprint()
            );
            self.conn.execute(
                "INSERT OR IGNORE INTO nodes(id,scan_id,kind,label) VALUES (?1,?2,'asset',?3)",
                params![asset_node, report.scan_id, finding.asset],
            )?;
            self.conn.execute(
                "INSERT OR IGNORE INTO nodes(id,scan_id,kind,label) VALUES (?1,?2,'finding',?3)",
                params![finding_node, report.scan_id, finding.kind],
            )?;
            self.conn.execute(
                "INSERT OR IGNORE INTO edges(scan_id,from_id,to_id,relation,evidence_fingerprint,confidence,status)
                 VALUES (?1,?2,?3,'observed_on',?4,?5,'observed')",
                params![
                    report.scan_id,
                    asset_node,
                    finding_node,
                    finding.fingerprint(),
                    finding.confidence as f64
                ],
            )?;
        }
        for chain in &report.chains {
            self.record_chain(&report.scan_id, chain)?;
        }
        self.record_event(&report.scan_id, "scan_recorded", &report.target, now_ms())
    }

    /// Insert a chain once per (scan,title,steps) and link its finding
    /// nodes to the chain node with hypothesis edges (confidence 0.85 —
    /// a rule-derived path is inferred, not yet independently validated).
    pub fn record_chain(&self, scan_id: &str, chain: &Chain) -> rusqlite::Result<()> {
        let steps_json = serde_json::to_string(&chain.steps).unwrap_or_else(|_| "[]".into());
        let exists: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM chains WHERE scan_id=?1 AND title=?2 AND steps_json=?3 AND conclusion=?4",
            params![scan_id, chain.title, steps_json, chain.conclusion],
            |r| r.get(0),
        )?;
        if exists > 0 {
            return Ok(());
        }
        self.conn.execute(
            "INSERT INTO chains(scan_id,title,severity,conclusion,steps_json) VALUES (?1,?2,?3,?4,?5)",
            params![scan_id, chain.title, chain.severity, chain.conclusion, steps_json],
        )?;
        let chain_row = self.conn.last_insert_rowid();
        let chain_node = format!("{scan_id}|chain|{chain_row}");
        self.conn.execute(
            "INSERT OR IGNORE INTO nodes(id,scan_id,kind,label) VALUES (?1,?2,'chain',?3)",
            params![chain_node, scan_id, chain.title],
        )?;
        for step_kind in &chain.steps {
            let mut stmt = self
                .conn
                .prepare("SELECT id FROM nodes WHERE scan_id=?1 AND kind='finding' AND label=?2")?;
            let nodes: Vec<String> = stmt
                .query_map(params![scan_id, step_kind], |r| r.get::<_, String>(0))?
                .flatten()
                .collect();
            for node_id in nodes {
                let evidence_fp = node_id.rsplit('|').next().unwrap_or("");
                self.conn.execute(
                    "INSERT INTO edges(scan_id,from_id,to_id,relation,evidence_fingerprint,confidence,status)
                     VALUES (?1,?2,?3,'hypothesizes',?4,0.85,'hypothesis')",
                    params![scan_id, node_id, chain_node, evidence_fp],
                )?;
            }
        }
        Ok(())
    }

    pub fn record_step_run(&self, run: &StepRunRecord) -> rusqlite::Result<()> {
        self.conn.execute(
            "INSERT INTO step_runs(scan_id,step_id,status,detail,ts_ms,job_id,attempt,started_ms,finished_ms,output_digest,error_code)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
            params![
                run.scan_id, run.step_id, run.status, run.detail, run.finished_ms,
                run.job_id, run.attempt as i64, run.started_ms, run.finished_ms,
                run.output_digest, run.error_code
            ],
        )?;
        if run.status != "completed" {
            self.record_event(
                &run.scan_id,
                "dead_end",
                &format!("{}: {}", run.step_id, run.detail),
                now_ms(),
            )?;
        }
        Ok(())
    }

    /// Back-compat thin wrapper used by older tests/callers.
    pub fn record_step(
        &self,
        scan_id: &str,
        step_id: &str,
        status: &str,
        detail: &str,
    ) -> rusqlite::Result<()> {
        let ts = now_ms();
        self.record_step_run(&StepRunRecord {
            job_id: format!("{scan_id}:{step_id}:legacy"),
            scan_id: scan_id.into(),
            step_id: step_id.into(),
            attempt: 1,
            status: status.into(),
            detail: detail.into(),
            started_ms: ts,
            finished_ms: ts,
            output_digest: String::new(),
            error_code: if status == "completed" {
                String::new()
            } else {
                status.to_uppercase()
            },
        })
    }

    pub fn record_event(
        &self,
        scan_id: &str,
        kind: &str,
        payload: &str,
        ts_ms: i64,
    ) -> rusqlite::Result<()> {
        self.conn.execute(
            "INSERT INTO events(scan_id,kind,payload,ts_ms) VALUES (?1,?2,?3,?4)",
            params![scan_id, kind, payload, ts_ms],
        )?;
        Ok(())
    }

    /// Compact cross-scan summary for the LLM brief (counts + dead ends only).
    pub fn summary(&self) -> MemorySummary {
        let scans = self
            .conn
            .query_row("SELECT COUNT(DISTINCT scan_id) FROM findings", [], |r| {
                r.get::<_, i64>(0)
            })
            .unwrap_or(0);
        let findings = self
            .conn
            .query_row("SELECT COUNT(*) FROM findings", [], |r| r.get::<_, i64>(0))
            .unwrap_or(0);
        let chains = self
            .conn
            .query_row("SELECT COUNT(*) FROM chains", [], |r| r.get::<_, i64>(0))
            .unwrap_or(0);
        let mut dead_ends = Vec::new();
        if let Ok(mut stmt) = self.conn.prepare(
            "SELECT step_id || ':' || status FROM step_runs WHERE status != 'completed' ORDER BY ts_ms DESC LIMIT 5",
        ) {
            if let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(0)) {
                for row in rows.flatten() {
                    dead_ends.push(row.chars().take(48).collect());
                }
            }
        }
        MemorySummary {
            scans,
            findings,
            chains,
            dead_ends,
        }
    }

    /// Findings remembered for one asset substring (memory reuse across scans).
    pub fn findings_for_asset(&self, needle: &str) -> Vec<Finding> {
        let like = format!("%{needle}%");
        let Ok(mut stmt) = self.conn.prepare(
            "SELECT kind,asset,severity,evidence,confidence,provenance,status FROM findings WHERE asset LIKE ?1 ORDER BY severity DESC LIMIT 20",
        ) else {
            return Vec::new();
        };
        let Ok(rows) = stmt.query_map(params![like], |r| {
            Ok(Finding {
                kind: r.get(0)?,
                asset: r.get(1)?,
                severity: r.get(2)?,
                evidence: r.get(3)?,
                confidence: r.get::<_, f64>(4)? as f32,
                provenance: r.get(5)?,
                status: r.get(6)?,
            })
        }) else {
            return Vec::new();
        };
        rows.flatten().collect()
    }

    /// Load the typed graph for one scan (for pathfinding + SVG report).
    pub fn graph_for_scan(
        &self,
        scan_id: &str,
    ) -> rusqlite::Result<(Vec<crate::graph::GraphNode>, Vec<crate::graph::GraphEdge>)> {
        let mut nodes = Vec::new();
        {
            let mut stmt = self
                .conn
                .prepare("SELECT id,kind,label FROM nodes WHERE scan_id=?1")?;
            let rows = stmt.query_map(params![scan_id], |r| {
                Ok(crate::graph::GraphNode {
                    id: r.get(0)?,
                    kind: r.get(1)?,
                    label: r.get(2)?,
                })
            })?;
            for row in rows.flatten() {
                nodes.push(row);
            }
        }
        let mut edges = Vec::new();
        {
            let mut stmt = self.conn.prepare(
                "SELECT from_id,to_id,relation,status,confidence,COALESCE(evidence_fingerprint,'') FROM edges WHERE scan_id=?1",
            )?;
            let rows = stmt.query_map(params![scan_id], |r| {
                Ok(crate::graph::GraphEdge {
                    from: r.get(0)?,
                    to: r.get(1)?,
                    relation: r.get(2)?,
                    status: r.get(3)?,
                    confidence: r.get::<_, f64>(4)? as f32,
                    evidence: r.get(5)?,
                })
            })?;
            for row in rows.flatten() {
                edges.push(row);
            }
        }
        Ok((nodes, edges))
    }

    /// Chain severities by title, for impact scoring of graph paths.
    pub fn chain_severities(&self, scan_id: &str) -> std::collections::HashMap<String, u8> {
        let mut map = std::collections::HashMap::new();
        if let Ok(mut stmt) = self
            .conn
            .prepare("SELECT title,severity FROM chains WHERE scan_id=?1")
        {
            if let Ok(rows) = stmt.query_map(params![scan_id], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            }) {
                for row in rows.flatten() {
                    map.insert(row.0, severity_impact(&row.1));
                }
            }
        }
        map
    }
}

pub fn severity_impact(severity: &str) -> u8 {
    match severity {
        "critical" => 5,
        "high" => 4,
        "medium" => 3,
        "low" => 2,
        _ => 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Chain, Finding};

    fn temp_db(tag: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!("veloscan-test-{tag}-{nanos}.db"))
    }

    fn sample_report(scan_id: &str) -> ScanReport {
        ScanReport {
            scan_id: scan_id.to_string(),
            target: "http://127.0.0.1:8000/".to_string(),
            elapsed_ms: 10,
            open_ports: vec![8000],
            findings: vec![Finding::new(
                "missing_security_header",
                "http://127.0.0.1:8000/",
                "low",
                "header missing: content-security-policy",
                1.0,
            )],
            chains: vec![Chain {
                title: "t".into(),
                severity: "low".into(),
                steps: vec!["missing_security_header".into()],
                conclusion: "fix headers".into(),
            }],
            next_step: None,
            llm_brief: String::new(),
            llm_brief_tokens: 0,
        }
    }

    #[test]
    fn records_and_summarises_across_scans() {
        let path = temp_db("memory");
        let store = MemoryStore::open(&path).expect("open");
        store
            .record_report(&sample_report("scan-1"))
            .expect("record");
        store
            .record_report(&sample_report("scan-1"))
            .expect("record again");
        store
            .record_step("scan-1", "check_tls_config", "pending", "rustls later")
            .expect("step");
        let summary = store.summary();
        assert_eq!(summary.scans, 1);
        assert_eq!(summary.findings, 1);
        assert_eq!(
            summary.chains, 1,
            "chain recording must dedupe on re-record"
        );
        assert_eq!(summary.dead_ends.len(), 1);
        assert_eq!(store.findings_for_asset("127.0.0.1").len(), 1);
        let (nodes, edges) = store.graph_for_scan("scan-1").expect("graph");
        assert!(nodes.iter().any(|n| n.kind == "chain"));
        assert!(edges.iter().any(|e| e.status == "hypothesis"));
        drop(store);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("db-wal"));
        let _ = std::fs::remove_file(path.with_extension("db-shm"));
    }
}
