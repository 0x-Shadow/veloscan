//! Persistent memory (SQLite).
//!
//! ARTEX was right about one thing: findings must outlive the run. This
//! module is Veloscan's long-term memory — every scan appends findings,
//! chains, graph nodes/edges and step outcomes, and later runs can query
//! summaries ("what did we find on this asset before? what dead ends?").
//!
//! Workers never connect here. Only the orchestrator (trusted core) reads
//! or writes; workers return results and the core records them.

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

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

impl MemoryStore {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).ok();
            }
        }
        let conn = Connection::open(path)?;
        // WAL + busy timeout: parallel target threads may write at once on
        // a small (4 GB) box without "database is locked" failures.
        conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000;")?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS findings(
                scan_id TEXT NOT NULL, fingerprint TEXT NOT NULL,
                kind TEXT NOT NULL, asset TEXT NOT NULL, severity TEXT NOT NULL,
                evidence TEXT NOT NULL, confidence REAL NOT NULL,
                UNIQUE(scan_id, fingerprint));
             CREATE TABLE IF NOT EXISTS chains(
                scan_id TEXT NOT NULL, title TEXT NOT NULL, severity TEXT NOT NULL,
                conclusion TEXT NOT NULL, steps_json TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS nodes(
                id TEXT PRIMARY KEY, scan_id TEXT NOT NULL, kind TEXT NOT NULL, label TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS edges(
                scan_id TEXT NOT NULL, from_id TEXT NOT NULL, to_id TEXT NOT NULL,
                relation TEXT NOT NULL, evidence_fingerprint TEXT);
             CREATE TABLE IF NOT EXISTS step_runs(
                scan_id TEXT NOT NULL, step_id TEXT NOT NULL, status TEXT NOT NULL,
                detail TEXT NOT NULL, ts_ms INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS events(
                scan_id TEXT NOT NULL, kind TEXT NOT NULL, payload TEXT NOT NULL, ts_ms INTEGER NOT NULL);",
        )?;
        Ok(Self { conn })
    }

    /// Persist one finished/partial report: findings, graph, chains.
    pub fn record_report(&self, report: &ScanReport) -> rusqlite::Result<()> {
        let ts = now_ms();
        for finding in &report.findings {
            self.conn.execute(
                "INSERT OR IGNORE INTO findings(scan_id,fingerprint,kind,asset,severity,evidence,confidence)
                 VALUES (?1,?2,?3,?4,?5,?6,?7)",
                params![
                    report.scan_id,
                    finding.fingerprint(),
                    finding.kind,
                    finding.asset,
                    finding.severity,
                    finding.evidence,
                    finding.confidence as f64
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
                "INSERT OR IGNORE INTO edges(scan_id,from_id,to_id,relation,evidence_fingerprint)
                 VALUES (?1,?2,?3,'has_finding',?4)",
                params![
                    report.scan_id,
                    asset_node,
                    finding_node,
                    finding.fingerprint()
                ],
            )?;
        }
        for chain in &report.chains {
            self.record_chain(&report.scan_id, chain)?;
        }
        self.record_event(&report.scan_id, "scan_recorded", &report.target, ts)
    }

    pub fn record_chain(&self, scan_id: &str, chain: &Chain) -> rusqlite::Result<()> {
        self.conn.execute(
            "INSERT INTO chains(scan_id,title,severity,conclusion,steps_json) VALUES (?1,?2,?3,?4,?5)",
            params![
                scan_id,
                chain.title,
                chain.severity,
                chain.conclusion,
                serde_json::to_string(&chain.steps).unwrap_or_else(|_| "[]".into())
            ],
        )?;
        Ok(())
    }

    pub fn record_step(
        &self,
        scan_id: &str,
        step_id: &str,
        status: &str,
        detail: &str,
    ) -> rusqlite::Result<()> {
        self.conn.execute(
            "INSERT INTO step_runs(scan_id,step_id,status,detail,ts_ms) VALUES (?1,?2,?3,?4,?5)",
            params![scan_id, step_id, status, detail, now_ms()],
        )?;
        if status != "completed" {
            self.record_event(
                scan_id,
                "dead_end",
                &format!("{step_id}: {detail}"),
                now_ms(),
            )?;
        }
        Ok(())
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

    /// Compact cross-scan summary for the LLM brief (counts + dead ends only —
    /// deliberately tiny so it costs almost no tokens).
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
                    // chars, not bytes: dead ends are short codes anyway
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
            "SELECT kind,asset,severity,evidence,confidence FROM findings WHERE asset LIKE ?1 ORDER BY severity DESC LIMIT 20",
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
            })
        }) else {
            return Vec::new();
        };
        rows.flatten().collect()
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
        // duplicate record must not double-count (fingerprint UNIQUE per scan)
        store
            .record_report(&sample_report("scan-1"))
            .expect("record again");
        store
            .record_step("scan-1", "check_tls_config", "pending", "rustls later")
            .expect("step");
        let summary = store.summary();
        assert_eq!(summary.scans, 1);
        assert_eq!(summary.findings, 1);
        assert_eq!(summary.dead_ends.len(), 1);
        let remembered = store.findings_for_asset("127.0.0.1");
        assert_eq!(remembered.len(), 1);
        drop(store);
        let _ = std::fs::remove_file(path);
    }
}
