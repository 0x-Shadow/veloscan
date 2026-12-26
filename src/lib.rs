//! Veloscan library: fast, planned, evidence-first scanning.
//!
//! One folder per responsibility:
//! `scan` (deterministic checks + external adapters), `memory`
//! (persistent SQLite findings/graph), `chain` (risk-path rules),
//! `steps` (planned-step catalogue), `ai` (compact brief + pickers),
//! `runner` (executes picked steps), `orchestrator` (planner loop that
//! runs scans and workers in parallel), `report` (output).

pub mod ai;
pub mod chain;
pub mod cli;
pub mod config;
pub mod graph;
pub mod memory;
pub mod model;
pub mod orchestrator;
pub mod report;
pub mod runner;
pub mod scan;
pub mod scope;
pub mod steps;
