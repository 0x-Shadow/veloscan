//! Veloscan library: fast, planned, evidence-first scanning.
//!
//! The library is organised by responsibility, one folder per concern:
//! `scan` (deterministic checks), `steps` (planned step catalogue),
//! `chain` (finding-to-chain rules), `ai` (next-step picker, rule based
//! today), `runner` (executes a picked step), and `report` (output).

pub mod ai;
pub mod chain;
pub mod cli;
pub mod config;
pub mod model;
pub mod report;
pub mod runner;
pub mod scan;
pub mod steps;
