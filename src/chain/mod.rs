//! Chain layer: findings in → connected risk paths + conclusions out.
//! Deterministic rules today; graph search (roadmap C2) later.

pub mod rules;

pub use rules::build_chains;
