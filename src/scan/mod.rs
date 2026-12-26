//! Fast deterministic scanning. No AI in this layer — just parallel
//! network checks with short timeouts and a hard budget of requests.

pub mod adapters;
pub mod checks;
pub mod http;
pub mod tcp;
