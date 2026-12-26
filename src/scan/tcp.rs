//! Parallel TCP connect checks for a small port list.
//!
//! Speed note: this is the honest Rust advantage — scoped threads, tiny
//! memory, no runtime overhead. The network still decides the wall-clock.

use std::io;
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

/// Scope-gated variant: refuses hosts outside the policy.
pub fn check_ports_scoped(
    host: &str,
    ports: &[u16],
    timeout: Duration,
    scope: &crate::scope::ScopePolicy,
) -> Vec<u16> {
    if !scope.allows_host(host) {
        return Vec::new();
    }
    check_ports(host, ports, timeout)
}

/// Resolve `host` and try to connect to every port in parallel.
/// Returns the sorted list of open ports.
pub fn check_ports(host: &str, ports: &[u16], timeout: Duration) -> Vec<u16> {
    let addrs: Vec<IpAddr> = match (host, 80u16).to_socket_addrs() {
        Ok(iter) => iter.map(|a| a.ip()).collect(),
        Err(_) => return Vec::new(),
    };
    if addrs.is_empty() {
        return Vec::new();
    }

    let mut open: Vec<u16> = Vec::new();
    std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for &port in ports {
            let ip = addrs[0];
            handles.push(scope.spawn(move || {
                let addr = std::net::SocketAddr::new(ip, port);
                TcpStream::connect_timeout(&addr, timeout)
                    .map(|_| port)
                    .ok()
            }));
        }
        for handle in handles {
            if let Ok(Some(port)) = handle.join() {
                open.push(port);
            }
        }
    });
    open.sort_unstable();
    open
}

/// Convenience for callers that only need "can I reach host:port at all".
#[allow(dead_code)]
pub fn connect_once(host: &str, port: u16, timeout: Duration) -> io::Result<TcpStream> {
    let addr = (host, port)
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "host did not resolve"))?;
    TcpStream::connect_timeout(&addr, timeout)
}
