//! The only networking in Magellan: an opt-in, user-triggered breached-password check.
//! Sends nothing but the first 5 hex characters of a SHA-1 prefix (k-anonymity) with padding
//! enabled, over TLS 1.3 preferring the X25519+ML-KEM-768 hybrid key exchange.

use magellan_core::breach::{RangeFetcher, RANGE_URL};
use magellan_core::error::{Error, Result};
use std::time::Duration;

pub struct HttpsFetcher {
    agent: ureq::Agent,
}

fn io(msg: impl ToString) -> Error {
    Error::Io(std::io::Error::other(msg.to_string()))
}

impl HttpsFetcher {
    pub fn new() -> Self {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(20)))
            .https_only(true)
            .user_agent("Magellan")
            .build()
            .into();
        Self { agent }
    }
}

impl RangeFetcher for HttpsFetcher {
    fn fetch(&mut self, prefix: &str) -> Result<String> {
        if prefix.len() != 5 || !prefix.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(io("invalid hash prefix"));
        }
        let mut resp = self.agent.get(&format!("{RANGE_URL}{prefix}")).header("Add-Padding", "true").call().map_err(io)?;
        resp.body_mut().with_config().limit(4 * 1024 * 1024).read_to_string().map_err(io)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_bad_prefix_without_touching_network() {
        let mut f = HttpsFetcher::new();
        assert!(f.fetch("zzzzz").is_err());
        assert!(f.fetch("ABC").is_err());
        assert!(f.fetch("ABCDEF").is_err());
    }

    /// Hits the real service. Run with `cargo test -p magellan -- --ignored live_range`.
    #[test]
    #[ignore]
    fn live_range_lookup() {
        let mut f = HttpsFetcher::new();
        let (p, s) = magellan_core::breach::split_hash("password");
        let body = f.fetch(&p).expect("network request failed");
        assert!(magellan_core::breach::count_in_range(&body, &s) > 1_000_000);
    }
}

#[cfg(test)]
mod tls_probe {
    /// Run with `cargo test -p magellan -- --ignored negotiated_group --nocapture`.
    #[test]
    #[ignore]
    fn negotiated_group() {
        use std::io::{Read, Write};
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
        let cfg = std::sync::Arc::new(rustls::ClientConfig::builder().with_root_certificates(roots).with_no_client_auth());
        let name = rustls::pki_types::ServerName::try_from("api.pwnedpasswords.com").unwrap();
        let mut conn = rustls::ClientConnection::new(cfg, name).unwrap();
        let mut sock = std::net::TcpStream::connect("api.pwnedpasswords.com:443").unwrap();
        let mut tls = rustls::Stream::new(&mut conn, &mut sock);
        tls.write_all(b"GET /range/5BAA6 HTTP/1.1\r\nHost: api.pwnedpasswords.com\r\nConnection: close\r\n\r\n").unwrap();
        let mut buf = [0u8; 64];
        let _ = tls.read(&mut buf);
        let group = conn.negotiated_key_exchange_group().map(|g| format!("{:?}", g.name()));
        println!("TLS version: {:?}, key exchange group: {:?}", conn.protocol_version(), group);
        assert!(group.is_some());
    }
}
