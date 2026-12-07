//! Live integration tests against a real HTTP/2 + HTTP/3 `CONNECT` proxy.
//!
//! Every test is `#[ignore]`d, so `cargo test` and CI never touch the network. Run locally with
//! `cargo test -p kaisen-proxy --test live -- --ignored`. Proxy settings come from the
//! environment or the repository `.env` (`KAISEN_PROXY_HOST`, `KAISEN_PROXY_PORT`,
//! `KAISEN_PROXY_USER`, `KAISEN_PROXY_PASS`, `KAISEN_PROXY_SNI`, `KAISEN_TARGET`).

mod auto;
mod config;
mod doh;
mod http;
mod http2;
mod http3;
