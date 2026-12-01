use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Debug, Default)]
pub struct TunnelStats {
    pub bytes_tx: AtomicU64,
    pub bytes_rx: AtomicU64,
    pub active_tcp_sessions: AtomicU64,
    pub total_tcp_sessions: AtomicU64,
    pub dns_queries: AtomicU64,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct TunnelStatsSnapshot {
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub active_tcp_sessions: u64,
    pub total_tcp_sessions: u64,
    pub dns_queries: u64,
}

impl TunnelStats {
    pub fn snapshot(&self) -> TunnelStatsSnapshot {
        TunnelStatsSnapshot {
            bytes_tx: self.bytes_tx.load(Ordering::Relaxed),
            bytes_rx: self.bytes_rx.load(Ordering::Relaxed),
            active_tcp_sessions: self.active_tcp_sessions.load(Ordering::Relaxed),
            total_tcp_sessions: self.total_tcp_sessions.load(Ordering::Relaxed),
            dns_queries: self.dns_queries.load(Ordering::Relaxed),
        }
    }
}
