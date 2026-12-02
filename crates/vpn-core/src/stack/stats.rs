use parking_lot::Mutex;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_RECENT_EVENTS: usize = 80;

#[derive(Debug, Clone)]
pub struct ConnectionRecord {
    pub timestamp: u64,
    pub target: String,
    pub route: String,
    pub outbound: String,
    pub active: bool,
}

#[derive(Debug, Clone)]
pub struct DnsQueryRecord {
    pub timestamp: u64,
    pub domain: String,
}

#[derive(Debug, Default)]
pub struct TunnelStats {
    pub bytes_tx: AtomicU64,
    pub bytes_rx: AtomicU64,
    pub active_tcp_sessions: AtomicU64,
    pub total_tcp_sessions: AtomicU64,
    pub dns_queries: AtomicU64,
    next_conn_id: AtomicU64,
    active_conns: Mutex<HashMap<u64, ConnectionRecord>>,
    recent_conns: Mutex<VecDeque<ConnectionRecord>>,
    recent_dns: Mutex<VecDeque<DnsQueryRecord>>,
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

    pub fn record_connection_start(
        &self,
        target: String,
        route: &str,
        outbound: &str,
        track_active: bool,
    ) -> u64 {
        let id = self.next_conn_id.fetch_add(1, Ordering::Relaxed) + 1;
        let rec = ConnectionRecord {
            timestamp: unix_now(),
            target,
            route: route.to_string(),
            outbound: outbound.to_string(),
            active: track_active,
        };
        if track_active {
            self.active_conns.lock().insert(id, rec.clone());
        }
        let mut recent = self.recent_conns.lock();
        if recent.len() >= MAX_RECENT_EVENTS {
            recent.pop_front();
        }
        recent.push_back(rec);
        id
    }

    pub fn record_connection_end(&self, id: u64) {
        self.active_conns.lock().remove(&id);
    }

    pub fn record_dns_query(&self, domain: String) {
        let mut recent = self.recent_dns.lock();
        if recent.len() >= MAX_RECENT_EVENTS {
            recent.pop_front();
        }
        recent.push_back(DnsQueryRecord {
            timestamp: unix_now(),
            domain,
        });
    }

    pub fn active_connections(&self) -> Vec<ConnectionRecord> {
        let mut list: Vec<_> = self.active_conns.lock().values().cloned().collect();
        list.sort_unstable_by_key(|a| std::cmp::Reverse(a.timestamp));
        list
    }

    pub fn recent_connections(&self) -> Vec<ConnectionRecord> {
        self.recent_conns.lock().iter().rev().cloned().collect()
    }

    pub fn recent_dns_queries(&self) -> Vec<DnsQueryRecord> {
        self.recent_dns.lock().iter().rev().cloned().collect()
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
