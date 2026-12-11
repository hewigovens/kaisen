use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::time::Instant as SmolInstant;
use std::collections::VecDeque;

pub const MTU: usize = 1500;
const MAX_QUEUED_PACKETS: usize = 256;
const MAX_PRIORITY_TX_PACKETS: usize = 512;
const MAX_RECYCLED_BUFS: usize = 64;

/// In-memory `smoltcp::phy::Device` bridging raw IP packets between a TUN / L3 tunnel
/// (OS `AsyncTun`, Wintun, or a future WireGuard L3 peer) and `smoltcp`.
pub struct VirtualTunDevice {
    mtu: usize,
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
    priority_tx_queue: VecDeque<Vec<u8>>,
    free_bufs: Vec<Vec<u8>>,
}

impl Default for VirtualTunDevice {
    fn default() -> Self {
        Self::new()
    }
}

impl VirtualTunDevice {
    pub fn new() -> Self {
        Self::with_mtu(MTU)
    }

    pub fn with_mtu(mtu: usize) -> Self {
        Self {
            mtu,
            rx_queue: VecDeque::with_capacity(64),
            tx_queue: VecDeque::with_capacity(64),
            priority_tx_queue: VecDeque::with_capacity(32),
            free_bufs: Vec::with_capacity(MAX_RECYCLED_BUFS),
        }
    }

    pub fn push_rx(&mut self, pkt: Vec<u8>) {
        if self.rx_queue.len() < MAX_QUEUED_PACKETS {
            self.rx_queue.push_back(pkt);
        }
    }

    /// Queue a non-TCP reply (DNS, UDP relay, Localhost reflection) on its own queue
    /// so TCP TX backpressure never drops DNS/UDP replies.
    pub fn push_tx(&mut self, pkt: Vec<u8>) {
        if self.priority_tx_queue.len() < MAX_PRIORITY_TX_PACKETS {
            self.priority_tx_queue.push_back(pkt);
        }
    }

    pub fn pop_tx(&mut self) -> Option<Vec<u8>> {
        self.priority_tx_queue
            .pop_front()
            .or_else(|| self.tx_queue.pop_front())
    }

    pub fn recycle_buf(&mut self, mut buf: Vec<u8>) {
        if self.free_bufs.len() < MAX_RECYCLED_BUFS && buf.capacity() <= self.mtu + 64 {
            buf.clear();
            self.free_bufs.push(buf);
        }
    }

    pub fn has_pending_rx(&self) -> bool {
        !self.rx_queue.is_empty()
    }

    pub fn tx_is_full(&self) -> bool {
        self.tx_queue.len() >= MAX_QUEUED_PACKETS
    }
}

pub struct VecRxToken(Vec<u8>);

impl RxToken for VecRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

pub struct VecTxToken<'a> {
    tx_queue: &'a mut VecDeque<Vec<u8>>,
    free_bufs: &'a mut Vec<Vec<u8>>,
}

impl<'a> TxToken for VecTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = self
            .free_bufs
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(len));
        buf.resize(len, 0);
        let res = f(&mut buf);
        self.tx_queue.push_back(buf);
        res
    }
}

impl Device for VirtualTunDevice {
    type RxToken<'a> = VecRxToken;
    type TxToken<'a> = VecTxToken<'a>;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        if self.tx_queue.len() >= MAX_QUEUED_PACKETS {
            return None;
        }
        let pkt = self.rx_queue.pop_front()?;
        Some((
            VecRxToken(pkt),
            VecTxToken {
                tx_queue: &mut self.tx_queue,
                free_bufs: &mut self.free_bufs,
            },
        ))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        if self.tx_queue.len() >= MAX_QUEUED_PACKETS {
            return None;
        }
        Some(VecTxToken {
            tx_queue: &mut self.tx_queue,
            free_bufs: &mut self.free_bufs,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}
