use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::time::Instant as SmolInstant;
use std::collections::VecDeque;

pub const MTU: usize = 1500;
const MAX_QUEUED_PACKETS: usize = 256;

/// In-memory `smoltcp::phy::Device` bridging raw IP packets between a TUN / L3 tunnel
/// (OS `AsyncTun`, Wintun, or a future WireGuard L3 peer) and `smoltcp`.
pub struct VirtualTunDevice {
    mtu: usize,
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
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
        }
    }

    pub fn push_rx(&mut self, pkt: Vec<u8>) {
        if self.rx_queue.len() < MAX_QUEUED_PACKETS {
            self.rx_queue.push_back(pkt);
        }
    }

    pub fn push_tx(&mut self, pkt: Vec<u8>) {
        if self.tx_queue.len() < MAX_QUEUED_PACKETS {
            self.tx_queue.push_back(pkt);
        }
    }

    pub fn pop_tx(&mut self) -> Option<Vec<u8>> {
        self.tx_queue.pop_front()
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

pub struct VecTxToken<'a>(&'a mut VecDeque<Vec<u8>>);

impl<'a> TxToken for VecTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        if self.0.len() < MAX_QUEUED_PACKETS {
            self.0.push_back(buf);
        }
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
        let pkt = self.rx_queue.pop_front()?;
        Some((VecRxToken(pkt), VecTxToken(&mut self.tx_queue)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(VecTxToken(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}
