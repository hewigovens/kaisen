mod device;
mod packet;
mod stats;
mod tcp;
mod tunnel;
mod udp;

pub use device::{VecRxToken, VecTxToken, VirtualTunDevice, MTU};
pub use packet::{
    try_handle_dns_udp_packet, try_handle_dns_udp_packet_with_domain, try_reflect_local_dev_packet,
};
pub use stats::{ConnectionRecord, DnsQueryRecord, TunnelStats, TunnelStatsSnapshot};
pub use tcp::{TCP_RX_BUF_SIZE, TCP_TX_BUF_SIZE};
pub use tunnel::run_tunnel_loop;
