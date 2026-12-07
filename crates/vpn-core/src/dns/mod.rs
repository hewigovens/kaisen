mod dispatcher;
mod fake_ip;
#[cfg(test)]
mod tests;

pub(crate) use dispatcher::parse_qname;
pub use dispatcher::{DnsDispatcher, VIRTUAL_DNS_IP};
pub use fake_ip::{is_fake_ip, FakeIpPool};
