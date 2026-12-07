use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpCidr {
    V4(Ipv4Addr, u8),
    V6(Ipv6Addr, u8),
}

impl IpCidr {
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (*self, ip) {
            (IpCidr::V4(net, prefix), IpAddr::V4(addr)) => {
                if prefix == 0 {
                    return true;
                }
                let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
                (u32::from(net) & mask) == (u32::from(addr) & mask)
            }
            (IpCidr::V6(net, prefix), IpAddr::V6(addr)) => {
                if prefix == 0 {
                    return true;
                }
                let mask = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
                (u128::from(net) & mask) == (u128::from(addr) & mask)
            }
            _ => false,
        }
    }
}

impl FromStr for IpCidr {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (ip_str, prefix_str) = s
            .split_once('/')
            .ok_or_else(|| format!("invalid CIDR '{s}': missing '/'"))?;
        let ip: IpAddr = ip_str
            .parse()
            .map_err(|e| format!("invalid CIDR IP '{ip_str}': {e}"))?;
        let prefix: u8 = prefix_str
            .parse()
            .map_err(|e| format!("invalid CIDR prefix '{prefix_str}': {e}"))?;

        match ip {
            IpAddr::V4(v4) if prefix <= 32 => Ok(IpCidr::V4(v4, prefix)),
            IpAddr::V6(v6) if prefix <= 128 => Ok(IpCidr::V6(v6, prefix)),
            _ => Err(format!("CIDR prefix out of range in '{s}'")),
        }
    }
}
