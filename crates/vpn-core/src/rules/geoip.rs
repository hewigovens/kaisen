use std::collections::HashSet;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

pub const KGEO_MAGIC: &[u8; 4] = b"KGEO";
pub const KGEO_VERSION: u8 = 1;

pub type CountryCode = [u8; 2];

pub fn parse_country_code(code: &str) -> Result<CountryCode, String> {
    let trimmed = code.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() != 2 || !bytes[0].is_ascii_alphabetic() || !bytes[1].is_ascii_alphabetic() {
        return Err(format!(
            "invalid ISO-3166 country code '{code}' (expected 2 ASCII letters like CN or JP)"
        ));
    }
    Ok([bytes[0].to_ascii_uppercase(), bytes[1].to_ascii_uppercase()])
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct V4GeoRange {
    pub start: u32,
    pub end: u32,
    pub country: CountryCode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct V6GeoRange {
    pub start: u128,
    pub end: u128,
    pub country: CountryCode,
}

/// Compact, sorted, merged IPv4/IPv6 GeoIP range table with `O(log N)` binary-search lookups.
#[derive(Debug, Default, Clone)]
pub struct GeoIpTable {
    v4: Vec<V4GeoRange>,
    v6: Vec<V6GeoRange>,
}

impl GeoIpTable {
    pub fn from_ranges(mut v4: Vec<V4GeoRange>, mut v6: Vec<V6GeoRange>) -> Self {
        v4.sort_unstable_by_key(|r| (r.start, r.end));
        let merged_v4 = merge_v4_ranges(v4);

        v6.sort_unstable_by_key(|r| (r.start, r.end));
        let merged_v6 = merge_v6_ranges(v6);

        Self {
            v4: merged_v4,
            v6: merged_v6,
        }
    }

    pub fn from_file(
        path: impl AsRef<Path>,
        filter: Option<&HashSet<CountryCode>>,
    ) -> io::Result<Self> {
        let data = std::fs::read(path)?;
        Self::from_kgeo_bytes(&data, filter)
    }

    /// Decode compact `KGEO` v1 binary format, optionally retaining only `filter` countries
    /// to minimize mobile RSS footprint (< 150 KB for CN + JP).
    pub fn from_kgeo_bytes(data: &[u8], filter: Option<&HashSet<CountryCode>>) -> io::Result<Self> {
        if data.len() < 16 || &data[0..4] != KGEO_MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid KGEO header magic",
            ));
        }
        if data[4] != KGEO_VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported KGEO version {}", data[4]),
            ));
        }

        let v4_count = u32::from_be_bytes([data[8], data[9], data[10], data[11]]) as usize;
        let v6_count = u32::from_be_bytes([data[12], data[13], data[14], data[15]]) as usize;
        let expected_len = 16usize
            .checked_add(v4_count.saturating_mul(10))
            .and_then(|n| n.checked_add(v6_count.saturating_mul(34)))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "KGEO size overflow"))?;
        if data.len() < expected_len {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated KGEO payload",
            ));
        }

        let mut v4 = Vec::new();
        let mut off = 16;
        for _ in 0..v4_count {
            let country = [
                data[off + 8].to_ascii_uppercase(),
                data[off + 9].to_ascii_uppercase(),
            ];
            if filter.is_none_or(|f| f.contains(&country)) {
                let start =
                    u32::from_be_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]);
                let end = u32::from_be_bytes([
                    data[off + 4],
                    data[off + 5],
                    data[off + 6],
                    data[off + 7],
                ]);
                if start <= end {
                    v4.push(V4GeoRange {
                        start,
                        end,
                        country,
                    });
                }
            }
            off += 10;
        }

        let mut v6 = Vec::new();
        for _ in 0..v6_count {
            let country = [
                data[off + 32].to_ascii_uppercase(),
                data[off + 33].to_ascii_uppercase(),
            ];
            if filter.is_none_or(|f| f.contains(&country)) {
                let mut s = [0u8; 16];
                let mut e = [0u8; 16];
                s.copy_from_slice(&data[off..off + 16]);
                e.copy_from_slice(&data[off + 16..off + 32]);
                let start = u128::from_be_bytes(s);
                let end = u128::from_be_bytes(e);
                if start <= end {
                    v6.push(V6GeoRange {
                        start,
                        end,
                        country,
                    });
                }
            }
            off += 34;
        }

        Ok(Self::from_ranges(v4, v6))
    }

    /// Encode this table into the compact `KGEO` v1 binary format.
    pub fn to_kgeo_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(16 + self.v4.len() * 10 + self.v6.len() * 34);
        out.extend_from_slice(KGEO_MAGIC);
        out.push(KGEO_VERSION);
        out.extend_from_slice(&[0u8; 3]);
        out.extend_from_slice(&(self.v4.len() as u32).to_be_bytes());
        out.extend_from_slice(&(self.v6.len() as u32).to_be_bytes());
        for r in &self.v4 {
            out.extend_from_slice(&r.start.to_be_bytes());
            out.extend_from_slice(&r.end.to_be_bytes());
            out.extend_from_slice(&r.country);
        }
        for r in &self.v6 {
            out.extend_from_slice(&r.start.to_be_bytes());
            out.extend_from_slice(&r.end.to_be_bytes());
            out.extend_from_slice(&r.country);
        }
        out
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<CountryCode> {
        match ip {
            IpAddr::V4(v4) => self.lookup_v4(v4),
            IpAddr::V6(v6) => self.lookup_v6(v6),
        }
    }

    pub fn lookup_v4(&self, ip: Ipv4Addr) -> Option<CountryCode> {
        let val = u32::from(ip);
        let idx = self
            .v4
            .binary_search_by(|r| {
                if val < r.start {
                    std::cmp::Ordering::Greater
                } else if val > r.end {
                    std::cmp::Ordering::Less
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .ok()?;
        Some(self.v4[idx].country)
    }

    pub fn lookup_v6(&self, ip: Ipv6Addr) -> Option<CountryCode> {
        let val = u128::from(ip);
        let idx = self
            .v6
            .binary_search_by(|r| {
                if val < r.start {
                    std::cmp::Ordering::Greater
                } else if val > r.end {
                    std::cmp::Ordering::Less
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .ok()?;
        Some(self.v6[idx].country)
    }

    pub fn len(&self) -> usize {
        self.v4.len() + self.v6.len()
    }

    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }
}

fn merge_v4_ranges(ranges: Vec<V4GeoRange>) -> Vec<V4GeoRange> {
    let mut out: Vec<V4GeoRange> = Vec::with_capacity(ranges.len());
    for r in ranges {
        if let Some(last) = out.last_mut() {
            if last.country == r.country && r.start <= last.end.saturating_add(1) {
                last.end = last.end.max(r.end);
                continue;
            }
        }
        out.push(r);
    }
    out
}

fn merge_v6_ranges(ranges: Vec<V6GeoRange>) -> Vec<V6GeoRange> {
    let mut out: Vec<V6GeoRange> = Vec::with_capacity(ranges.len());
    for r in ranges {
        if let Some(last) = out.last_mut() {
            if last.country == r.country && r.start <= last.end.saturating_add(1) {
                last.end = last.end.max(r.end);
                continue;
            }
        }
        out.push(r);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_kgeo_roundtrip_merge_and_filter() {
        let table = GeoIpTable::from_ranges(
            vec![
                V4GeoRange {
                    start: u32::from(Ipv4Addr::new(1, 0, 1, 0)),
                    end: u32::from(Ipv4Addr::new(1, 0, 1, 255)),
                    country: *b"CN",
                },
                V4GeoRange {
                    start: u32::from(Ipv4Addr::new(1, 0, 2, 0)),
                    end: u32::from(Ipv4Addr::new(1, 0, 3, 255)),
                    country: *b"CN",
                },
                V4GeoRange {
                    start: u32::from(Ipv4Addr::new(133, 1, 0, 0)),
                    end: u32::from(Ipv4Addr::new(133, 1, 255, 255)),
                    country: *b"JP",
                },
                V4GeoRange {
                    start: u32::from(Ipv4Addr::new(8, 8, 8, 0)),
                    end: u32::from(Ipv4Addr::new(8, 8, 8, 255)),
                    country: *b"US",
                },
            ],
            vec![],
        );

        // Adjacent CN ranges must have merged into one.
        assert_eq!(table.len(), 3);
        let bytes = table.to_kgeo_bytes();

        let mut filter = HashSet::new();
        filter.insert(*b"CN");
        filter.insert(*b"JP");
        let loaded = GeoIpTable::from_kgeo_bytes(&bytes, Some(&filter)).unwrap();
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded.lookup("1.0.2.42".parse().unwrap()), Some(*b"CN"));
        assert_eq!(loaded.lookup("133.1.5.1".parse().unwrap()), Some(*b"JP"));
        assert_eq!(loaded.lookup("8.8.8.8".parse().unwrap()), None);
    }
}
