pub mod dns_cache;
mod dns_wire;
pub mod geoip;
pub mod ruleset;

pub use dns_cache::{DnsTransport, LazyDnsResolver};
pub use dns_wire::{decode_first_a_record, encode_dns_a_query};
pub use geoip::{parse_country_code, CountryCode, GeoIpTable, V4GeoRange, V6GeoRange};
pub use ruleset::{CompiledRuleSet, RoutingRule, RuleAction, RuleMatcher};
