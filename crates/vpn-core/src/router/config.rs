use super::cidr::IpCidr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteKind {
    Localhost,
    Tailnet,
    Proxy,
    Direct,
    Reject,
}

impl RouteKind {
    /// Display name used in traffic stats.
    pub fn label(self) -> &'static str {
        match self {
            RouteKind::Localhost => "Localhost",
            RouteKind::Tailnet => "Tailnet",
            RouteKind::Proxy => "Proxy",
            RouteKind::Direct => "Direct",
            RouteKind::Reject => "Reject",
        }
    }
}

#[derive(Debug, Clone)]
pub struct RouterConfig {
    pub localhost_cidrs: Vec<IpCidr>,
    pub localhost_ports: Vec<u16>,
    pub tailnet_cidrs: Vec<IpCidr>,
    pub tailnet_domain_suffixes: Vec<String>,
    pub direct_cidrs: Vec<IpCidr>,
    pub bypass_domains: Vec<String>,
}

impl Default for RouterConfig {
    fn default() -> Self {
        Self {
            localhost_cidrs: vec!["10.7.0.0/24".parse().unwrap()],
            localhost_ports: Vec::new(),
            tailnet_cidrs: vec![
                "100.64.0.0/10".parse().unwrap(),
                "fd7a:115c:a1e0::/48".parse().unwrap(),
            ],
            tailnet_domain_suffixes: vec!["ts.net".to_string()],
            direct_cidrs: vec![
                "192.168.0.0/16".parse().unwrap(),
                "10.0.0.0/8".parse().unwrap(),
                "172.16.0.0/12".parse().unwrap(),
                "127.0.0.0/8".parse().unwrap(),
                "::1/128".parse().unwrap(),
                "fe80::/10".parse().unwrap(),
            ],
            bypass_domains: Vec::new(),
        }
    }
}
