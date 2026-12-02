use kaisen_vpn_core::outbound::TargetAddr;
use std::env;
use std::fs;
use std::net::SocketAddr;

pub fn load_dotenv() {
    let Ok(content) = fs::read_to_string(".env") else {
        return;
    };
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            let val = v.trim().trim_matches('"').trim_matches('\'');
            if !key.is_empty() && !val.is_empty() && env::var_os(key).is_none() {
                // SAFETY: called once at process startup before spawning worker threads.
                unsafe { env::set_var(key, val) };
            }
        }
    }
}

pub fn parse_target(s: &str) -> Result<TargetAddr, String> {
    if let Ok(addr) = s.parse::<SocketAddr>() {
        return Ok(TargetAddr::Ip(addr));
    }
    let (host, port_str) = s
        .rsplit_once(':')
        .ok_or_else(|| format!("invalid target '{s}', expected host:port"))?;
    let port: u16 = port_str
        .parse()
        .map_err(|e| format!("invalid port in '{s}': {e}"))?;
    Ok(TargetAddr::Domain(host.to_string(), port))
}
