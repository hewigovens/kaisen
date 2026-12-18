use crate::error::SettingsFileError;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

// Unknown fields are refused instead of ignored: an older build that dropped a newer field would
// erase it for every device on its next write.
//
// The types holding secrets have no `Debug`, so they cannot end up in a log by accident.

/// The settings every platform understands, as stored in the file. Platform-only ones (On Demand,
/// trusted Wi-Fi, Developer mode) stay on the device.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncedSettings {
    pub proxies: Vec<SyncedProxy>,
    pub selected_proxy_id: Option<String>,
    pub bypass_domains: Vec<String>,
    pub bypass_cn: bool,
    pub bypass_jp: bool,
    pub rules: Vec<SyncedRule>,
    pub localhost_cidr: String,
    pub port_forwards: Vec<PortForward>,
    pub tailscale: SyncedTailscale,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncedProxy {
    /// UUID. Any case is accepted from a device; files hold lowercase.
    pub id: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub protocol: ProxyProtocol,
    pub sni: String,
    pub username: String,
    /// Empty when the proxy has none.
    pub password: String,
    pub dialer_proxy_id: Option<String>,
    pub doh_url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncedRule {
    pub id: String,
    pub kind: RuleKind,
    pub value: String,
    pub action: RuleActionKind,
    pub target_proxy_id: Option<String>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncedTailscale {
    pub enabled: bool,
    pub proxy_id: Option<String>,
    /// The key every device shares, or `None` when each keeps its own: a single-use key fails on
    /// a second device.
    pub auth_key: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortForward {
    pub virtual_port: u16,
    pub local_port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleKind {
    DomainExact,
    DomainSuffix,
    IpCidr,
    GeoIp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleActionKind {
    Direct,
    Tailnet,
    Proxy,
    Reject,
}

/// Transport protocol for an HTTP `CONNECT` proxy profile.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyProtocol {
    #[default]
    Http2,
    Http3,
    /// Prefer HTTP/3 (QUIC), transparently falling back to HTTP/2 when QUIC is unavailable.
    Auto,
}

/// A device's settings, with the secrets it could not read from its own storage. Writing an
/// unreadable secret as empty would erase it for every device, so those are named here and taken
/// from the file instead.
#[derive(Clone)]
pub struct LocalSettings {
    pub settings: SyncedSettings,
    /// IDs of the proxies whose password this device could not read.
    pub unreadable_passwords: Vec<String>,
    /// The Tailscale key is shared but this device could not read it.
    pub auth_key_unreadable: bool,
}

impl LocalSettings {
    pub(crate) fn has_unreadable_secrets(&self) -> bool {
        self.auth_key_unreadable || !self.unreadable_passwords.is_empty()
    }

    /// The settings to write, with each unreadable secret taken from `file`.
    pub(crate) fn resolved(
        &self,
        file: Option<&SyncedSettings>,
    ) -> Result<SyncedSettings, SettingsFileError> {
        let mut settings = self.settings.clone().canonicalized()?;
        for id in &self.unreadable_passwords {
            let id = canonical_id(id)?;
            let Some(proxy) = settings.proxies.iter_mut().find(|proxy| proxy.id == id) else {
                continue;
            };
            let kept = file
                .and_then(|file| file.proxies.iter().find(|other| other.id == id))
                .filter(|other| other.same_destination(proxy))
                .ok_or(SettingsFileError::SecretUnavailable)?;
            proxy.password.clone_from(&kept.password);
        }
        if self.auth_key_unreadable {
            let kept = file
                .and_then(|file| file.tailscale.auth_key.clone())
                .ok_or(SettingsFileError::SecretUnavailable)?;
            settings.tailscale.auth_key = Some(kept);
        }
        Ok(settings)
    }
}

impl SyncedSettings {
    /// Puts every ID in lowercase, since Apple writes uppercase and Android compares them as
    /// text. Refuses malformed or duplicate IDs, and references to a proxy that is not there: a
    /// rule whose proxy is gone would quietly send its traffic through the default one.
    pub(crate) fn canonicalized(mut self) -> Result<Self, SettingsFileError> {
        for proxy in &mut self.proxies {
            proxy.id = canonical_id(&proxy.id)?;
            canonicalize_reference(&mut proxy.dialer_proxy_id)?;
        }
        for rule in &mut self.rules {
            rule.id = canonical_id(&rule.id)?;
            canonicalize_reference(&mut rule.target_proxy_id)?;
        }
        canonicalize_reference(&mut self.selected_proxy_id)?;
        canonicalize_reference(&mut self.tailscale.proxy_id)?;

        if self.has_sound_references() {
            Ok(self)
        } else {
            Err(SettingsFileError::InvalidSettings)
        }
    }

    fn has_sound_references(&self) -> bool {
        let proxy_ids: HashSet<&str> = self.proxies.iter().map(|proxy| &*proxy.id).collect();
        let rule_ids: HashSet<&str> = self.rules.iter().map(|rule| &*rule.id).collect();
        let mut references = [&self.selected_proxy_id, &self.tailscale.proxy_id]
            .into_iter()
            .chain(self.proxies.iter().map(|proxy| &proxy.dialer_proxy_id))
            .chain(self.rules.iter().map(|rule| &rule.target_proxy_id))
            .flatten();
        proxy_ids.len() == self.proxies.len()
            && rule_ids.len() == self.rules.len()
            && references.all(|id| proxy_ids.contains(&**id))
    }
}

impl SyncedProxy {
    /// Whether a password saved for `other` is still meant for this server and account. A
    /// password must not follow a profile to a different one.
    fn same_destination(&self, other: &Self) -> bool {
        let same_name = |a: &str, b: &str| a.trim().eq_ignore_ascii_case(b.trim());
        same_name(&self.host, &other.host)
            && same_name(&self.sni, &other.sni)
            && self.port == other.port
            && self.username == other.username
    }
}

fn canonical_id(id: &str) -> Result<String, SettingsFileError> {
    let is_uuid = id.len() == 36
        && id.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        });
    if is_uuid {
        Ok(id.to_ascii_lowercase())
    } else {
        Err(SettingsFileError::InvalidSettings)
    }
}

fn canonicalize_reference(reference: &mut Option<String>) -> Result<(), SettingsFileError> {
    if let Some(id) = reference {
        *id = canonical_id(id)?;
    }
    Ok(())
}
