//! Creating a file or unlocking one by passphrase briefly needs 64 MiB: call these from the app,
//! never from the iOS tunnel extension. The records here hold passwords and keys; do not log them.
//!
//! A `SyncState` describes the settings a device holds, so the three must change together: after
//! a call, write the file if there is one, then store the returned settings, key and state as one
//! step, also when nothing was written. Storing the state without the settings would let the next
//! sync publish stale settings. Run one operation at a time per file, and never sync settings that
//! failed to load: they would look like a deliberate reset.
//!
//! When the stored key stops working (`WrongCredential`), ask for the passphrase or passkey and
//! call again with the same `SyncState`; dropping the state would skip every check on the file.

use kaisen_proxy::ProxyProtocol;
use kaisen_settings::{
    Credential, LocalSettings, PortForward, RuleActionKind, RuleKind, Saved, SettingsFileError,
    SyncState, Synced, SyncedProxy, SyncedRule, SyncedSettings, SyncedTailscale, MAX_FILE_BYTES,
    PASSKEY_PRF_INPUT,
};
use zeroize::Zeroizing;

#[uniffi::remote(Error)]
#[uniffi(flat_error)]
pub enum SettingsFileError {
    NotSettingsFile,
    UnsupportedVersion,
    Damaged,
    WrongCredential,
    PassphraseTooShort,
    InvalidPasskey,
    TooManyPasskeys,
    DifferentFile,
    UnrecognizedKey,
    Diverged,
    Outdated,
    SyncRequired,
    SecretUnavailable,
    InvalidSettings,
}

#[uniffi::remote(Record)]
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

#[uniffi::remote(Record)]
pub struct SyncedProxy {
    pub id: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub protocol: ProxyProtocol,
    pub sni: String,
    pub username: String,
    pub password: String,
    pub dialer_proxy_id: Option<String>,
    pub doh_url: String,
}

#[uniffi::remote(Record)]
pub struct SyncedRule {
    pub id: String,
    pub kind: RuleKind,
    pub value: String,
    pub action: RuleActionKind,
    pub target_proxy_id: Option<String>,
}

#[uniffi::remote(Record)]
pub struct SyncedTailscale {
    pub enabled: bool,
    pub proxy_id: Option<String>,
    pub auth_key: Option<String>,
}

#[uniffi::remote(Record)]
pub struct LocalSettings {
    pub settings: SyncedSettings,
    pub unreadable_passwords: Vec<String>,
    pub auth_key_unreadable: bool,
}

#[uniffi::remote(Record)]
pub struct SyncState {
    pub file_id: String,
    pub revision: u64,
    pub change_id: String,
    pub key_id: String,
}

#[uniffi::remote(Enum)]
pub enum Credential {
    Passphrase(String),
    Passkey {
        credential_id: Vec<u8>,
        prf_output: Vec<u8>,
    },
    FileKey(Vec<u8>),
}

/// A file to write. Once the write has succeeded, store `state`, and `key` in Keychain or behind
/// the Android Keystore for `Credential::FileKey`.
#[derive(uniffi::Record)]
pub struct SavedSettingsFile {
    pub data: Vec<u8>,
    pub key: Vec<u8>,
    pub state: SyncState,
}

#[derive(uniffi::Record)]
pub struct SyncedSettingsFile {
    /// The file to write, when there is one.
    pub data: Option<Vec<u8>>,
    /// The settings to adopt in place of this device's: the file's had changed, or held secrets
    /// this device could not read. Anything edited here since the last sync is dropped.
    pub settings: Option<SyncedSettings>,
    /// Store with `state` once any write has succeeded and any settings are adopted.
    pub key: Vec<u8>,
    pub state: SyncState,
}

impl From<Saved> for SavedSettingsFile {
    fn from(saved: Saved) -> Self {
        Self {
            data: saved.data,
            key: saved.key.to_vec(),
            state: saved.state,
        }
    }
}

impl From<Synced> for SyncedSettingsFile {
    fn from(synced: Synced) -> Self {
        Self {
            data: synced.data,
            settings: synced.settings,
            key: synced.key.to_vec(),
            state: synced.state,
        }
    }
}

/// Starts a new settings file from this device's settings. Other devices syncing with an
/// earlier file get `DifferentFile` and have to join this one.
#[uniffi::export]
pub fn create_settings_file(
    passphrase: String,
    local: LocalSettings,
) -> Result<SavedSettingsFile, SettingsFileError> {
    let passphrase = Zeroizing::new(passphrase);
    kaisen_settings::create(&passphrase, &local).map(Into::into)
}

/// Brings this device and the file to the same settings. This device's settings are written only
/// if the file's have not changed since `known`; otherwise the file's are returned to adopt. Pass
/// `known` as `None` only to join a file after the user agreed to take its settings, including
/// one reported as `DifferentFile`, `UnrecognizedKey` or `Diverged`: nothing then guards against
/// an old copy. Never retry that way automatically.
#[uniffi::export]
pub fn sync_settings_file(
    data: Vec<u8>,
    credential: Credential,
    known: Option<SyncState>,
    local: LocalSettings,
) -> Result<SyncedSettingsFile, SettingsFileError> {
    let credential = Zeroizing::new(credential);
    kaisen_settings::sync(&data, &credential, known.as_ref(), &local).map(Into::into)
}

/// Syncs, then moves the file to a new key that only `passphrase` unlocks: the way to change the
/// passphrase or revoke a passkey. Other devices must unlock the file again.
#[uniffi::export]
pub fn rekey_settings_file(
    data: Vec<u8>,
    credential: Credential,
    known: Option<SyncState>,
    passphrase: String,
    local: LocalSettings,
) -> Result<SyncedSettingsFile, SettingsFileError> {
    let credential = Zeroizing::new(credential);
    let passphrase = Zeroizing::new(passphrase);
    kaisen_settings::rekey(&data, &credential, known.as_ref(), &passphrase, &local).map(Into::into)
}

/// Lets a passkey unlock the file. `prf_output` must come from a successful PRF extension result
/// for `passkey_prf_input()`, never a fallback value. Fails with `SyncRequired` unless this device
/// holds the file's current settings.
#[uniffi::export]
pub fn add_settings_file_passkey(
    data: Vec<u8>,
    credential: Credential,
    known: SyncState,
    credential_id: Vec<u8>,
    prf_output: Vec<u8>,
) -> Result<SavedSettingsFile, SettingsFileError> {
    let credential = Zeroizing::new(credential);
    let prf_output = Zeroizing::new(prf_output);
    kaisen_settings::add_passkey(&data, &credential, &known, &credential_id, &prf_output)
        .map(Into::into)
}

/// Credential IDs of the passkeys that can unlock a file. Nothing proves who wrote them: use them
/// only to ask for the right passkey.
#[uniffi::export]
pub fn settings_file_passkeys(data: Vec<u8>) -> Result<Vec<Vec<u8>>, SettingsFileError> {
    kaisen_settings::passkey_ids(&data)
}

/// The input to pass to the passkey PRF extension, identical on every device.
#[uniffi::export]
pub fn passkey_prf_input() -> Vec<u8> {
    PASSKEY_PRF_INPUT.to_vec()
}

/// Refuse a larger file before reading it into memory: the storage is not trusted.
#[uniffi::export]
pub fn settings_file_max_bytes() -> u64 {
    MAX_FILE_BYTES as u64
}
