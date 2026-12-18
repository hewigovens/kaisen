use kaisen_settings::{
    Credential, LocalSettings, PortForward, ProxyProtocol, RuleActionKind, RuleKind, Saved,
    SettingsFileError, SyncState, Synced, SyncedProxy, SyncedRule, SyncedSettings, SyncedTailscale,
    MAX_FILE_BYTES, PASSKEY_PRF_INPUT,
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

#[derive(uniffi::Record)]
pub struct SavedSettingsFile {
    pub data: Vec<u8>,
    pub key: Vec<u8>,
    pub state: SyncState,
}

#[derive(uniffi::Record)]
pub struct SyncedSettingsFile {
    pub data: Option<Vec<u8>>,
    pub settings: Option<SyncedSettings>,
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

#[uniffi::export]
pub fn create_settings_file(
    passphrase: String,
    local: LocalSettings,
) -> Result<SavedSettingsFile, SettingsFileError> {
    let passphrase = Zeroizing::new(passphrase);
    kaisen_settings::create(&passphrase, &local).map(Into::into)
}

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

#[uniffi::export]
pub fn settings_file_passkeys(data: Vec<u8>) -> Result<Vec<Vec<u8>>, SettingsFileError> {
    kaisen_settings::passkey_ids(&data)
}

#[uniffi::export]
pub fn passkey_prf_input() -> Vec<u8> {
    PASSKEY_PRF_INPUT.to_vec()
}

#[uniffi::export]
pub fn settings_file_max_bytes() -> u64 {
    MAX_FILE_BYTES as u64
}
