//! Three text lines: the version, the base64 JSON header holding the unlock slots, and the base64
//! payload. A random file key encrypts the payload, and each slot holds that key encrypted under
//! one unlock method, so methods can be added without changing the format.

use crate::crypto::{self, Key, KEY_LEN, SALT_LEN};
use crate::error::SettingsFileError;
use crate::model::SyncedSettings;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

/// Check a file's size against this before reading it into memory: the storage is not trusted.
pub const MAX_FILE_BYTES: usize = 1 << 20;

pub const MAX_PASSKEYS: usize = 16;

/// The file can sit in shared cloud storage, where guessing it offline costs an attacker only time.
pub const MIN_PASSPHRASE_CHARS: usize = 12;

/// Input for the passkey PRF extension. Every device must pass the same bytes to get the same
/// secret back.
pub const PASSKEY_PRF_INPUT: &[u8; 32] = b"kaisen settings file passkey v1\0";

const MAGIC: &str = "kaisen-settings/";
const VERSION_LINE: &str = "kaisen-settings/1";
const PASSKEY_PURPOSE: &[u8] = b"kaisen-settings/1 passkey slot";
const PAYLOAD_PURPOSE: &[u8] = b"kaisen-settings/1 payload";
const KEY_PROOF_PURPOSE: &[u8] = b"kaisen-settings/1 key proof";
/// WebAuthn's limit.
const MAX_CREDENTIAL_ID_BYTES: usize = 1023;
const WRAPPED_KEY_LEN: usize = KEY_LEN + 16;

type Result<T> = std::result::Result<T, SettingsFileError>;

pub enum Credential {
    Passphrase(String),
    Passkey {
        credential_id: Vec<u8>,
        prf_output: Vec<u8>,
    },
    /// The key a sync returned, kept in the device's secure storage.
    FileKey(Vec<u8>),
}

impl Zeroize for Credential {
    fn zeroize(&mut self) {
        match self {
            Credential::Passphrase(passphrase) => passphrase.zeroize(),
            Credential::Passkey { prf_output, .. } => prf_output.zeroize(),
            Credential::FileKey(key) => key.zeroize(),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Header {
    passphrase: PassphraseSlot,
    passkeys: Vec<PasskeySlot>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PassphraseSlot {
    #[serde(with = "base64_bytes")]
    salt: [u8; SALT_LEN],
    #[serde(with = "base64_bytes")]
    wrapped_key: [u8; WRAPPED_KEY_LEN],
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PasskeySlot {
    #[serde(with = "base64_bytes")]
    credential_id: Vec<u8>,
    #[serde(with = "base64_bytes")]
    salt: [u8; SALT_LEN],
    #[serde(with = "base64_bytes")]
    wrapped_key: [u8; WRAPPED_KEY_LEN],
}

/// The encrypted payload.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Document {
    pub(crate) file_id: String,
    /// Goes up with every write, so an older copy can be refused.
    pub(crate) revision: u64,
    /// A random ID for each time the settings changed or the file got a new key, oldest first
    /// and never empty; the last one names the settings in this file. A file that lists the
    /// change a device last saw continues from it rather than from some older copy.
    pub(crate) changes: Vec<String>,
    /// A proof for each key the file had before, oldest first. Each is derived from its key, so
    /// only someone who held that key, or a later one, can name it.
    pub(crate) previous_keys: Vec<String>,
    pub(crate) settings: SyncedSettings,
}

pub(crate) struct Unlocked {
    pub(crate) key: Key,
    pub(crate) header: Header,
    pub(crate) document: Document,
}

pub(crate) fn unlock(data: &[u8], credential: &Credential) -> Result<Unlocked> {
    let raw = RawFile::parse(data)?;
    let header = raw.header()?;
    let key = header.key_for(credential)?;
    let payload = raw.open_payload(&key)?.ok_or(match credential {
        Credential::FileKey(_) => SettingsFileError::WrongCredential,
        // The slot already accepted the credential, so only the contents can be at fault.
        _ => SettingsFileError::Damaged,
    })?;
    let mut document: Document =
        serde_json::from_slice(&payload).map_err(|_| SettingsFileError::UnsupportedVersion)?;
    if document.changes.is_empty() {
        return Err(SettingsFileError::Damaged);
    }
    document.settings = document
        .settings
        .canonicalized()
        .map_err(|_| SettingsFileError::Damaged)?;
    Ok(Unlocked {
        key,
        header,
        document,
    })
}

pub(crate) fn key_proof(key: &Key) -> String {
    hex(crypto::derive_key(key, &[0; SALT_LEN], KEY_PROOF_PURPOSE).as_ref())
}

/// What a device remembers of a key: enough to recognize its proof, not to make one.
pub(crate) fn key_id(key_proof: &str) -> String {
    hex(&crypto::digest(key_proof.as_bytes()))
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub(crate) fn seal(key: &Key, header: &Header, document: &Document) -> Result<Vec<u8>> {
    let header = BASE64.encode(serde_json::to_vec(header).expect("header to JSON"));
    let plaintext = Zeroizing::new(serde_json::to_vec(document).expect("settings to JSON"));
    let salt = crypto::random();
    let payload_key = crypto::derive_key(key, &salt, PAYLOAD_PURPOSE);
    let mut payload = salt.to_vec();
    payload.extend(crypto::seal(
        &payload_key,
        &payload_aad(&header),
        &plaintext,
    ));
    let data = format!("{VERSION_LINE}\n{header}\n{}\n", BASE64.encode(payload)).into_bytes();
    if data.len() > MAX_FILE_BYTES {
        return Err(SettingsFileError::InvalidSettings);
    }
    Ok(data)
}

/// Credential IDs of the passkeys that can unlock the file, readable while it is locked.
pub fn passkey_ids(data: &[u8]) -> Result<Vec<Vec<u8>>> {
    let header = RawFile::parse(data)?.header()?;
    Ok(header
        .passkeys
        .into_iter()
        .map(|slot| slot.credential_id)
        .collect())
}

impl Header {
    pub(crate) fn new(passphrase: &str, key: &Key) -> Result<Self> {
        let passphrase = crypto::normalize_passphrase(passphrase);
        if passphrase.chars().count() < MIN_PASSPHRASE_CHARS {
            return Err(SettingsFileError::PassphraseTooShort);
        }
        let salt = crypto::random();
        let slot_key = crypto::key_from_passphrase(&passphrase, &salt);
        Ok(Self {
            passphrase: PassphraseSlot {
                salt,
                wrapped_key: wrap_key(&slot_key, key),
            },
            passkeys: Vec::new(),
        })
    }

    /// Lets a passkey unlock the file, replacing that passkey's earlier slot.
    pub(crate) fn add_passkey(
        &mut self,
        key: &Key,
        credential_id: &[u8],
        prf_output: &[u8],
    ) -> Result<()> {
        let secret = passkey_secret(prf_output)?;
        if !valid_credential_id(credential_id) {
            return Err(SettingsFileError::InvalidPasskey);
        }
        self.passkeys
            .retain(|slot| slot.credential_id != credential_id);
        if self.passkeys.len() == MAX_PASSKEYS {
            return Err(SettingsFileError::TooManyPasskeys);
        }
        let salt = crypto::random();
        let slot_key = crypto::derive_key(&secret, &salt, PASSKEY_PURPOSE);
        self.passkeys.push(PasskeySlot {
            credential_id: credential_id.to_vec(),
            salt,
            wrapped_key: wrap_key(&slot_key, key),
        });
        Ok(())
    }

    fn key_for(&self, credential: &Credential) -> Result<Key> {
        match credential {
            Credential::Passphrase(passphrase) => {
                let slot = &self.passphrase;
                let passphrase = crypto::normalize_passphrase(passphrase);
                let slot_key = crypto::key_from_passphrase(&passphrase, &slot.salt);
                unwrap_key(&slot_key, &slot.wrapped_key)
            }
            Credential::Passkey {
                credential_id,
                prf_output,
            } => {
                let secret = passkey_secret(prf_output)?;
                let slot = self
                    .passkeys
                    .iter()
                    .find(|slot| &slot.credential_id == credential_id)
                    .ok_or(SettingsFileError::WrongCredential)?;
                let slot_key = crypto::derive_key(&secret, &slot.salt, PASSKEY_PURPOSE);
                unwrap_key(&slot_key, &slot.wrapped_key)
            }
            Credential::FileKey(key) => key
                .as_slice()
                .try_into()
                .map(Key::new)
                .map_err(|_| SettingsFileError::WrongCredential),
        }
    }

    /// The header is read before anything proves who wrote it.
    fn is_valid(&self) -> bool {
        let ids = || self.passkeys.iter().map(|slot| &slot.credential_id);
        self.passkeys.len() <= MAX_PASSKEYS
            && ids().all(|id| valid_credential_id(id))
            && ids()
                .enumerate()
                .all(|(index, id)| !ids().take(index).any(|earlier| earlier == id))
    }
}

struct RawFile<'a> {
    header: &'a str,
    payload: &'a str,
}

impl<'a> RawFile<'a> {
    fn parse(data: &'a [u8]) -> Result<Self> {
        if !data.starts_with(MAGIC.as_bytes()) {
            return Err(SettingsFileError::NotSettingsFile);
        }
        if data.len() > MAX_FILE_BYTES {
            return Err(SettingsFileError::Damaged);
        }
        let text = std::str::from_utf8(data).map_err(|_| SettingsFileError::Damaged)?;
        let mut lines = text.lines();
        if lines.next() != Some(VERSION_LINE) {
            return Err(SettingsFileError::UnsupportedVersion);
        }
        match (lines.next(), lines.next(), lines.next()) {
            (Some(header), Some(payload), None) => Ok(Self { header, payload }),
            _ => Err(SettingsFileError::Damaged),
        }
    }

    fn header(&self) -> Result<Header> {
        let json = decode_base64(self.header)?;
        serde_json::from_slice(&json)
            .ok()
            .filter(Header::is_valid)
            .ok_or(SettingsFileError::Damaged)
    }

    /// `None` when `key` does not match or the contents were altered.
    fn open_payload(&self, key: &Key) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let payload = decode_base64(self.payload)?;
        let (salt, sealed) = payload
            .split_first_chunk::<SALT_LEN>()
            .ok_or(SettingsFileError::Damaged)?;
        let payload_key = crypto::derive_key(key, salt, PAYLOAD_PURPOSE);
        Ok(crypto::open(
            &payload_key,
            &payload_aad(self.header),
            sealed,
        ))
    }
}

/// Ties the slots to the payload, so neither can be swapped out on its own.
fn payload_aad(header: &str) -> Vec<u8> {
    format!("{VERSION_LINE}\n{header}").into_bytes()
}

fn wrap_key(slot_key: &Key, key: &Key) -> [u8; WRAPPED_KEY_LEN] {
    crypto::seal(slot_key, &[], key.as_ref())
        .try_into()
        .expect("wrapped key length")
}

fn unwrap_key(slot_key: &Key, wrapped_key: &[u8]) -> Result<Key> {
    crypto::open(slot_key, &[], wrapped_key)
        .and_then(|key| key.as_slice().try_into().ok())
        .map(Key::new)
        .ok_or(SettingsFileError::WrongCredential)
}

/// A slot wrapped under a guessable value would hand the file key to anyone holding the file, so
/// the stand-ins a caller is likeliest to pass by mistake are refused.
fn passkey_secret(prf_output: &[u8]) -> Result<Key> {
    prf_output
        .try_into()
        .ok()
        .filter(|secret: &[u8; KEY_LEN]| secret != &[0; KEY_LEN] && secret != PASSKEY_PRF_INPUT)
        .map(Key::new)
        .ok_or(SettingsFileError::InvalidPasskey)
}

fn valid_credential_id(id: &[u8]) -> bool {
    (1..=MAX_CREDENTIAL_ID_BYTES).contains(&id.len())
}

fn decode_base64(text: &str) -> Result<Vec<u8>> {
    BASE64.decode(text).map_err(|_| SettingsFileError::Damaged)
}

mod base64_bytes {
    use super::BASE64;
    use base64::Engine;
    use serde::{de::Error, Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(
        bytes: &impl AsRef<[u8]>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&BASE64.encode(bytes))
    }

    pub fn deserialize<'de, D, T>(deserializer: D) -> Result<T, D::Error>
    where
        D: Deserializer<'de>,
        T: TryFrom<Vec<u8>>,
    {
        let text = String::deserialize(deserializer)?;
        BASE64
            .decode(text)
            .ok()
            .and_then(|bytes| T::try_from(bytes).ok())
            .ok_or_else(|| D::Error::custom("invalid bytes"))
    }
}
