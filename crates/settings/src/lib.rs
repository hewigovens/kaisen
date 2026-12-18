//! Settings shared between devices, and the encrypted file that carries them.

mod crypto;
mod error;
mod file;
mod model;
mod sync;

pub use crypto::Key;
pub use error::SettingsFileError;
pub use file::{
    passkey_ids, Credential, MAX_FILE_BYTES, MAX_PASSKEYS, MIN_PASSPHRASE_CHARS, PASSKEY_PRF_INPUT,
};
pub use model::{
    LocalSettings, PortForward, ProxyProtocol, RuleActionKind, RuleKind, SyncedProxy, SyncedRule,
    SyncedSettings, SyncedTailscale,
};
pub use sync::{add_passkey, create, rekey, sync, Saved, SyncState, Synced};
