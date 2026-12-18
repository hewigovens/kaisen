#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SettingsFileError {
    #[error("not a Kaisen settings file")]
    NotSettingsFile,
    #[error("the settings file was written by a newer version of Kaisen")]
    UnsupportedVersion,
    #[error("the settings file is damaged")]
    Damaged,
    #[error("the settings file could not be unlocked")]
    WrongCredential,
    #[error("the passphrase is too short")]
    PassphraseTooShort,
    #[error("the passkey did not return a usable secret")]
    InvalidPasskey,
    #[error("the settings file has too many passkeys")]
    TooManyPasskeys,
    #[error("this is a different settings file")]
    DifferentFile,
    #[error("the settings file is under a key this device does not recognize")]
    UnrecognizedKey,
    #[error("the settings file does not continue from this device's settings")]
    Diverged,
    #[error("the settings file is older than this device's copy")]
    Outdated,
    #[error("sync the settings before changing how the file unlocks")]
    SyncRequired,
    #[error("a saved password or key could not be read on this device")]
    SecretUnavailable,
    #[error("the settings are not valid")]
    InvalidSettings,
}
