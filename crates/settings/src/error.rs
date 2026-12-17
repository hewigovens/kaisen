#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SettingsFileError {
    #[error("not a Kaisen settings file")]
    NotSettingsFile,
    #[error("the settings file was written by a newer version of Kaisen")]
    UnsupportedVersion,
    #[error("the settings file is damaged")]
    Damaged,
    /// Wrong passphrase or passkey, or a stored key whose file has since been given a new one.
    #[error("the settings file could not be unlocked")]
    WrongCredential,
    #[error("the passphrase is too short")]
    PassphraseTooShort,
    #[error("the passkey did not return a usable secret")]
    InvalidPasskey,
    #[error("the settings file has too many passkeys")]
    TooManyPasskeys,
    /// Not the file this device syncs with. Syncing without a remembered state adopts it.
    #[error("this is a different settings file")]
    DifferentFile,
    /// The file is under a key that does not follow from the one this device trusts: an old
    /// file put back, a file written by someone who only has an old key, or a passphrase changed
    /// on two devices at once. Adopt it only if the user expects it.
    #[error("the settings file is under a key this device does not recognize")]
    UnrecognizedKey,
    /// The file does not continue from the settings this device last synced: two devices wrote
    /// at the same moment, or one kept writing on top of an old copy. Its settings may lack
    /// changes this device has seen, so adopting them is the user's call.
    #[error("the settings file does not continue from this device's settings")]
    Diverged,
    /// An older copy than this device has already seen: storage that has not caught up, or an
    /// old file put back.
    #[error("the settings file is older than this device's copy")]
    Outdated,
    /// This device has not taken the file's latest settings yet.
    #[error("sync the settings before changing how the file unlocks")]
    SyncRequired,
    /// This device cannot read one of its own secrets and the file has no copy to keep.
    #[error("a saved password or key could not be read on this device")]
    SecretUnavailable,
    #[error("the settings are not valid")]
    InvalidSettings,
}
