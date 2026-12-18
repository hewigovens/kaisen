use crate::crypto::{self, Key};
use crate::error::SettingsFileError;
use crate::file::{self, Credential, Document, Header, Unlocked};
use crate::model::{LocalSettings, SyncedSettings};

const MAX_CHANGES: usize = 512;

type Result<T> = std::result::Result<T, SettingsFileError>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncState {
    pub file_id: String,
    pub revision: u64,
    pub change_id: String,
    pub key_id: String,
}

pub struct Saved {
    pub data: Vec<u8>,
    pub key: Key,
    pub state: SyncState,
}

pub struct Synced {
    pub data: Option<Vec<u8>>,
    pub settings: Option<SyncedSettings>,
    pub key: Key,
    pub state: SyncState,
}

pub fn create(passphrase: &str, local: &LocalSettings) -> Result<Saved> {
    let key = Key::new(crypto::random());
    let header = Header::new(passphrase, &key)?;
    let document = Document {
        file_id: random_id(),
        revision: 1,
        changes: vec![random_id()],
        previous_keys: Vec::new(),
        settings: local.resolved(None)?,
    };
    save(key, &header, &document)
}

pub fn sync(
    data: &[u8],
    credential: &Credential,
    known: Option<&SyncState>,
    local: &LocalSettings,
) -> Result<Synced> {
    let Opened {
        key,
        header,
        mut document,
        in_sync,
    } = open(data, credential, known)?;
    let outcome = settle(&mut document, in_sync, local)?;
    let data = if outcome.written {
        record_change(&mut document)?;
        Some(file::seal(&key, &header, &document)?)
    } else {
        None
    };
    Ok(synced(data, key, document, outcome.adopt))
}

pub fn rekey(
    data: &[u8],
    credential: &Credential,
    known: Option<&SyncState>,
    passphrase: &str,
    local: &LocalSettings,
) -> Result<Synced> {
    let Opened {
        key: old_key,
        mut document,
        in_sync,
        ..
    } = open(data, credential, known)?;
    let adopt = settle(&mut document, in_sync, local)?.adopt;
    let key = Key::new(crypto::random());
    let header = Header::new(passphrase, &key)?;
    document.previous_keys.push(file::key_proof(&old_key));
    record_change(&mut document)?;
    let data = file::seal(&key, &header, &document)?;
    Ok(synced(Some(data), key, document, adopt))
}

pub fn add_passkey(
    data: &[u8],
    credential: &Credential,
    known: &SyncState,
    credential_id: &[u8],
    prf_output: &[u8],
) -> Result<Saved> {
    let Opened {
        key,
        mut header,
        mut document,
        in_sync,
    } = open(data, credential, Some(known))?;
    // The state returned below asserts this device holds the file's current settings.
    if !in_sync {
        return Err(SettingsFileError::SyncRequired);
    }
    header.add_passkey(&key, credential_id, prf_output)?;
    document.revision = next(document.revision)?;
    save(key, &header, &document)
}

struct Opened {
    key: Key,
    header: Header,
    document: Document,
    in_sync: bool,
}

struct Outcome {
    written: bool,
    adopt: bool,
}

fn settle(document: &mut Document, in_sync: bool, local: &LocalSettings) -> Result<Outcome> {
    if !in_sync {
        return Ok(Outcome {
            written: false,
            adopt: true,
        });
    }
    let resolved = local.resolved(Some(&document.settings))?;
    let written = resolved != document.settings;
    if written {
        document.settings = resolved;
    }
    Ok(Outcome {
        written,
        adopt: local.has_unreadable_secrets(),
    })
}

fn open(data: &[u8], credential: &Credential, known: Option<&SyncState>) -> Result<Opened> {
    let Unlocked {
        key,
        header,
        document,
    } = file::unlock(data, credential)?;
    let in_sync = match known {
        Some(known) => continues_from(&document, &key, known)?,
        None => false,
    };
    Ok(Opened {
        key,
        header,
        document,
        in_sync,
    })
}

fn continues_from(document: &Document, key: &Key, known: &SyncState) -> Result<bool> {
    if document.file_id != known.file_id {
        return Err(SettingsFileError::DifferentFile);
    }
    let same_key = key_id(key) == known.key_id;
    if same_key && document.revision < known.revision {
        return Err(SettingsFileError::Outdated);
    }
    // A passphrase that never changed still opens files under replaced keys, and whoever kept
    // such a key can write a new payload for one. Neither can name the trusted key.
    let follows_key = same_key
        || document
            .previous_keys
            .iter()
            .any(|proof| file::key_id(proof) == known.key_id);
    if !follows_key {
        return Err(SettingsFileError::UnrecognizedKey);
    }
    if !document.changes.contains(&known.change_id) {
        return Err(SettingsFileError::Diverged);
    }
    // Under a new key the device takes the file's settings even if they are labelled as the
    // ones it holds: whoever kept the old key could have given it others under that label.
    Ok(same_key && document.changes.last() == Some(&known.change_id))
}

fn record_change(document: &mut Document) -> Result<()> {
    document.revision = next(document.revision)?;
    document.changes.push(random_id());
    let excess = document.changes.len().saturating_sub(MAX_CHANGES);
    document.changes.drain(..excess);
    Ok(())
}

fn save(key: Key, header: &Header, document: &Document) -> Result<Saved> {
    Ok(Saved {
        data: file::seal(&key, header, document)?,
        state: state(document, &key),
        key,
    })
}

fn synced(data: Option<Vec<u8>>, key: Key, document: Document, adopt: bool) -> Synced {
    Synced {
        data,
        state: state(&document, &key),
        settings: adopt.then_some(document.settings),
        key,
    }
}

fn state(document: &Document, key: &Key) -> SyncState {
    let change_id = document.changes.last().expect("checked on unlock");
    SyncState {
        file_id: document.file_id.clone(),
        revision: document.revision,
        change_id: change_id.clone(),
        key_id: key_id(key),
    }
}

fn key_id(key: &Key) -> String {
    file::key_id(&file::key_proof(key))
}

fn next(revision: u64) -> Result<u64> {
    revision.checked_add(1).ok_or(SettingsFileError::Damaged)
}

fn random_id() -> String {
    file::hex(&crypto::random::<16>())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSPHRASE: &str = "correct horse battery staple";

    fn local(bypass_domain: &str) -> LocalSettings {
        let settings = serde_json::json!({
            "proxies": [], "selected_proxy_id": null, "bypass_domains": [bypass_domain],
            "bypass_cn": false, "bypass_jp": false, "rules": [], "localhost_cidr": "10.7.0.0/24",
            "port_forwards": [], "tailscale": { "enabled": false, "proxy_id": null, "auth_key": null },
        });
        LocalSettings {
            settings: serde_json::from_value(settings).unwrap(),
            unreadable_passwords: Vec::new(),
            auth_key_unreadable: false,
        }
    }

    #[test]
    fn settings_planted_under_a_replaced_key_do_not_cross_to_the_new_one() {
        let genuine = local("genuine");
        let old = create(PASSPHRASE, &genuine).unwrap();
        let old_key = Credential::FileKey(old.key.to_vec());
        let new = rekey(&old.data, &old_key, Some(&old.state), PASSPHRASE, &genuine).unwrap();
        let new_data = new.data.unwrap();

        let planted = local("planted");
        let Unlocked {
            key,
            header,
            mut document,
        } = file::unlock(&old.data, &old_key).unwrap();
        document.settings = planted.settings.clone();
        document.changes.push(new.state.change_id.clone());
        let forged = file::seal(&key, &header, &document).unwrap();

        let victim = sync(&forged, &old_key, Some(&old.state), &genuine).unwrap();
        assert!(victim.settings == Some(planted.settings.clone()));
        assert_eq!(victim.state.change_id, new.state.change_id);

        let passphrase = Credential::Passphrase(PASSPHRASE.into());
        let crossed = sync(&new_data, &passphrase, Some(&victim.state), &planted).unwrap();
        assert!(crossed.data.is_none());
        assert!(crossed.settings == Some(genuine.settings));
        let enrolled = add_passkey(&new_data, &passphrase, &victim.state, b"id", &[7; 32]);
        assert_eq!(enrolled.err(), Some(SettingsFileError::SyncRequired));
    }

    #[test]
    fn a_payload_without_a_change_is_refused() {
        let file = create(PASSPHRASE, &local("genuine")).unwrap();
        let credential = Credential::FileKey(file.key.to_vec());
        let Unlocked {
            key,
            header,
            mut document,
        } = file::unlock(&file.data, &credential).unwrap();
        document.changes.clear();
        let forged = file::seal(&key, &header, &document).unwrap();

        let result = sync(&forged, &credential, None, &local("genuine"));
        assert_eq!(result.err(), Some(SettingsFileError::Damaged));
    }
}
