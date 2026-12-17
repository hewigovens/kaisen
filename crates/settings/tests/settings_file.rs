use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use kaisen_proxy::ProxyProtocol;
use kaisen_settings::{
    add_passkey, create, passkey_ids, rekey, sync, Credential, LocalSettings, PortForward,
    RuleActionKind, RuleKind, Saved, SettingsFileError, SyncState, SyncedProxy, SyncedRule,
    SyncedSettings, SyncedTailscale, MAX_FILE_BYTES, MAX_PASSKEYS, PASSKEY_PRF_INPUT,
};

const PASSPHRASE: &str = "correct horse battery staple";
const PASSKEY_ID: &[u8] = b"passkey-1";
const PRF_OUTPUT: [u8; 32] = *b"0123456789abcdef0123456789abcdef";
const PROXY_ID: &str = "6f1d2c1e-8a3b-4f0e-9d57-0c2b7a1e4f11";

fn settings() -> SyncedSettings {
    SyncedSettings {
        proxies: vec![SyncedProxy {
            id: PROXY_ID.into(),
            name: "東京".into(),
            host: "proxy.example.com".into(),
            port: 443,
            protocol: ProxyProtocol::Auto,
            sni: String::new(),
            username: "user".into(),
            password: "proxy-password".into(),
            dialer_proxy_id: None,
            doh_url: "https://dns.example.com/dns-query".into(),
        }],
        selected_proxy_id: Some(PROXY_ID.into()),
        bypass_domains: vec!["local".into()],
        bypass_cn: true,
        bypass_jp: false,
        rules: vec![SyncedRule {
            id: "0b9c9d0a-52f7-4a53-8f0e-5f0d8f0c7a22".into(),
            kind: RuleKind::GeoIp,
            value: "CN".into(),
            action: RuleActionKind::Direct,
            target_proxy_id: None,
        }],
        localhost_cidr: "10.7.0.0/24".into(),
        port_forwards: vec![PortForward {
            virtual_port: 80,
            local_port: 8080,
        }],
        tailscale: SyncedTailscale {
            enabled: true,
            proxy_id: None,
            auth_key: Some("shared-auth-key".into()),
        },
    }
}

fn edited(change: impl FnOnce(&mut SyncedSettings)) -> SyncedSettings {
    let mut settings = settings();
    change(&mut settings);
    settings
}

fn local(settings: SyncedSettings) -> LocalSettings {
    LocalSettings {
        settings,
        unreadable_passwords: Vec::new(),
        auth_key_unreadable: false,
    }
}

fn passphrase(text: &str) -> Credential {
    Credential::Passphrase(text.into())
}

fn passkey(credential_id: &[u8], prf_output: &[u8]) -> Credential {
    Credential::Passkey {
        credential_id: credential_id.into(),
        prf_output: prf_output.into(),
    }
}

fn file_key(saved: &Saved) -> Credential {
    Credential::FileKey(saved.key.to_vec())
}

fn new_file() -> Saved {
    create(PASSPHRASE, &local(settings())).unwrap()
}

fn with_passkey(file: &Saved) -> Saved {
    add_passkey(
        &file.data,
        &file_key(file),
        &file.state,
        PASSKEY_ID,
        &PRF_OUTPUT,
    )
    .unwrap()
}

/// The settings a device that has never synced ends up with.
fn join(data: &[u8], credential: &Credential) -> SyncedSettings {
    let synced = sync(data, credential, None, &local(settings())).unwrap();
    assert!(synced.data.is_none());
    synced.settings.unwrap_or_else(settings)
}

fn error<T>(result: Result<T, SettingsFileError>) -> SettingsFileError {
    result.err().expect("should have been refused")
}

fn lines(data: &[u8]) -> Vec<&str> {
    std::str::from_utf8(data).unwrap().lines().collect()
}

#[test]
fn every_method_unlocks_the_same_settings() {
    let file = with_passkey(&new_file());

    for credential in [
        passphrase(PASSPHRASE),
        passkey(PASSKEY_ID, &PRF_OUTPUT),
        file_key(&file),
    ] {
        assert!(join(&file.data, &credential) == settings());
    }
}

#[test]
fn an_edit_reaches_every_device() {
    let file = new_file();
    let newer = edited(|settings| settings.bypass_jp = true);

    let written = sync(
        &file.data,
        &file_key(&file),
        Some(&file.state),
        &local(newer.clone()),
    )
    .unwrap();
    let data = written.data.expect("the edit is written");
    assert!(written.settings.is_none());
    assert_eq!(written.state.revision, file.state.revision + 1);

    let behind = sync(
        &data,
        &file_key(&file),
        Some(&file.state),
        &local(settings()),
    )
    .unwrap();
    assert!(behind.data.is_none());
    assert!(behind.settings.as_ref() == Some(&newer));
    assert_eq!(behind.state, written.state);

    let settled = sync(&data, &file_key(&file), Some(&behind.state), &local(newer)).unwrap();
    assert!(settled.data.is_none() && settled.settings.is_none());
}

/// Otherwise a device that was offline would put back what another device changed or withdrew.
#[test]
fn a_device_that_missed_a_change_takes_it_instead_of_writing_over_it() {
    let file = new_file();
    let changed = local(edited(|settings| {
        settings.proxies[0].password = "new-password".into();
        settings.tailscale.auth_key = None;
    }));
    let current = sync(&file.data, &file_key(&file), Some(&file.state), &changed).unwrap();
    let offline_edit = local(edited(|settings| {
        settings.bypass_domains.push("lan".into())
    }));

    let synced = sync(
        current.data.as_ref().unwrap(),
        &file_key(&file),
        Some(&file.state),
        &offline_edit,
    )
    .unwrap();

    assert!(synced.data.is_none());
    assert!(synced.settings.as_ref() == Some(&changed.settings));
}

#[test]
fn two_writes_at_the_same_moment_are_left_for_the_user_to_settle() {
    let file = new_file();
    let mine = local(edited(|settings| settings.bypass_jp = true));
    let theirs = local(edited(|settings| settings.bypass_cn = false));
    let my_write = sync(&file.data, &file_key(&file), Some(&file.state), &mine).unwrap();
    let their_write = sync(&file.data, &file_key(&file), Some(&file.state), &theirs).unwrap();
    let in_storage = their_write.data.unwrap();

    assert_eq!(
        error(sync(
            &in_storage,
            &file_key(&file),
            Some(&my_write.state),
            &mine
        )),
        SettingsFileError::Diverged
    );
    let joined = sync(&in_storage, &file_key(&file), None, &mine).unwrap();
    assert!(joined.data.is_none());
    assert!(joined.settings == Some(theirs.settings));
}

#[test]
fn a_joining_device_takes_the_file() {
    let file = new_file();
    let different = edited(|settings| settings.proxies[0].name = "mine".into());

    let synced = sync(&file.data, &passphrase(PASSPHRASE), None, &local(different)).unwrap();

    assert!(synced.data.is_none());
    assert!(synced.settings == Some(settings()));
}

#[test]
fn a_device_that_fell_behind_keeps_a_passkey_added_meanwhile() {
    let file = new_file();
    let current = with_passkey(&file);
    let newer = edited(|settings| settings.bypass_jp = true);

    let behind = sync(
        &current.data,
        &file_key(&file),
        Some(&file.state),
        &local(newer.clone()),
    )
    .unwrap();

    assert!(join(&behind.data.unwrap(), &passkey(PASSKEY_ID, &PRF_OUTPUT)) == newer);
}

#[test]
fn an_unreadable_password_is_kept_from_the_file() {
    let file = new_file();
    let mut device = local(edited(|settings| {
        settings.proxies[0].password.clear();
        settings.bypass_jp = true;
    }));
    device.unreadable_passwords = vec![PROXY_ID.to_uppercase()];

    let synced = sync(&file.data, &file_key(&file), Some(&file.state), &device).unwrap();

    let expected = edited(|settings| settings.bypass_jp = true);
    assert!(synced.settings.as_ref() == Some(&expected));
    assert!(join(&synced.data.unwrap(), &passphrase(PASSPHRASE)) == expected);
}

#[test]
fn an_unreadable_password_does_not_follow_a_profile_to_another_server() {
    let file = new_file();
    let mut device = local(edited(|settings| {
        settings.proxies[0].password.clear();
        settings.proxies[0].host = "other.example.com".into();
    }));
    device.unreadable_passwords = vec![PROXY_ID.into()];

    assert_eq!(
        error(sync(
            &file.data,
            &file_key(&file),
            Some(&file.state),
            &device
        )),
        SettingsFileError::SecretUnavailable
    );
    assert_eq!(
        error(create(PASSPHRASE, &device)),
        SettingsFileError::SecretUnavailable
    );
}

#[test]
fn an_unreadable_secret_does_not_stop_a_device_from_taking_the_file() {
    let file = new_file();
    let changed = local(edited(|settings| {
        settings.proxies.clear();
        settings.selected_proxy_id = None;
        settings.tailscale.auth_key = None;
    }));
    let current = sync(&file.data, &file_key(&file), Some(&file.state), &changed).unwrap();
    let mut device = local(edited(|settings| settings.tailscale.auth_key = None));
    device.unreadable_passwords = vec![PROXY_ID.into()];
    device.auth_key_unreadable = true;

    let synced = sync(
        current.data.as_ref().unwrap(),
        &file_key(&file),
        Some(&file.state),
        &device,
    )
    .unwrap();

    assert!(synced.data.is_none());
    assert!(synced.settings == Some(changed.settings));
}

#[test]
fn an_unreadable_secret_is_restored_without_any_edit() {
    let file = new_file();
    let mut device = local(settings());
    device.settings.tailscale.auth_key = None;
    device.auth_key_unreadable = true;

    let synced = sync(&file.data, &file_key(&file), Some(&file.state), &device).unwrap();

    assert!(synced.data.is_none());
    assert!(synced.settings == Some(settings()));
}

#[test]
fn the_tailscale_key_leaves_the_file_only_when_sharing_is_turned_off() {
    let file = new_file();
    let mut unreadable = local(edited(|settings| {
        settings.tailscale.auth_key = None;
        settings.bypass_jp = true;
    }));
    unreadable.auth_key_unreadable = true;
    let kept = sync(&file.data, &file_key(&file), Some(&file.state), &unreadable).unwrap();
    let kept = join(&kept.data.unwrap(), &passphrase(PASSPHRASE));
    assert_eq!(kept.tailscale.auth_key.as_deref(), Some("shared-auth-key"));

    let unshared = local(edited(|settings| settings.tailscale.auth_key = None));
    let removed = sync(&file.data, &file_key(&file), Some(&file.state), &unshared).unwrap();
    let removed = join(&removed.data.unwrap(), &passphrase(PASSPHRASE));
    assert_eq!(removed.tailscale.auth_key, None);
}

#[test]
fn an_older_copy_is_refused() {
    let file = new_file();
    let newer = local(edited(|settings| settings.bypass_jp = true));
    let current = sync(&file.data, &file_key(&file), Some(&file.state), &newer).unwrap();

    assert_eq!(
        error(sync(
            &file.data,
            &file_key(&file),
            Some(&current.state),
            &newer
        )),
        SettingsFileError::Outdated
    );
}

#[test]
fn a_new_key_locks_out_the_old_one_however_far_the_old_file_went() {
    let old = with_passkey(&new_file());
    let device = local(settings());
    let new = rekey(
        &old.data,
        &file_key(&old),
        Some(&old.state),
        PASSPHRASE,
        &device,
    )
    .unwrap();
    let new_data = new.data.as_ref().unwrap();

    assert_eq!(new.state.file_id, old.state.file_id);
    assert!(passkey_ids(new_data).unwrap().is_empty());
    assert_eq!(
        error(sync(new_data, &file_key(&old), Some(&old.state), &device)),
        SettingsFileError::WrongCredential
    );

    // A device that never saw the new key keeps writing the old file, past the new revision.
    let edit = local(edited(|settings| settings.bypass_jp = true));
    let mut stale = sync(&old.data, &file_key(&old), Some(&old.state), &edit).unwrap();
    stale = sync(
        stale.data.as_ref().unwrap(),
        &file_key(&old),
        Some(&stale.state),
        &device,
    )
    .unwrap();
    assert!(stale.state.revision > new.state.revision);

    // The passphrase did not change, so it still opens that file.
    assert_eq!(
        error(sync(
            stale.data.as_ref().unwrap(),
            &passphrase(PASSPHRASE),
            Some(&new.state),
            &device
        )),
        SettingsFileError::UnrecognizedKey
    );
}

#[test]
fn a_competing_new_key_is_not_taken_for_the_trusted_one() {
    let old = new_file();
    let device = local(settings());
    let mine = rekey(
        &old.data,
        &file_key(&old),
        Some(&old.state),
        PASSPHRASE,
        &device,
    )
    .unwrap();
    let theirs = rekey(
        &old.data,
        &file_key(&old),
        Some(&old.state),
        PASSPHRASE,
        &device,
    )
    .unwrap();
    let theirs = Saved {
        data: theirs.data.unwrap(),
        key: theirs.key,
        state: theirs.state,
    };
    let theirs = with_passkey(&theirs);
    assert!(theirs.state.revision > mine.state.revision);

    assert_eq!(
        error(sync(
            &theirs.data,
            &passphrase(PASSPHRASE),
            Some(&mine.state),
            &device
        )),
        SettingsFileError::UnrecognizedKey
    );
}

/// Storage can show one device an old copy, let it keep writing, and then offer the result to a
/// device that has seen more, as a newer file.
#[test]
fn a_file_built_on_an_old_copy_does_not_undo_what_a_device_has_seen() {
    let file = new_file();
    let withdrawn = local(edited(|settings| settings.tailscale.auth_key = None));
    let current = sync(&file.data, &file_key(&file), Some(&file.state), &withdrawn).unwrap();

    let mut stale = sync(
        &file.data,
        &file_key(&file),
        Some(&file.state),
        &local(edited(|s| s.bypass_jp = true)),
    )
    .unwrap();
    for bypass_cn in [false, true] {
        let edit = local(edited(|settings| settings.bypass_cn = bypass_cn));
        stale = sync(
            stale.data.as_ref().unwrap(),
            &file_key(&file),
            Some(&stale.state),
            &edit,
        )
        .unwrap();
    }
    assert!(stale.state.revision > current.state.revision);
    assert_eq!(
        error(sync(
            stale.data.as_ref().unwrap(),
            &file_key(&file),
            Some(&current.state),
            &withdrawn
        )),
        SettingsFileError::Diverged
    );

    let rekeyed = rekey(
        stale.data.as_ref().unwrap(),
        &file_key(&file),
        Some(&stale.state),
        PASSPHRASE,
        &local(settings()),
    )
    .unwrap();
    assert_eq!(
        error(sync(
            rekeyed.data.as_ref().unwrap(),
            &passphrase(PASSPHRASE),
            Some(&current.state),
            &withdrawn
        )),
        SettingsFileError::Diverged
    );
}

#[test]
fn after_a_new_key_every_device_takes_the_file_before_writing() {
    let file = new_file();
    let device = local(settings());
    let rekeyed = rekey(
        &file.data,
        &file_key(&file),
        Some(&file.state),
        PASSPHRASE,
        &device,
    )
    .unwrap();
    let unsynced_edit = local(edited(|settings| settings.bypass_jp = true));

    let synced = sync(
        rekeyed.data.as_ref().unwrap(),
        &passphrase(PASSPHRASE),
        Some(&file.state),
        &unsynced_edit,
    )
    .unwrap();

    assert!(synced.data.is_none());
    assert!(synced.settings == Some(settings()));
}

#[test]
fn a_device_catches_up_on_everything_it_missed() {
    let file = new_file();
    let device = local(settings());
    let edit = local(edited(|settings| settings.bypass_jp = true));
    let edited_file = sync(&file.data, &file_key(&file), Some(&file.state), &edit).unwrap();
    let edited_file = Saved {
        data: edited_file.data.unwrap(),
        key: edited_file.key,
        state: edited_file.state,
    };
    let with_passkey = with_passkey(&edited_file);
    let second = rekey(
        &with_passkey.data,
        &file_key(&with_passkey),
        Some(&with_passkey.state),
        PASSPHRASE,
        &edit,
    )
    .unwrap();
    let credential = Credential::FileKey(second.key.to_vec());
    let third = rekey(
        second.data.as_ref().unwrap(),
        &credential,
        Some(&second.state),
        PASSPHRASE,
        &edit,
    )
    .unwrap();

    let behind = sync(
        third.data.as_ref().unwrap(),
        &passphrase(PASSPHRASE),
        Some(&file.state),
        &device,
    )
    .unwrap();

    assert!(behind.data.is_none());
    assert!(behind.settings == Some(edit.settings));
    assert_eq!(behind.state, third.state);
    assert!(behind.key == third.key);
}

#[test]
fn a_device_too_far_behind_has_to_join_again() {
    let file = new_file();
    let mut current = sync(
        &file.data,
        &file_key(&file),
        Some(&file.state),
        &local(edited(|s| s.bypass_jp = true)),
    )
    .unwrap();
    let one_behind = current.state.clone();
    // One more change than a file keeps track of.
    for write in 0..511 {
        let edit = local(edited(|settings| settings.bypass_cn = write % 2 == 0));
        current = sync(
            current.data.as_ref().unwrap(),
            &file_key(&file),
            Some(&current.state),
            &edit,
        )
        .unwrap();
    }
    let data = current.data.as_ref().unwrap();

    assert_eq!(
        error(sync(
            data,
            &file_key(&file),
            Some(&file.state),
            &local(settings())
        )),
        SettingsFileError::Diverged
    );
    assert!(sync(
        data,
        &file_key(&file),
        Some(&one_behind),
        &local(settings())
    )
    .is_ok());
}

#[test]
fn changing_the_passphrase_keeps_what_other_devices_wrote() {
    let file = new_file();
    let newer = local(edited(|settings| settings.bypass_jp = true));
    let current = sync(&file.data, &file_key(&file), Some(&file.state), &newer).unwrap();

    let behind = local(settings());
    let rekeyed = rekey(
        current.data.as_ref().unwrap(),
        &file_key(&file),
        Some(&file.state),
        "a different passphrase",
        &behind,
    )
    .unwrap();

    assert!(rekeyed.settings.as_ref() == Some(&newer.settings));
    let reopened = sync(
        rekeyed.data.as_ref().unwrap(),
        &passphrase("a different passphrase"),
        Some(&current.state),
        &newer,
    )
    .unwrap();
    assert!(reopened.data.is_none());
    assert!(reopened.settings == Some(newer.settings));
    assert_eq!(reopened.state, rekeyed.state);
}

#[test]
fn a_passkey_is_added_only_by_a_device_holding_the_current_settings() {
    let file = new_file();
    let changed = local(edited(|settings| settings.tailscale.auth_key = None));
    let current = sync(&file.data, &file_key(&file), Some(&file.state), &changed).unwrap();

    // Otherwise the state returned would claim this device holds settings it never took, and
    // its next sync would write the withdrawn key back.
    assert_eq!(
        error(add_passkey(
            current.data.as_ref().unwrap(),
            &file_key(&file),
            &file.state,
            PASSKEY_ID,
            &PRF_OUTPUT
        )),
        SettingsFileError::SyncRequired
    );
}

#[test]
fn another_file_is_adopted_only_by_joining_it() {
    let mine = new_file();
    let other = new_file();
    let device = local(settings());

    assert_eq!(
        error(sync(
            &other.data,
            &passphrase(PASSPHRASE),
            Some(&mine.state),
            &device
        )),
        SettingsFileError::DifferentFile
    );
    let joined = sync(&other.data, &passphrase(PASSPHRASE), None, &device).unwrap();
    assert_eq!(joined.state, other.state);
}

#[test]
fn ids_are_stored_in_lowercase_whatever_the_device_wrote() {
    let mut apple = settings();
    apple.proxies[0].id = PROXY_ID.to_uppercase();
    apple.tailscale.proxy_id = Some(PROXY_ID.to_uppercase());

    let file = create(PASSPHRASE, &local(apple)).unwrap();

    let stored = join(&file.data, &file_key(&file));
    assert_eq!(stored.proxies[0].id, PROXY_ID);
    assert_eq!(stored.selected_proxy_id.as_deref(), Some(PROXY_ID));
    assert_eq!(stored.tailscale.proxy_id.as_deref(), Some(PROXY_ID));
}

#[test]
fn ambiguous_and_dangling_ids_are_refused() {
    let mut duplicate = settings();
    let mut twin = duplicate.proxies[0].clone();
    twin.id = PROXY_ID.to_uppercase();
    duplicate.proxies.push(twin);
    let mut malformed = settings();
    malformed.selected_proxy_id = Some("first".into());
    let mut dangling = settings();
    dangling.rules[0].target_proxy_id = Some("0b9c9d0a-52f7-4a53-8f0e-5f0d8f0c7a22".into());

    for settings in [duplicate, malformed, dangling] {
        assert_eq!(
            error(create(PASSPHRASE, &local(settings))),
            SettingsFileError::InvalidSettings
        );
    }
}

#[test]
fn passphrase_matches_across_unicode_compositions() {
    let file = create("caf\u{e9} au lait 123", &local(settings())).unwrap();

    assert!(join(&file.data, &passphrase("cafe\u{301} au lait 123")) == settings());
}

#[test]
fn wrong_credentials_are_refused() {
    let file = with_passkey(&new_file());

    for credential in [
        passphrase("correct horse battery stapler"),
        passkey(PASSKEY_ID, b"fedcba9876543210fedcba9876543210"),
        passkey(b"another passkey", &PRF_OUTPUT),
        Credential::FileKey(vec![1; 32]),
        Credential::FileKey(Vec::new()),
    ] {
        assert_eq!(
            error(sync(&file.data, &credential, None, &local(settings()))),
            SettingsFileError::WrongCredential
        );
    }
}

#[test]
fn weak_secrets_are_refused() {
    assert_eq!(
        error(create("too short", &local(settings()))),
        SettingsFileError::PassphraseTooShort
    );

    let file = new_file();
    let add = |id: &[u8], secret: &[u8]| {
        add_passkey(&file.data, &file_key(&file), &file.state, id, secret)
    };
    for (id, secret) in [
        (PASSKEY_ID, &[0; 32][..]),
        (PASSKEY_ID, &PASSKEY_PRF_INPUT[..]),
        (PASSKEY_ID, &PRF_OUTPUT[..31]),
        (b"", &PRF_OUTPUT[..]),
    ] {
        assert_eq!(error(add(id, secret)), SettingsFileError::InvalidPasskey);
    }
}

#[test]
fn adding_a_passkey_again_replaces_its_slot() {
    let file = with_passkey(&new_file());
    let again = b"fedcba9876543210fedcba9876543210";

    let file = add_passkey(&file.data, &file_key(&file), &file.state, PASSKEY_ID, again).unwrap();

    assert_eq!(passkey_ids(&file.data).unwrap(), [PASSKEY_ID]);
    assert!(join(&file.data, &passkey(PASSKEY_ID, again)) == settings());
}

#[test]
fn the_number_of_passkeys_is_limited() {
    let mut file = new_file();
    for index in 0..MAX_PASSKEYS {
        let id = [index as u8];
        file = add_passkey(&file.data, &file_key(&file), &file.state, &id, &PRF_OUTPUT).unwrap();
    }

    assert_eq!(
        error(add_passkey(
            &file.data,
            &file_key(&file),
            &file.state,
            b"one more",
            &PRF_OUTPUT
        )),
        SettingsFileError::TooManyPasskeys
    );
}

#[test]
fn nothing_readable_is_stored_outside_the_encrypted_payload() {
    let file = with_passkey(&new_file());
    let lines = lines(&file.data);

    let header = String::from_utf8(BASE64.decode(lines[1]).unwrap()).unwrap();
    let header: serde_json::Value = serde_json::from_str(&header).unwrap();
    let mut fields: Vec<&String> = header.as_object().unwrap().keys().collect();
    fields.extend(header["passphrase"].as_object().unwrap().keys());
    fields.extend(header["passkeys"][0].as_object().unwrap().keys());
    fields.sort();
    assert_eq!(
        fields,
        [
            "credential_id",
            "passkeys",
            "passphrase",
            "salt",
            "salt",
            "wrapped_key",
            "wrapped_key"
        ]
    );

    let payload = BASE64.decode(lines[2]).unwrap();
    assert!(payload.len() > serde_json::to_vec(&settings()).unwrap().len());
    for secret in ["proxy-password", "shared-auth-key", "example.com"] {
        assert!(!payload
            .windows(secret.len())
            .any(|window| window == secret.as_bytes()));
    }
}

#[test]
fn altered_files_are_refused() {
    let before = new_file();
    let after = with_passkey(&before);
    let (before_lines, after_lines) = (lines(&before.data), lines(&after.data));

    let older_header = format!(
        "{}\n{}\n{}\n",
        after_lines[0], before_lines[1], after_lines[2]
    );
    let truncated = &after.data[..after.data.len() - 40];
    let mut flipped = BASE64.decode(after_lines[2]).unwrap();
    *flipped.last_mut().unwrap() ^= 1;
    let flipped = format!(
        "{}\n{}\n{}\n",
        after_lines[0],
        after_lines[1],
        BASE64.encode(flipped)
    );

    for data in [older_header.as_bytes(), truncated, flipped.as_bytes()] {
        assert_eq!(
            error(sync(
                data,
                &passphrase(PASSPHRASE),
                None,
                &local(settings())
            )),
            SettingsFileError::Damaged
        );
        assert!(sync(data, &file_key(&after), None, &local(settings())).is_err());
    }
}

#[test]
fn malformed_headers_are_refused_before_unlocking() {
    let file = with_passkey(&new_file());
    let lines = lines(&file.data);
    let header: serde_json::Value =
        serde_json::from_slice(&BASE64.decode(lines[1]).unwrap()).unwrap();
    let with_header = |header: &serde_json::Value| {
        let header = BASE64.encode(serde_json::to_vec(header).unwrap());
        format!("{}\n{header}\n{}\n", lines[0], lines[2]).into_bytes()
    };

    let mut duplicate_passkey = header.clone();
    let slot = duplicate_passkey["passkeys"][0].clone();
    duplicate_passkey["passkeys"]
        .as_array_mut()
        .unwrap()
        .push(slot);
    let mut short_salt = header.clone();
    short_salt["passphrase"]["salt"] = BASE64.encode([0; 16]).into();
    let mut unknown_field = header.clone();
    unknown_field["hint"] = "staple".into();
    let oversized = format!(
        "{}\n{}\n{}\n",
        lines[0],
        lines[1],
        "A".repeat(MAX_FILE_BYTES)
    );

    for data in [
        with_header(&duplicate_passkey),
        with_header(&short_salt),
        with_header(&unknown_field),
        oversized.into_bytes(),
    ] {
        assert_eq!(error(passkey_ids(&data)), SettingsFileError::Damaged);
    }
}

#[test]
fn foreign_and_newer_files_are_told_apart() {
    for (data, expected) in [
        ("", SettingsFileError::NotSettingsFile),
        ("{\"settings\":1}", SettingsFileError::NotSettingsFile),
        (
            "kaisen-settings/2\na\nb\n",
            SettingsFileError::UnsupportedVersion,
        ),
        ("kaisen-settings/1\n", SettingsFileError::Damaged),
    ] {
        assert_eq!(error(passkey_ids(data.as_bytes())), expected);
    }
}

#[test]
fn settings_from_a_newer_build_are_refused_rather_than_trimmed() {
    let mut json = serde_json::to_value(settings()).unwrap();
    assert!(serde_json::from_value::<SyncedSettings>(json.clone()).is_ok());

    json["proxies"][0]["obfuscation"] = true.into();

    assert!(serde_json::from_value::<SyncedSettings>(json).is_err());
}

/// The version 1 compatibility fixture. Once a build that writes files has shipped, a failure
/// here means existing files no longer open: add a format version instead of updating it.
#[test]
fn version_1_files_still_open() {
    let data = include_bytes!("data/v1.kaisen");

    for credential in [passphrase(PASSPHRASE), passkey(PASSKEY_ID, &PRF_OUTPUT)] {
        assert!(join(data, &credential) == settings());
    }
    let state = SyncState {
        file_id: "00000000000000000000000000000000".into(),
        revision: 2,
        change_id: "00000000000000000000000000000000".into(),
        key_id: "00000000000000000000000000000000".into(),
    };
    assert_eq!(
        error(sync(
            data,
            &passphrase(PASSPHRASE),
            Some(&state),
            &local(settings())
        )),
        SettingsFileError::DifferentFile
    );
}
