use argon2::{Algorithm, Argon2, Block, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

pub(crate) const KEY_LEN: usize = 32;
pub(crate) const SALT_LEN: usize = 32;

const ARGON2_MEMORY_KIB: u32 = 64 * 1024;
const ARGON2_PASSES: u32 = 3;
const ARGON2_LANES: u32 = 1;

/// A file key, erased from memory when dropped.
pub type Key = Zeroizing<[u8; KEY_LEN]>;

pub(crate) fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).expect("system random generator");
    bytes
}

/// Keyboards differ in how they compose accents, so the same passphrase can arrive as different
/// bytes on another platform.
pub(crate) fn normalize_passphrase(passphrase: &str) -> Zeroizing<String> {
    Zeroizing::new(passphrase.nfc().collect())
}

/// Takes the output of [`normalize_passphrase`]. The cost is fixed by the file version rather than
/// read from the file, so a tampered file cannot ask for unbounded memory.
pub(crate) fn key_from_passphrase(passphrase: &str, salt: &[u8; SALT_LEN]) -> Key {
    let params = Params::new(
        ARGON2_MEMORY_KIB,
        ARGON2_PASSES,
        ARGON2_LANES,
        Some(KEY_LEN),
    )
    .expect("valid Argon2 parameters");
    let mut memory = Zeroizing::new(vec![Block::default(); params.block_count()]);
    let mut key = Key::default();
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into_with_memory(
            passphrase.as_bytes(),
            salt,
            key.as_mut(),
            memory.as_mut_slice(),
        )
        .expect("valid Argon2 input lengths");
    key
}

pub(crate) fn derive_key(secret: &[u8; KEY_LEN], salt: &[u8; SALT_LEN], purpose: &[u8]) -> Key {
    let mut key = Key::default();
    Hkdf::<Sha256>::new(Some(salt), secret)
        .expand(purpose, key.as_mut())
        .expect("HKDF output length");
    key
}

pub(crate) fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// The nonce is constant, so `key` must encrypt only one message: derive it from a fresh salt.
pub(crate) fn seal(key: &Key, aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let payload = Payload {
        msg: plaintext,
        aad,
    };
    cipher(key)
        .encrypt(&Nonce::default(), payload)
        .expect("plaintext within the cipher's limit")
}

pub(crate) fn open(key: &Key, aad: &[u8], sealed: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let payload = Payload { msg: sealed, aad };
    cipher(key)
        .decrypt(&Nonce::default(), payload)
        .ok()
        .map(Zeroizing::new)
}

fn cipher(key: &Key) -> ChaCha20Poly1305 {
    ChaCha20Poly1305::new(key.as_slice().into())
}
