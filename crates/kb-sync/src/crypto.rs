use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD as BASE64_URL_NO_PAD},
};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use rand::RngCore;
use secrecy::{ExposeSecret, SecretBox};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::constants::AGENT_TOKEN_PREFIX;
use crate::error::SyncError;

/// Nonce length in bytes for XChaCha20-Poly1305.
pub const XCHACHA_NONCE_LEN: usize = 24;
/// Authentication tag length in bytes for Poly1305.
pub const POLY1305_TAG_LEN: usize = 16;

/// Envelope encryption helper holding the service master key (KEK) in a zeroizing `SecretBox`.
pub struct VaultCrypto {
    master_key: SecretBox<[u8; 32]>,
}

impl VaultCrypto {
    /// Construct from a base64-encoded 32-byte master key (optionally prefixed with `base64:`).
    pub fn from_master_key_b64(b64: &str) -> Result<Self, SyncError> {
        let master_key = parse_master_key_b64(b64)?;
        Ok(Self { master_key })
    }

    /// Construct directly from an already-parsed 32-byte master key.
    #[must_use]
    pub fn from_master_key(master_key: SecretBox<[u8; 32]>) -> Self {
        Self { master_key }
    }

    /// Generate a fresh 32-byte vault DEK and wrap it with the master key bound to `vault_id`.
    pub fn generate_wrapped_dek(&self, vault_id: i64) -> Result<(SecretBox<[u8; 32]>, Vec<u8>), SyncError> {
        generate_wrapped_dek(&self.master_key, vault_id)
    }

    /// Unwrap a stored vault DEK using the master key and verifying `vault_id` AAD binding.
    pub fn unwrap_dek(&self, vault_id: i64, wrapped_dek: &[u8]) -> Result<SecretBox<[u8; 32]>, SyncError> {
        unwrap_dek(&self.master_key, vault_id, wrapped_dek)
    }
}

/// Decode a 32-byte master key from standard base64 (accepts an optional `base64:` prefix).
pub fn parse_master_key_b64(b64: &str) -> Result<SecretBox<[u8; 32]>, SyncError> {
    let trimmed = b64.trim();
    let encoded = trimmed.strip_prefix("base64:").unwrap_or(trimmed);
    let mut decoded = BASE64_STANDARD
        .decode(encoded)
        .map_err(|err| SyncError::InvalidMasterKey(format!("base64 decode failed: {err}")))?;

    if decoded.len() != 32 {
        let len = decoded.len();
        decoded.zeroize();
        return Err(SyncError::InvalidMasterKey(format!("expected 32 bytes, got {len}")));
    }

    let mut key = [0u8; 32];
    key.copy_from_slice(&decoded);
    decoded.zeroize();

    Ok(SecretBox::new(Box::new(key)))
}

/// Generate a random 32-byte Data Encryption Key (DEK) and wrap it using `master_key`
/// with XChaCha20-Poly1305 and AAD bound to `vault_id`.
///
/// Returns `(dek, wrapped_bytes)` where `wrapped_bytes` is `nonce (24B) || ciphertext+tag`.
pub fn generate_wrapped_dek(
    master_key: &SecretBox<[u8; 32]>,
    vault_id: i64,
) -> Result<(SecretBox<[u8; 32]>, Vec<u8>), SyncError> {
    let mut dek_raw = [0u8; 32];
    rand::rng().fill_bytes(&mut dek_raw);
    let dek = SecretBox::new(Box::new(dek_raw));
    dek_raw.zeroize();

    let aad = dek_aad(vault_id);
    let wrapped = encrypt_raw(master_key.expose_secret(), aad.as_bytes(), dek.expose_secret())?;

    Ok((dek, wrapped))
}

/// Unwrap a previously wrapped vault DEK, authenticating the `vault_id` AAD binding.
pub fn unwrap_dek(
    master_key: &SecretBox<[u8; 32]>,
    vault_id: i64,
    wrapped: &[u8],
) -> Result<SecretBox<[u8; 32]>, SyncError> {
    let aad = dek_aad(vault_id);
    let mut plain = decrypt_raw(master_key.expose_secret(), aad.as_bytes(), wrapped)?;

    if plain.len() != 32 {
        plain.zeroize();
        return Err(SyncError::Crypto("unwrapped DEK has invalid length".into()));
    }

    let mut key = [0u8; 32];
    key.copy_from_slice(&plain);
    plain.zeroize();

    Ok(SecretBox::new(Box::new(key)))
}

/// Encrypt a vault attachment blob with XChaCha20-Poly1305 using the vault DEK and
/// AAD bound to `(vault_id, aad_context)`.
///
/// Output layout: `nonce (24 bytes) || ciphertext || poly1305 tag (16 bytes)`.
pub fn encrypt_blob(
    dek: &SecretBox<[u8; 32]>,
    vault_id: i64,
    aad_context: &str,
    plaintext: &[u8],
) -> Result<Vec<u8>, SyncError> {
    let aad = blob_aad(vault_id, aad_context);
    encrypt_raw(dek.expose_secret(), aad.as_bytes(), plaintext)
}

/// Decrypt a vault attachment blob with XChaCha20-Poly1305, failing on any ciphertext,
/// nonce, `vault_id`, or `aad_context` tampering.
pub fn decrypt_blob(
    dek: &SecretBox<[u8; 32]>,
    vault_id: i64,
    aad_context: &str,
    ciphertext: &[u8],
) -> Result<Vec<u8>, SyncError> {
    let aad = blob_aad(vault_id, aad_context);
    decrypt_raw(dek.expose_secret(), aad.as_bytes(), ciphertext)
}

/// Compute lowercase hex SHA-256 hash of a bearer token or authorization code for DB lookup.
#[must_use]
pub fn hash_token_sha256(raw_token: &str) -> String {
    let digest = Sha256::digest(raw_token.as_bytes());
    hex::encode(digest)
}

/// Compute lowercase hex SHA-256 hash of an intranet agent bearer token for DB lookup.
#[must_use]
pub fn hash_agent_token(raw_token: &str) -> String {
    hash_token_sha256(raw_token)
}

/// Generate a cryptographically random 256-bit prefixed token.
///
/// Returns `(raw_token, display_prefix, sha256_hash)` where `display_prefix` is truncated to
/// `display_prefix_len` characters and `sha256_hash` is lowercase hex SHA-256.
#[must_use]
pub fn generate_prefixed_token(prefix: &str, display_prefix_len: usize) -> (String, String, String) {
    let mut random_bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut random_bytes);
    let secret_hex = hex::encode(random_bytes);
    random_bytes.zeroize();

    let raw_token = format!("{prefix}{secret_hex}");
    let display_prefix = raw_token.chars().take(display_prefix_len).collect::<String>();
    let sha256_hash = hash_token_sha256(&raw_token);

    (raw_token, display_prefix, sha256_hash)
}

/// Generate a cryptographically random revocable agent bearer token.
///
/// Returns `(raw_token, token_prefix, sha256_hash)`.
#[must_use]
pub fn generate_agent_token() -> (String, String, String) {
    generate_prefixed_token(AGENT_TOKEN_PREFIX, 16)
}

/// Validate RFC 7636 PKCE `code_verifier` format (43..=128 unreserved ASCII characters).
#[must_use]
pub fn is_valid_pkce_code_verifier(code_verifier: &str) -> bool {
    let len = code_verifier.len();
    (43..=128).contains(&len)
        && code_verifier
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

/// Validate an RFC 7636 PKCE `S256` `code_challenge` (43-char base64url without padding).
#[must_use]
pub fn is_valid_pkce_s256_challenge(code_challenge: &str) -> bool {
    code_challenge.len() == 43
        && code_challenge
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// Compute the RFC 7636 `S256` challenge (`BASE64URL-ENCODE(SHA256(ASCII(code_verifier)))`).
#[must_use]
pub fn compute_pkce_s256_challenge(code_verifier: &str) -> String {
    let digest = Sha256::digest(code_verifier.as_bytes());
    BASE64_URL_NO_PAD.encode(digest)
}

/// Constant-time verification of an RFC 7636 PKCE `S256` `(code_verifier, code_challenge)` pair.
#[must_use]
pub fn verify_pkce_s256(code_verifier: &str, code_challenge: &str) -> bool {
    if !is_valid_pkce_code_verifier(code_verifier) || !is_valid_pkce_s256_challenge(code_challenge) {
        return false;
    }
    let expected = compute_pkce_s256_challenge(code_verifier);
    constant_time_eq(expected.as_bytes(), code_challenge.as_bytes())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Compute lowercase hex BLAKE3 digest of arbitrary bytes.
#[must_use]
pub fn hash_bytes_blake3(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

fn dek_aad(vault_id: i64) -> String {
    format!("kb-rag:dek:v1:vault:{vault_id}")
}

fn blob_aad(vault_id: i64, aad_context: &str) -> String {
    format!("kb-rag:blob:v1:vault:{vault_id}:{aad_context}")
}

fn encrypt_raw(key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, SyncError> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let mut nonce_bytes = [0u8; XCHACHA_NONCE_LEN];
    rand::rng().fill_bytes(&mut nonce_bytes);
    let nonce = XNonce::from(nonce_bytes);

    let ciphertext = cipher
        .encrypt(&nonce, Payload { msg: plaintext, aad })
        .map_err(|err| SyncError::Crypto(format!("AEAD encryption failed: {err}")))?;

    let mut out = Vec::with_capacity(XCHACHA_NONCE_LEN + ciphertext.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

fn decrypt_raw(key: &[u8; 32], aad: &[u8], blob: &[u8]) -> Result<Vec<u8>, SyncError> {
    if blob.len() < XCHACHA_NONCE_LEN + POLY1305_TAG_LEN {
        return Err(SyncError::Crypto(
            "ciphertext is too short to contain nonce and tag".into(),
        ));
    }

    let (nonce_slice, ct) = blob.split_at(XCHACHA_NONCE_LEN);
    let mut nonce_bytes = [0u8; XCHACHA_NONCE_LEN];
    nonce_bytes.copy_from_slice(nonce_slice);
    let cipher = XChaCha20Poly1305::new(key.into());
    let nonce = XNonce::from(nonce_bytes);

    cipher
        .decrypt(&nonce, Payload { msg: ct, aad })
        .map_err(|_| SyncError::Crypto("AEAD decryption or authentication failed".into()))
}
