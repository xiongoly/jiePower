//! Transparent Windows DPAPI secret protection for local JSON stores.
//!
//! Encrypts sensitive fields (proxy passwords, entry proxy passwords, account passwords,
//! 2FA secrets, Open API tokens) at rest using the current Windows user's DPAPI key
//! (`CryptProtectData` / `CryptUnprotectData`), prefixed with `dpapi:`.
//!
//! 100% backward-compatible: existing plaintext fields are read seamlessly and
//! transparently upgraded to DPAPI ciphertext on the next save.

use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

const DPAPI_PREFIX: &str = "dpapi:";
const ENC2_PREFIX: &str = "enc2:";
const ENC2_AAD: &[u8] = b"jiepower-secret-v2";

fn dek_cache() -> &'static Mutex<HashMap<PathBuf, [u8; 32]>> {
    static CACHE: OnceLock<Mutex<HashMap<PathBuf, [u8; 32]>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn dek_init_lock() -> &'static Mutex<()> {
    static INIT: OnceLock<Mutex<()>> = OnceLock::new();
    INIT.get_or_init(|| Mutex::new(()))
}

/// Load or create a per-data-dir 32-byte ChaCha20-Poly1305 master DEK wrapped ONCE with Windows DPAPI.
/// Eliminates O(N) DPAPI RPCs to lsass.exe when reading/writing hundreds or thousands of environments.
/// Fail-closed: if `vault.key` already exists on disk and cannot be decrypted, never overwrite it.
pub fn master_key_for_dir(data_dir: &Path) -> Option<[u8; 32]> {
    let key_path = data_dir.join("vault.key");
    if let Ok(cache) = dek_cache().lock() {
        if let Some(k) = cache.get(&key_path) {
            return Some(*k);
        }
    }
    let _init_guard = dek_init_lock().lock().ok()?;
    if let Ok(cache) = dek_cache().lock() {
        if let Some(k) = cache.get(&key_path) {
            return Some(*k);
        }
    }
    let _ = fs::create_dir_all(data_dir);
    if key_path.exists() {
        let raw = fs::read_to_string(&key_path).ok()?;
        let trimmed = raw.trim();
        let plain_b64 = unprotect_secret(trimmed);
        if plain_b64.starts_with(DPAPI_PREFIX) {
            // DPAPI decryption failed (e.g. transient error or different Windows user):
            // NEVER overwrite an existing vault.key or existing enc2: secrets become permanently lost.
            return None;
        }
        let mut bytes = b64_decode(&plain_b64)?;
        if bytes.len() != 32 {
            crate::vault_crypto::zeroize_bytes(&mut bytes);
            return None;
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&bytes);
        crate::vault_crypto::zeroize_bytes(&mut bytes);
        if let Ok(mut cache) = dek_cache().lock() {
            cache.insert(key_path, key);
        }
        return Some(key);
    }

    // Generate a fresh 256-bit OS CSPRNG DEK
    let mut key = [0u8; 32];
    if crate::vault_crypto::fill_random_bytes(&mut key).is_err() {
        return None;
    }
    let b64_key = b64_encode(&key);
    let wrapped = protect_secret(&b64_key);
    #[cfg(target_os = "windows")]
    if !wrapped.starts_with(DPAPI_PREFIX) {
        // Fail closed on Windows: never persist an unencrypted master key to vault.key
        crate::vault_crypto::zeroize_bytes(&mut key);
        return None;
    }
    let tmp = key_path.with_extension(format!("{}.tmp", uuid::Uuid::new_v4().simple()));
    if fs::write(&tmp, wrapped.as_bytes()).is_ok() {
        let _ = fs::rename(&tmp, &key_path);
    }
    if let Ok(mut cache) = dek_cache().lock() {
        cache.insert(key_path, key);
    }
    Some(key)
}

const B64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(B64_TABLE[((triple >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 {
            B64_TABLE[((triple >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            B64_TABLE[(triple & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn b64_decode(input: &str) -> Option<Vec<u8>> {
    let bytes: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if bytes.len() % 4 != 0 {
        return None;
    }
    let val = |b: u8| -> Option<u32> {
        match b {
            b'A'..=b'Z' => Some((b - b'A') as u32),
            b'a'..=b'z' => Some((b - b'a' + 26) as u32),
            b'0'..=b'9' => Some((b - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in bytes.chunks_exact(4) {
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        out.push(((a << 2) | (b >> 4)) as u8);
        if chunk[2] != b'=' {
            let c = val(chunk[2])?;
            out.push((((b & 0x0F) << 4) | (c >> 2)) as u8);
            if chunk[3] != b'=' {
                let d = val(chunk[3])?;
                out.push((((c & 0x03) << 6) | d) as u8);
            }
        }
    }
    Some(out)
}

#[cfg(target_os = "windows")]
mod win_dpapi {
    use std::ffi::c_void;
    use std::ptr;

    #[repr(C)]
    struct DataBlob {
        cb_data: u32,
        pb_data: *mut u8,
    }

    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;

    #[link(name = "crypt32")]
    extern "system" {
        fn CryptProtectData(
            p_data_in: *const DataBlob,
            sz_data_descr: *const u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut c_void,
            p_prompt_struct: *const c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;

        fn CryptUnprotectData(
            p_data_in: *const DataBlob,
            ppsz_data_descr: *mut *mut u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut c_void,
            p_prompt_struct: *const c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    }

    pub fn encrypt(plain: &[u8]) -> Option<Vec<u8>> {
        let mut input = plain.to_vec();
        let in_blob = DataBlob {
            cb_data: input.len() as u32,
            pb_data: input.as_mut_ptr(),
        };
        let mut out_blob = DataBlob {
            cb_data: 0,
            pb_data: ptr::null_mut(),
        };
        let ok = unsafe {
            CryptProtectData(
                &in_blob,
                ptr::null(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        crate::vault_crypto::zeroize_bytes(&mut input);
        if ok == 0 || out_blob.pb_data.is_null() {
            return None;
        }
        let result = unsafe {
            std::slice::from_raw_parts(out_blob.pb_data, out_blob.cb_data as usize).to_vec()
        };
        unsafe {
            LocalFree(out_blob.pb_data as *mut c_void);
        }
        Some(result)
    }

    pub fn decrypt(cipher: &[u8]) -> Option<Vec<u8>> {
        let mut input = cipher.to_vec();
        let in_blob = DataBlob {
            cb_data: input.len() as u32,
            pb_data: input.as_mut_ptr(),
        };
        let mut out_blob = DataBlob {
            cb_data: 0,
            pb_data: ptr::null_mut(),
        };
        let ok = unsafe {
            CryptUnprotectData(
                &in_blob,
                ptr::null_mut(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        if ok == 0 || out_blob.pb_data.is_null() {
            return None;
        }
        let result = unsafe {
            let slice = std::slice::from_raw_parts_mut(out_blob.pb_data, out_blob.cb_data as usize);
            let out = slice.to_vec();
            crate::vault_crypto::zeroize_bytes(slice);
            out
        };
        unsafe {
            LocalFree(out_blob.pb_data as *mut c_void);
        }
        Some(result)
    }
}

pub fn protect_secret(plain: &str) -> String {
    if plain.is_empty() || plain.starts_with(DPAPI_PREFIX) || plain.starts_with(ENC2_PREFIX) {
        return plain.to_string();
    }
    #[cfg(target_os = "windows")]
    {
        if let Some(cipher) = win_dpapi::encrypt(plain.as_bytes()) {
            return format!("{DPAPI_PREFIX}{}", b64_encode(&cipher));
        }
    }
    plain.to_string()
}

pub fn protect_secret_fast(plain: &str, dek: Option<&[u8; 32]>) -> String {
    if plain.is_empty() || plain.starts_with(ENC2_PREFIX) {
        return plain.to_string();
    }
    // Re-wrap legacy dpapi: strings into fast enc2: when DEK is available
    let effective_plain = if plain.starts_with(DPAPI_PREFIX) {
        unprotect_secret(plain)
    } else {
        plain.to_string()
    };
    if let Some(key) = dek {
        let mut nonce = [0u8; 12];
        if crate::vault_crypto::fill_random_bytes(&mut nonce).is_err() {
            let u = uuid::Uuid::new_v4();
            nonce.copy_from_slice(&u.as_bytes()[..12]);
        }
        let (ct, tag) = crate::vault_crypto::aead_encrypt(key, &nonce, ENC2_AAD, effective_plain.as_bytes());
        let mut payload = Vec::with_capacity(12 + ct.len() + 16);
        payload.extend_from_slice(&nonce);
        payload.extend_from_slice(&ct);
        payload.extend_from_slice(&tag);
        return format!("{ENC2_PREFIX}{}", b64_encode(&payload));
    }
    protect_secret(&effective_plain)
}

pub fn unprotect_secret(stored: &str) -> String {
    let Some(rest) = stored.strip_prefix(DPAPI_PREFIX) else {
        return stored.to_string();
    };
    #[cfg(target_os = "windows")]
    {
        if let Some(cipher) = b64_decode(rest) {
            if let Some(plain) = win_dpapi::decrypt(&cipher) {
                if let Ok(text) = String::from_utf8(plain) {
                    return text;
                }
            }
        }
    }
    stored.to_string()
}

pub fn unprotect_secret_fast(stored: &str, dek: Option<&[u8; 32]>) -> String {
    if let Some(rest) = stored.strip_prefix(ENC2_PREFIX) {
        if let Some(key) = dek {
            if let Some(payload) = b64_decode(rest) {
                if payload.len() >= 28 {
                    let mut nonce = [0u8; 12];
                    nonce.copy_from_slice(&payload[..12]);
                    let ct = &payload[12..payload.len() - 16];
                    let mut tag = [0u8; 16];
                    tag.copy_from_slice(&payload[payload.len() - 16..]);
                    if let Ok(plain) = crate::vault_crypto::aead_decrypt(key, &nonce, ENC2_AAD, ct, &tag) {
                        if let Ok(text) = String::from_utf8(plain) {
                            return text;
                        }
                    }
                }
            }
        }
        return stored.to_string();
    }
    unprotect_secret(stored)
}

fn transform_string_field<F: Fn(&str) -> String>(obj: &mut Value, key: &str, f: &F) {
    if let Some(map) = obj.as_object_mut() {
        if let Some(s) = map.get(key).and_then(Value::as_str).map(str::to_string) {
            if !s.is_empty() {
                map.insert(key.to_string(), Value::String(f(&s)));
            }
        }
    }
}

fn transform_env_secrets<F: Fn(&str) -> String>(env: &mut Value, f: &F) {
    if let Some(proxy) = env.get_mut("proxy") {
        transform_string_field(proxy, "password", f);
    }
    transform_string_field(env, "accountPassword", f);
    transform_string_field(env, "twoFactorSecret", f);
    transform_string_field(env, "twoFaSecret", f);
}

fn transform_store_secrets<F: Fn(&str) -> String>(store: &mut Value, f: &F) {
    if let Some(settings) = store.get_mut("settings") {
        transform_string_field(settings, "defaultProxyEntryPassword", f);
        transform_string_field(settings, "openApiToken", f);
        transform_string_field(settings, "defaultProxySubscriptionUrl", f);
        transform_string_field(settings, "pageTranslateCustomKey", f);
    }
    if let Some(envs) = store.get_mut("environments").and_then(Value::as_array_mut) {
        for env in envs {
            transform_env_secrets(env, f);
        }
    }
    if let Some(trash) = store.get_mut("trash").and_then(Value::as_array_mut) {
        for env in trash {
            transform_env_secrets(env, f);
        }
    }
    if let Some(reqs) = store
        .get_mut("nativeApiRequests")
        .and_then(Value::as_object_mut)
    {
        for entry in reqs.values_mut() {
            if let Some(input) = entry.get_mut("input") {
                transform_env_secrets(input, f);
            }
        }
    }
}

pub fn protect_store_secrets_in_dir(store: &Value, data_dir: &Path) -> Value {
    let dek = master_key_for_dir(data_dir);
    let mut cloned = store.clone();
    transform_store_secrets(&mut cloned, &|s| protect_secret_fast(s, dek.as_ref()));
    cloned
}

pub fn unprotect_store_secrets_in_dir(store: &mut Value, data_dir: &Path) {
    let dek = master_key_for_dir(data_dir);
    transform_store_secrets(store, &|s| unprotect_secret_fast(s, dek.as_ref()));
}

#[cfg(test)]
pub fn protect_store_secrets(store: &Value) -> Value {
    let mut cloned = store.clone();
    transform_store_secrets(&mut cloned, &protect_secret);
    cloned
}

#[cfg(test)]
pub fn unprotect_store_secrets(store: &mut Value) {
    transform_store_secrets(store, &unprotect_secret);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_roundtrip() {
        for sample in [b"".as_slice(), b"a", b"ab", b"abc", b"hello-world-123!@#"] {
            let enc = b64_encode(sample);
            let dec = b64_decode(&enc).expect("decode");
            assert_eq!(dec, sample);
        }
    }

    #[test]
    fn dpapi_roundtrip() {
        let secret = "s3cr3t-proxy-pass!@#";
        let protected = protect_secret(secret);
        #[cfg(target_os = "windows")]
        assert!(protected.starts_with(DPAPI_PREFIX));
        assert_eq!(unprotect_secret(&protected), secret);
        assert_eq!(unprotect_secret("legacy-plain"), "legacy-plain");
    }
    #[test]
    fn dpapi_covers_trash_and_twofa() {
        let store = serde_json::json!({
            "settings": {
                "defaultProxySubscriptionUrl": "https://sub.example.com/secret"
            },
            "environments": [{ "id": "e1", "twoFaSecret": "JBSWY3DPEHPK3PXP" }],
            "trash": [{ "id": "t1", "accountPassword": "trash-pass", "proxy": { "password": "trash-proxy-pass" } }]
        });
        let mut protected = protect_store_secrets(&store);
        #[cfg(target_os = "windows")]
        {
            assert!(protected["settings"]["defaultProxySubscriptionUrl"].as_str().unwrap().starts_with(DPAPI_PREFIX));
            assert!(protected["environments"][0]["twoFaSecret"].as_str().unwrap().starts_with(DPAPI_PREFIX));
            assert!(protected["trash"][0]["accountPassword"].as_str().unwrap().starts_with(DPAPI_PREFIX));
            assert!(protected["trash"][0]["proxy"]["password"].as_str().unwrap().starts_with(DPAPI_PREFIX));
        }
        unprotect_store_secrets(&mut protected);
        assert_eq!(protected["environments"][0]["twoFaSecret"], "JBSWY3DPEHPK3PXP");
        assert_eq!(protected["trash"][0]["accountPassword"], "trash-pass");
        assert_eq!(protected["trash"][0]["proxy"]["password"], "trash-proxy-pass");
    }

    #[test]
    fn envelope_enc2_roundtrip_and_legacy_dpapi_upgrade() {
        let tmp = std::env::temp_dir().join(format!("jp-enc2-test-{}", uuid::Uuid::new_v4()));
        let dek = master_key_for_dir(&tmp).expect("dek");
        let enc = protect_secret_fast("my-top-secret-password", Some(&dek));
        assert!(enc.starts_with(ENC2_PREFIX));
        assert_eq!(unprotect_secret_fast(&enc, Some(&dek)), "my-top-secret-password");

        // Legacy DPAPI secret should seamlessly decrypt AND upgrade to enc2: on re-protect
        let legacy = protect_secret("legacy-pass-123");
        assert_eq!(unprotect_secret_fast(&legacy, Some(&dek)), "legacy-pass-123");
        let upgraded = protect_secret_fast(&legacy, Some(&dek));
        assert!(upgraded.starts_with(ENC2_PREFIX));
        assert_eq!(unprotect_secret_fast(&upgraded, Some(&dek)), "legacy-pass-123");
        let _ = fs::remove_dir_all(tmp);
    }
}
