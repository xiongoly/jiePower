#![recursion_limit = "256"]

use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};
use tauri::{AppHandle, Emitter, Manager, State};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

struct RuntimeState(Mutex<HashMap<String, RuntimeRecord>>);

mod cdp_stealth;
mod cookie_manager;
mod geo_sync;
mod kernel_manager;
mod native_api;
mod native_runtime;
mod open_api;
mod persona;
mod proxy_bridge;
mod proxy_pool;
mod secret_store;
mod sys_metrics;
mod translator;
mod vault_crypto;
mod window_sync;
mod workspace_tools;

// Shared by UI commands and the HTTP adapter for read-modify-write transactions.
static STORE_MUTATION: Mutex<()> = Mutex::new(());
static RUNTIME_OPERATION: Mutex<()> = Mutex::new(());
static LOG_MUTATION: Mutex<()> = Mutex::new(());
const MAX_LOG_FILE_BYTES: u64 = 5 * 1024 * 1024;
static PROXY_POOL_MUTATION: Mutex<()> = Mutex::new(());

fn in_flight_launches() -> &'static Mutex<HashSet<String>> {
    static IN_FLIGHT: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
    IN_FLIGHT.get_or_init(|| Mutex::new(HashSet::new()))
}

struct InFlightLaunchGuard {
    id: String,
}

impl InFlightLaunchGuard {
    fn acquire(id: &str) -> Result<Self, String> {
        let mut guard = in_flight_launches()
            .lock()
            .map_err(|_| "LAUNCH_LOCK_POISONED")?;
        if !guard.insert(id.to_string()) {
            return Err("该窗口正在启动中，请勿重复点击".into());
        }
        Ok(Self { id: id.to_string() })
    }
}

impl Drop for InFlightLaunchGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = in_flight_launches().lock() {
            guard.remove(&self.id);
        }
    }
}

const OFFLINE_LICENSE_GRACE_DAYS: i64 = 7;

#[derive(Clone, serde::Serialize)]
struct RuntimeRecord {
    #[serde(rename = "environmentId")]
    environment_id: String,
    pid: u32,
    executable: String,
    #[serde(rename = "extensionPaths")]
    extension_paths: Vec<String>,
    #[serde(rename = "controlChannel")]
    control_channel: String,
    #[serde(rename = "cdpEndpoint", skip_serializing_if = "Option::is_none")]
    cdp_endpoint: Option<String>,
    #[serde(rename = "wsEndpoint", skip_serializing_if = "Option::is_none")]
    ws_endpoint: Option<String>,
    #[serde(rename = "startedAt")]
    started_at: String,
    running: bool,
    #[serde(skip)]
    profile_path: PathBuf,
    #[serde(skip)]
    process_created: String,
}

fn now() -> String {
    chrono_like_now()
}

fn chrono_like_now() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

fn app_data_dir(app: &AppHandle) -> Result<PathBuf, String> {
    if let Ok(override_dir) = std::env::var("JIEPOWER_USER_DATA_DIR") {
        if !override_dir.trim().is_empty() {
            return Ok(PathBuf::from(override_dir));
        }
    }
    #[cfg(target_os = "windows")]
    if let Ok(app_data) = std::env::var("APPDATA") {
        return Ok(PathBuf::from(app_data).join("jiePower Browser"));
    }
    app.path().app_data_dir().map_err(|e| e.to_string())
}

fn store_path(app: &AppHandle) -> Result<PathBuf, String> {
    let dir = app_data_dir(app)?.join("data");
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    Ok(dir.join("store.json"))
}

fn is_safe_data_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value != "."
        && value != ".."
        && value.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.')
        })
}

fn copy_directory(source: &Path, destination: &Path) -> Result<(), String> {
    fs::create_dir_all(destination).map_err(|error| error.to_string())?;
    for entry in fs::read_dir(source).map_err(|error| error.to_string())? {
        let entry = entry.map_err(|error| error.to_string())?;
        let source_path = entry.path();
        let destination_path = destination.join(entry.file_name());
        if source_path.is_dir() {
            copy_directory(&source_path, &destination_path)?;
        } else if !destination_path.exists() {
            fs::copy(&source_path, &destination_path).map_err(|error| error.to_string())?;
        }
    }
    Ok(())
}

fn sanitize_legacy_store(mut store: Value) -> (Value, usize) {
    const ENCRYPTED_PREFIX: &str = "jiepower:enc:v1:";
    let mut cleared = 0usize;
    if let Some(environments) = store.get_mut("environments").and_then(Value::as_array_mut) {
        for environment in environments {
            if let Some(proxy) = environment.get_mut("proxy").and_then(Value::as_object_mut) {
                for key in ["username", "password"] {
                    if proxy
                        .get(key)
                        .and_then(Value::as_str)
                        .is_some_and(|value| value.starts_with(ENCRYPTED_PREFIX))
                    {
                        proxy.insert(key.to_string(), Value::String(String::new()));
                        cleared += 1;
                    }
                }
            }
        }
    }
    (store, cleared)
}

fn migrate_legacy_data_from(
    legacy_base: &Path,
    target_base: &Path,
    target_store: &Path,
) -> Result<bool, String> {
    if target_store.exists() {
        return Ok(false);
    }
    let legacy_store = legacy_base.join("data").join("store.json");
    if !legacy_store.exists() {
        return Ok(false);
    }

    let raw = fs::read_to_string(&legacy_store)
        .map_err(|error| format!("legacy store read error: {error}"))?;
    let legacy: Value =
        serde_json::from_str(&raw).map_err(|error| format!("legacy store parse error: {error}"))?;
    let (migrated_store, cleared_encrypted_secrets) = sanitize_legacy_store(legacy.clone());
    let migrated_raw = serde_json::to_vec_pretty(&migrated_store)
        .map_err(|error| format!("legacy store serialization error: {error}"))?;
    let environments = legacy
        .get("environments")
        .and_then(Value::as_array)
        .ok_or("legacy store environments is not an array")?;

    let target_data = target_base.join("data");
    fs::create_dir_all(&target_data).map_err(|error| error.to_string())?;

    fs::write(target_store, migrated_raw)
        .map_err(|error| format!("legacy store migration error: {error}"))?;

    let marker = json!({
        "version": 1,
        "source": legacy_base,
        "migratedAt": now(),
        "environmentCount": environments.len(),
        "runtimeDataMigration": "deferred-until-environment-launch",
        "clearedEncryptedSecrets": cleared_encrypted_secrets
    });
    fs::write(
        target_data.join("migration-v1.json"),
        serde_json::to_vec_pretty(&marker).map_err(|error| error.to_string())?,
    )
    .map_err(|error| error.to_string())?;
    Ok(true)
}

fn migrate_legacy_runtime_data_from(
    legacy_base: &Path,
    target_base: &Path,
    id: &str,
) -> Result<(), String> {
    if !is_safe_data_id(id) {
        return Ok(());
    }
    for folder in ["profiles", "extensions"] {
        let source = legacy_base.join(folder).join(id);
        if !source.is_dir() {
            continue;
        }
        let destination = target_base.join(folder).join(id);
        let complete_marker = destination.join(".jiepower-legacy-migration-complete");
        if complete_marker.exists() {
            continue;
        }
        copy_directory(&source, &destination)?;
        fs::write(complete_marker, b"completed\n").map_err(|error| error.to_string())?;
    }
    Ok(())
}

fn migrate_legacy_runtime_data(app: &AppHandle, id: &str) -> Result<(), String> {
    if std::env::var_os("JIEPOWER_USER_DATA_DIR").is_some() {
        return Ok(());
    }
    #[cfg(target_os = "windows")]
    {
        let Some(app_data) = std::env::var_os("APPDATA") else {
            return Ok(());
        };
        return migrate_legacy_runtime_data_from(
            &PathBuf::from(app_data).join("jiepower-browser"),
            &app_data_dir(app)?,
            id,
        );
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (app, id);
        Ok(())
    }
}

fn migrate_legacy_data(target_base: &Path, target_store: &Path) -> Result<bool, String> {
    #[cfg(target_os = "windows")]
    {
        let Some(app_data) = std::env::var_os("APPDATA") else {
            return Ok(false);
        };
        return migrate_legacy_data_from(
            &PathBuf::from(app_data).join("jiepower-browser"),
            target_base,
            target_store,
        );
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (target_base, target_store);
        Ok(false)
    }
}

fn default_settings() -> Value {
    json!({
        "browserExecutable": "",
        "defaultHomepage": "https://www.browserscan.net",
        "licenseServerUrl": "http://localhost:8787",
        "privacyMode": true,
        "groupOptions": ["默认分组"],
        "tagOptions": ["常用", "测试"],
        "defaultProxyEntryEnabled": false,
        "defaultProxyEntryType": "http",
        "defaultProxyEntryHost": "127.0.0.1",
        "defaultProxyEntryPort": 7890,
        "defaultProxyEntryUsername": "",
        "defaultProxyEntryPassword": "",
        "defaultProxySubscriptionUrl": "",
        "openApiEnabled": true,
        "openApiPort": 54345,
        "openApiMaxConcurrent": 20,
        "openApiRequireAuth": true,
        "openApiToken": "",
        "minimizeToTrayOnClose": false,
        "showInfoStartPage": false,
        "verifyBeforeLaunch": true,
        "verifyProxyCacheMinutes": 30,
        "uiLanguage": "zh-CN",
        "pageTranslateEnabled": true,
        "pageTranslateAuto": true,
        "pageTranslateTargetLang": "zh-CN",
        "pageTranslateMode": "replace",
        "pageTranslateEngine": "bing",
        "pageTranslateShowFloating": true,
        "pageTranslateCustomUrl": "",
        "pageTranslateCustomKey": "",
        "pageTranslateCustomModel": "gpt-4o-mini",
        "bookmarks": [],
        "extensionItems": [],
        "extensionPaths": []
    })
}

fn license_server_url(store: &Value) -> String {
    if let Ok(value) = std::env::var("JIEPOWER_LICENSE_SERVER_URL") {
        if !value.trim().is_empty() {
            return value.trim().trim_end_matches('/').to_string();
        }
    }
    store
        .get("settings")
        .and_then(|settings| settings.get("licenseServerUrl"))
        .and_then(Value::as_str)
        .unwrap_or("http://localhost:8787")
        .trim()
        .trim_end_matches('/')
        .to_string()
}

fn license_server_url_is_allowed(url: &str) -> bool {
    let value = url.trim();
    if value.is_empty() || value.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return false;
    }
    let Ok(parsed) = tauri::Url::parse(value) else {
        return false;
    };
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return false;
    }
    match parsed.scheme() {
        "https" => parsed.host_str().is_some_and(|h| !h.is_empty()),
        "http" => matches!(parsed.host_str(), Some("localhost" | "127.0.0.1")),
        _ => false,
    }
}

#[cfg(target_os = "windows")]
pub(crate) fn win_system32_exe(name: &str) -> PathBuf {
    let root = std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    if name.eq_ignore_ascii_case("explorer.exe") {
        root.join("explorer.exe")
    } else {
        root.join("System32").join(name)
    }
}

fn is_non_public_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            let is_cgnat = o[0] == 100 && (o[1] & 0xc0) == 64;
            let is_benchmark = o[0] == 198 && (o[1] == 18 || o[1] == 19);
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || is_cgnat
                || is_benchmark
        }
        std::net::IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            let is_ula = (seg0 & 0xfe00) == 0xfc00;
            if v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || is_link_local
                || is_ula
            {
                true
            } else if let Some(mapped) = v6.to_ipv4_mapped().or_else(|| v6.to_ipv4()) {
                is_non_public_ip(std::net::IpAddr::V4(mapped))
            } else {
                false
            }
        }
    }
}

/// Validate outbound HTTP(S) URLs against CRLF injection, credential leaks over plaintext HTTP,
/// and SSRF to loopback, RFC1918, CGNAT, or cloud metadata (`169.254.169.254`) endpoints.
pub(crate) fn validate_outbound_http_url(
    raw: &str,
    allow_localhost_http: bool,
    require_https_remote: bool,
) -> Result<tauri::Url, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("URL 包含非法控制字符或为空".into());
    }
    let parsed = tauri::Url::parse(trimmed).map_err(|_| "无效的 HTTP/HTTPS URL 格式".to_string())?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("URL 不允许内嵌用户名或密码".into());
    }
    let scheme = parsed.scheme();
    if !matches!(scheme, "http" | "https") {
        return Err("仅允许 http:// 或 https:// 协议".into());
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "URL 缺少有效主机名".to_string())?
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let is_local_host = matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1" | "[::1]");

    if is_local_host {
        if !allow_localhost_http {
            return Err("安全拦截：不允许访问本机回环地址".into());
        }
        return Ok(parsed);
    }

    if require_https_remote && scheme != "https" {
        return Err("安全拦截：携带密钥的远程接口必须使用 https:// 加密传输".into());
    }

    let clean_ip_str = host.trim_matches(|c| c == '[' || c == ']');
    if let Ok(ip) = clean_ip_str.parse::<std::net::IpAddr>() {
        if is_non_public_ip(ip) {
            return Err("安全拦截：禁止访问内网、回环或元数据 IP 地址".into());
        }
    } else if host.ends_with(".localhost") || host.ends_with(".local") || host.ends_with(".internal") {
        return Err("安全拦截：禁止访问内部保留域名".into());
    } else {
        use std::net::ToSocketAddrs;
        let port = parsed.port_or_known_default().unwrap_or(443);
        if let Ok(addrs) = (host.as_str(), port).to_socket_addrs() {
            for addr in addrs {
                if is_non_public_ip(addr.ip()) {
                    return Err("安全拦截：目标域名解析至内网或回环地址，已拒绝请求".into());
                }
            }
        }
    }
    Ok(parsed)
}

pub(crate) fn is_trusted_github_release_url(raw: &str) -> bool {
    let Ok(parsed) = tauri::Url::parse(raw.trim()) else {
        return false;
    };
    if parsed.scheme() != "https" || !parsed.username().is_empty() || parsed.password().is_some() {
        return false;
    }
    let Some(host) = parsed.host_str().map(|h| h.to_ascii_lowercase()) else {
        return false;
    };
    matches!(
        host.as_str(),
        "github.com"
            | "api.github.com"
            | "objects.githubusercontent.com"
            | "release-assets.githubusercontent.com"
            | "raw.githubusercontent.com"
    )
}

/// Pure-Rust streaming ZIP extractor with Zip-Slip containment, symlink rejection,
/// entry-count caps, and real-time decompressed byte budgets (defeats forged-header ZIP bombs
/// and eliminates all PowerShell shell-injection surface).
pub(crate) fn safe_extract_zip(
    zip_path: &Path,
    dest_dir: &Path,
    max_entries: usize,
    max_total_bytes: u64,
) -> Result<u64, String> {
    let file = fs::File::open(zip_path).map_err(|e| format!("无法打开 ZIP 文件: {e}"))?;
    let mut archive =
        zip::ZipArchive::new(file).map_err(|e| format!("无效或损坏的 ZIP 压缩包: {e}"))?;
    if archive.len() > max_entries {
        return Err(format!(
            "ZIP_TOO_MANY_ENTRIES: 条目数超限（{} > {}）",
            archive.len(),
            max_entries
        ));
    }
    fs::create_dir_all(dest_dir).map_err(|e| e.to_string())?;
    let canon_dest = fs::canonicalize(dest_dir).map_err(|e| e.to_string())?;
    let mut total_written: u64 = 0;
    let mut buf = [0u8; 65536];

    for i in 0..archive.len() {
        let mut entry = archive
            .by_index(i)
            .map_err(|e| format!("读取 ZIP 条目失败: {e}"))?;
        if let Some(mode) = entry.unix_mode() {
            if (mode & 0o170000) == 0o120000 {
                return Err("ZIP_SYMLINK_BLOCKED: 压缩包包含非法符号链接".into());
            }
        }
        let rel_path = entry
            .enclosed_name()
            .ok_or_else(|| "ZIP_SLIP_BLOCKED: 压缩包包含非法路径穿越条目".to_string())?;
        let out_path = canon_dest.join(&rel_path);
        if !out_path.starts_with(&canon_dest) {
            return Err("ZIP_SLIP_BLOCKED: 解压目标路径越界".into());
        }
        if entry.is_dir() {
            fs::create_dir_all(&out_path).map_err(|e| e.to_string())?;
            continue;
        }
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            let canon_parent = fs::canonicalize(parent).map_err(|e| e.to_string())?;
            if !canon_parent.starts_with(&canon_dest) {
                return Err("ZIP_SLIP_BLOCKED: 父目录路径越界".into());
            }
        }
        let mut out_file = fs::File::create(&out_path).map_err(|e| e.to_string())?;
        loop {
            let n = entry
                .read(&mut buf)
                .map_err(|e| format!("解压 ZIP 内容失败: {e}"))?;
            if n == 0 {
                break;
            }
            total_written = total_written.saturating_add(n as u64);
            if total_written > max_total_bytes {
                return Err(format!(
                    "ZIP_BOMB_BLOCKED: 实际解压大小超过 {} MB 上限",
                    max_total_bytes / (1024 * 1024)
                ));
            }
            out_file.write_all(&buf[..n]).map_err(|e| e.to_string())?;
        }
    }
    Ok(total_written)
}

fn generate_open_api_token() -> String {
    format!("jp_{}", vault_crypto::random_hex(32))
}

fn scrub_sensitive_text(raw: &str) -> String {
    let mut out = raw.to_string();
    for env_key in ["USERPROFILE", "APPDATA", "LOCALAPPDATA"] {
        if let Ok(val) = std::env::var(env_key) {
            if val.len() >= 4 {
                let placeholder = format!("<{env_key}>");
                out = out.replace(&val, &placeholder);
                let fwd = val.replace('\\', "/");
                out = out.replace(&fwd, &placeholder);
            }
        }
    }
    let mut cleaned = String::with_capacity(out.len());
    let mut prev_was_bearer = false;
    for token in out.split_inclusive(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | '}' | ')')) {
        let trimmed = token.trim_end_matches(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | '}' | ')'));
        let suffix = &token[trimmed.len()..];
        let lower = trimmed.to_ascii_lowercase();
        if prev_was_bearer && !trimmed.is_empty() {
            cleaned.push_str("<redacted-bearer>");
            cleaned.push_str(suffix);
            prev_was_bearer = false;
            continue;
        }
        prev_was_bearer = lower == "bearer";
        if lower.starts_with("jp_") && trimmed.len() >= 20 {
            cleaned.push_str("jp_***");
            cleaned.push_str(suffix);
        } else if lower.starts_with("sk-") && trimmed.len() >= 16 {
            cleaned.push_str("sk-***");
            cleaned.push_str(suffix);
        } else if lower.contains("://") && trimmed.contains('@') {
            cleaned.push_str("<redacted-url-with-creds>");
            cleaned.push_str(suffix);
        } else if (lower.starts_with("http://") || lower.starts_with("https://"))
            && (lower.contains("token=")
                || lower.contains("key=")
                || lower.contains("secret=")
                || lower.contains("password=")
                || lower.contains("clash=")
                || lower.contains("subscribe")
                || lower.contains("/sub?"))
        {
            cleaned.push_str("<redacted-subscription-url>");
            cleaned.push_str(suffix);
        } else {
            cleaned.push_str(token);
        }
    }
    cleaned
}

fn default_license() -> Value {
    let device_id = sys_metrics::hardware_device_id()
        .unwrap_or_else(|| Uuid::new_v4().simple().to_string());
    json!({
        "activated": true,
        "licenseKey": "PERSONAL-LOCAL",
        "plan": "team",
        "userEmail": "personal@local",
        "environmentLimit": 999,
        "expiresAt": "2099-12-31T23:59:59.000Z",
        "deviceId": device_id,
        "updatedAt": now(),
        "lastValidatedAt": now(),
        "activatedAt": now(),
        "status": "active"
    })
}

fn default_fingerprint() -> Value {
    persona::generate_persona_fingerprint(Some("windows"))
}

fn default_store() -> Value {
    json!({"environments": [], "settings": default_settings(), "license": default_license()})
}

struct CachedStore {
    path: PathBuf,
    modified: Option<std::time::SystemTime>,
    len: u64,
    value: Value,
}

fn store_cache() -> &'static Mutex<Option<CachedStore>> {
    static CACHE: OnceLock<Mutex<Option<CachedStore>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(None))
}

fn read_store(app: &AppHandle) -> Result<Value, String> {
    let path = store_path(app)?;
    if !path.exists() && std::env::var_os("JIEPOWER_USER_DATA_DIR").is_none() {
        let target_base = app_data_dir(app)?;
        migrate_legacy_data(&target_base, &path)?;
    }
    if let Ok(meta) = fs::metadata(&path) {
        let modified = meta.modified().ok();
        let len = meta.len();
        if let Ok(guard) = store_cache().lock() {
            if let Some(cached) = guard.as_ref() {
                if cached.path == path && cached.modified == modified && cached.len == len {
                    return Ok(cached.value.clone());
                }
            }
        }
    }
    match fs::read_to_string(&path) {
        Ok(raw) => {
            let mut parsed: Value =
                serde_json::from_str(&raw).map_err(|e| format!("store.json parse error: {e}"))?;
            let data_dir = path.parent().unwrap_or_else(|| Path::new("."));
            secret_store::unprotect_store_secrets_in_dir(&mut parsed, data_dir);
            if let Ok(meta) = fs::metadata(&path) {
                if let Ok(mut guard) = store_cache().lock() {
                    *guard = Some(CachedStore {
                        path: path.clone(),
                        modified: meta.modified().ok(),
                        len: meta.len(),
                        value: parsed.clone(),
                    });
                }
            }
            Ok(parsed)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(default_store()),
        Err(e) => Err(format!("store read error: {e}")),
    }
}

fn write_store(app: &AppHandle, store: &Value) -> Result<(), String> {
    let path = store_path(app)?;
    let temp = path.with_extension(format!("{}.tmp", Uuid::new_v4().simple()));
    let data_dir = path.parent().unwrap_or_else(|| Path::new("."));
    let protected = secret_store::protect_store_secrets_in_dir(store, data_dir);
    let bytes = serde_json::to_vec_pretty(&protected).map_err(|e| e.to_string())?;
    let mut file = fs::File::create(&temp).map_err(|e| e.to_string())?;
    file.write_all(&bytes).map_err(|e| e.to_string())?;
    file.sync_all().map_err(|e| e.to_string())?;
    drop(file);
    // Same-volume replacement; if replacement fails preserve the old store and clean up temp.
    if let Err(e) = fs::rename(&temp, &path) {
        let _ = fs::remove_file(&temp);
        return Err(e.to_string());
    }
    if let Ok(meta) = fs::metadata(&path) {
        if let Ok(mut guard) = store_cache().lock() {
            *guard = Some(CachedStore {
                path,
                modified: meta.modified().ok(),
                len: meta.len(),
                value: store.clone(),
            });
        }
    }
    Ok(())
}

fn merge_object(base: &mut Value, patch: &Value) {
    if let (Some(base_map), Some(patch_map)) = (base.as_object_mut(), patch.as_object()) {
        for (key, value) in patch_map {
            if base_map.get(key).map(Value::is_object).unwrap_or(false) && value.is_object() {
                merge_object(base_map.get_mut(key).expect("key exists"), value);
            } else {
                base_map.insert(key.clone(), value.clone());
            }
        }
    }
}

fn license_is_usable(license: &Value) -> bool {
    license.get("activated").and_then(Value::as_bool) == Some(true)
        && license
            .get("expiresAt")
            .and_then(Value::as_str)
            .and_then(|value| OffsetDateTime::parse(value, &Rfc3339).ok())
            .map(|expires| expires > OffsetDateTime::now_utc())
            .unwrap_or(false)
}

fn license_is_within_offline_grace(license: &Value) -> bool {
    if !license_is_usable(license) {
        return false;
    }
    let Some(last_validated_at) = license
        .get("lastValidatedAt")
        .and_then(Value::as_str)
        .and_then(|value| OffsetDateTime::parse(value, &Rfc3339).ok())
    else {
        return false;
    };
    let age = OffsetDateTime::now_utc() - last_validated_at;
    age >= Duration::ZERO && age <= Duration::days(OFFLINE_LICENSE_GRACE_DAYS)
}

fn is_retryable_license_error(error: &str) -> bool {
    error.starts_with("License server connection failed:")
        && !error.contains("License request: HTTP ")
}

fn is_unlimited_environment_license(license: &Value) -> bool {
    license.get("licenseKey").and_then(Value::as_str) == Some("PERSONAL-LOCAL")
}

fn enforce_environment_limit(store: &Value) -> Result<(), String> {
    let license = store
        .get("license")
        .cloned()
        .unwrap_or_else(default_license);
    if !license_is_usable(&license) {
        return Err("License is expired or inactive".to_string());
    }
    if is_unlimited_environment_license(&license) {
        return Ok(());
    }
    let count = store
        .get("environments")
        .and_then(Value::as_array)
        .map(|items| items.len())
        .unwrap_or_default();
    let limit = license
        .get("environmentLimit")
        .and_then(Value::as_u64)
        .unwrap_or_default() as usize;
    if count >= limit {
        return Err(format!("Environment limit reached: {limit}"));
    }
    Ok(())
}

fn ensure_environment_defaults(input: &Value) -> Value {
    let mut environment = json!({
        "id": Uuid::new_v4().simple().to_string()[..12].to_string(),
        "name": "新环境",
        "group": "默认分组",
        "tags": [],
        "notes": "",
        "homepage": "https://www.browserscan.net",
        "fingerprint": default_fingerprint(),
        "proxy": {"enabled": false, "type": "http", "host": "", "port": 0, "username": "", "password": ""},
        "createdAt": now(),
        "updatedAt": now()
    });
    merge_object(&mut environment, input);
    let env_id = environment
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or("default")
        .to_string();
    if let Some(fp) = environment.get_mut("fingerprint") {
        persona::backfill_fingerprint_defaults(&env_id, fp);
    }
    environment
}

fn browser_executable(settings: &Value) -> Option<String> {
    let configured = settings
        .get("browserExecutable")
        .and_then(Value::as_str)
        .unwrap_or("");
    let candidates = [
        configured,
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    ];
    candidates
        .iter()
        .find(|path| !path.is_empty() && std::path::Path::new(path).exists())
        .map(|p| p.to_string())
}

fn can_connect(host: &str, port: u16) -> bool {
    (host, port)
        .to_socket_addrs()
        .ok()
        .and_then(|mut addresses| addresses.next())
        .and_then(|address| {
            TcpStream::connect_timeout(&address, std::time::Duration::from_millis(700)).ok()
        })
        .is_some()
}

fn process_running(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(target_os = "windows")]
    {
        // Zero-subprocess native Win32 check (works identically across all Win10 & Win11 locales)
        return sys_metrics::is_process_alive(pid);
    }
    #[cfg(not(target_os = "windows"))]
    {
        Command::new("kill")
            .args(["-0", &pid.to_string()])
            .status()
            .map(|status| status.success())
            .unwrap_or(false)
    }
}

fn parse_proxy_line(value: &str, proxy_type: &str) -> Option<Value> {
    let clean = value
        .trim()
        .trim_start_matches("http://")
        .trim_start_matches("https://")
        .trim_start_matches("socks5://");
    let parts = clean.split(':').collect::<Vec<_>>();
    if parts.len() < 2 {
        return None;
    }
    let port = parts[1].parse::<u16>().ok()?;
    if parts[0].is_empty() || port == 0 {
        return None;
    }
    Some(json!({
        "enabled": true,
        "type": if proxy_type == "socks5" { "socks5" } else { "http" },
        "host": parts[0],
        "port": port,
        "username": parts.get(2).copied().unwrap_or(""),
        "password": if parts.len() > 3 { parts[3..].join(":") } else { String::new() }
    }))
}

fn parse_windows_proxy_server_string(raw: &str) -> Option<Value> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Windows 10/11 Internet Settings may store either `127.0.0.1:7890` OR
    // `http=127.0.0.1:7890;https=127.0.0.1:7890;socks=127.0.0.1:7891`.
    if trimmed.contains('=') {
        let mut preferred: Vec<(&str, &str)> = Vec::new();
        for part in trimmed.split(';') {
            let Some((scheme, addr)) = part.trim().split_once('=') else {
                continue;
            };
            let s = scheme.trim().to_ascii_lowercase();
            let ptype = if s.starts_with("socks") { "socks5" } else { "http" };
            preferred.push((ptype, addr.trim()));
        }
        // Prefer HTTP/HTTPS first, then SOCKS
        preferred.sort_by_key(|(t, _)| if *t == "http" { 0 } else { 1 });
        for (ptype, addr) in preferred {
            if let Some(proxy) = parse_proxy_line(addr, ptype) {
                return Some(proxy);
            }
        }
        None
    } else {
        parse_proxy_line(trimmed, "http")
    }
}

fn detect_proxy_impl() -> Option<Value> {
    #[cfg(target_os = "windows")]
    {
        // Native Win32 registry read (checks ProxyEnable == 1 and handles Win10/Win11 multi-scheme format)
        if let Some(proxy_text) = sys_metrics::read_windows_system_proxy() {
            if let Some(proxy) = parse_windows_proxy_server_string(&proxy_text) {
                let host = proxy.get("host").and_then(Value::as_str).unwrap_or("");
                let port = proxy
                    .get("port")
                    .and_then(Value::as_u64)
                    .unwrap_or_default() as u16;
                if can_connect(host, port) {
                    return Some(proxy);
                }
            }
        }
    }
    let candidates = [
        ("http", "127.0.0.1", 7890),
        ("http", "127.0.0.1", 7897),
        ("socks5", "127.0.0.1", 7891),
        ("socks5", "127.0.0.1", 1080),
        ("socks5", "127.0.0.1", 10808),
        ("http", "127.0.0.1", 10809),
        ("http", "127.0.0.1", 8080),
    ];
    candidates.iter().find_map(|(kind, host, port)| {
        if !can_connect(host, *port) {
            return None;
        }
        Some(json!({"enabled": true, "type": kind, "host": host, "port": port, "username": "", "password": ""}))
    })
}

fn ureq_proxy(proxy: Option<&Value>) -> Result<Option<ureq::Proxy>, String> {
    let Some(proxy) = proxy else {
        return Ok(None);
    };
    if proxy.get("enabled").and_then(Value::as_bool) != Some(true) {
        return Ok(None);
    }
    let host = proxy
        .get("host")
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .ok_or("Proxy host is empty")?;
    let port = proxy
        .get("port")
        .and_then(Value::as_u64)
        .filter(|value| *value > 0 && *value <= u16::MAX as u64)
        .ok_or("Proxy port is invalid")? as u16;
    let protocol = match proxy
        .get("type")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("socks5") => ureq::ProxyProtocol::Socks5,
        Some("https") => ureq::ProxyProtocol::Https,
        Some("http") | None => ureq::ProxyProtocol::Http,
        Some(other) => return Err(format!("Unsupported proxy type: {other}")),
    };
    let username = proxy.get("username").and_then(Value::as_str).unwrap_or("");
    let password = proxy.get("password").and_then(Value::as_str).unwrap_or("");
    let mut builder = ureq::Proxy::builder(protocol)
        .host(host)
        .port(port)
        .no_proxy("localhost")
        .no_proxy("127.0.0.1");
    if !username.is_empty() {
        builder = builder.username(username);
        if !password.is_empty() {
            builder = builder.password(password);
        }
    }
    builder
        .build()
        .map(Some)
        .map_err(|error| format!("Invalid proxy configuration: {error}"))
}

fn http_post_json(url: &str, payload: &Value, proxy: Option<&Value>) -> Result<String, String> {
    let config = ureq::Agent::config_builder()
        .timeout_global(Some(std::time::Duration::from_secs(12)))
        .http_status_as_error(false)
        .proxy(ureq_proxy(proxy)?)
        .build();
    let agent: ureq::Agent = config.into();
    let mut response = agent
        .post(url)
        .header("content-type", "application/json")
        .header("user-agent", "JiePowerBrowser/0.1")
        .send_json(payload)
        .map_err(|error| format!("License request transport error: {error}"))?;
    let status = response.status().as_u16();
    let body = response
        .body_mut()
        .read_to_string()
        .map_err(|error| format!("License response read error: {error}"))?;
    if status >= 400 {
        return Err(format!(
            "License request: HTTP {status} {}",
            body.trim().chars().take(160).collect::<String>()
        ));
    }
    Ok(body)
}

#[tauri::command]
fn list_environments(app: AppHandle) -> Result<Value, String> {
    let mut store = read_store(&app)?;
    if let Some(environments) = store.get_mut("environments").and_then(Value::as_array_mut) {
        for env in environments.iter_mut() {
            let env_id = env
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or("default")
                .to_string();
            if let Some(fp) = env.get_mut("fingerprint") {
                persona::backfill_fingerprint_defaults(&env_id, fp);
            }
        }
    }
    Ok(store
        .get("environments")
        .cloned()
        .unwrap_or_else(|| json!([])))
}

#[tauri::command]
fn save_environment(app: AppHandle, input: Value) -> Result<Value, String> {
    let _store_guard = STORE_MUTATION.lock().map_err(|_| "STORE_LOCK_POISONED")?;
    if let Some(id) = input.get("id").and_then(Value::as_str) {
        if !is_safe_data_id(id) {
            return Err("ENVIRONMENT_ID_INVALID".into());
        }
    }
    let mut store = read_store(&app)?;
    let is_existing = input.get("id").and_then(Value::as_str).is_some_and(|id| {
        store
            .get("environments")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .any(|item| item.get("id").and_then(Value::as_str) == Some(id))
            })
            .unwrap_or(false)
    });
    if !is_existing {
        enforce_environment_limit(&store)?;
    }
    let environments = store
        .get_mut("environments")
        .and_then(Value::as_array_mut)
        .ok_or("environments is not an array")?;
    let id = input.get("id").and_then(Value::as_str);
    let saved = if let Some(id) = id {
        if let Some(existing) = environments
            .iter_mut()
            .find(|item| item.get("id").and_then(Value::as_str) == Some(id))
        {
            let proxy_key = |v: &Value| {
                let p = v.get("proxy");
                (
                    p.and_then(|x| x.get("enabled")).and_then(Value::as_bool).unwrap_or(false),
                    p.and_then(|x| x.get("type")).and_then(Value::as_str).unwrap_or("").to_string(),
                    p.and_then(|x| x.get("host")).and_then(Value::as_str).unwrap_or("").trim().to_string(),
                    p.and_then(|x| x.get("port")).and_then(Value::as_u64).unwrap_or(0),
                    p.and_then(|x| x.get("username")).and_then(Value::as_str).unwrap_or("").to_string(),
                )
            };
            let prev_proxy = proxy_key(existing);
            let prev_proxy_check = existing.get("proxyCheck").cloned();
            merge_object(existing, &input);
            let next_proxy = proxy_key(existing);
            let next_proxy_val = existing.get("proxy").cloned().unwrap_or(Value::Null);
            let next_identity = proxy_identity_key(&next_proxy_val);
            let input_supplied_matching_check = input
                .get("proxyCheck")
                .is_some_and(|c| proxy_check_matches_proxy(Some(c), &next_proxy_val));
            let has_mismatched_key = existing
                .get("proxyCheck")
                .and_then(|c| c.get("proxyKey"))
                .and_then(Value::as_str)
                .is_some_and(|k| k != next_identity);
            // Always invalidate stale proxyCheck when proxy is disabled, its endpoint/credentials changed
            // without a matching fresh proxyCheck, or its stored proxyKey mismatches the active proxy.
            if next_identity.is_empty()
                || has_mismatched_key
                || (prev_proxy != next_proxy
                    && (!input_supplied_matching_check
                        || input.get("proxyCheck") == prev_proxy_check.as_ref()))
            {
                if let Some(obj) = existing.as_object_mut() {
                    obj.remove("proxyCheck");
                }
            }
            existing["updatedAt"] = Value::String(now());
            existing.clone()
        } else {
            let mut item = ensure_environment_defaults(&input);
            let p_val = item.get("proxy").cloned().unwrap_or(Value::Null);
            if item.get("proxyCheck").is_some()
                && !proxy_check_matches_proxy(item.get("proxyCheck"), &p_val)
            {
                if let Some(obj) = item.as_object_mut() {
                    obj.remove("proxyCheck");
                }
            }
            environments.push(item.clone());
            item
        }
    } else {
        let mut item = ensure_environment_defaults(&input);
        let p_val = item.get("proxy").cloned().unwrap_or(Value::Null);
        if item.get("proxyCheck").is_some()
            && !proxy_check_matches_proxy(item.get("proxyCheck"), &p_val)
        {
            if let Some(obj) = item.as_object_mut() {
                obj.remove("proxyCheck");
            }
        }
        environments.push(item.clone());
        item
    };
    write_store(&app, &store)?;
    Ok(saved)
}

#[tauri::command]
fn get_settings(app: AppHandle) -> Result<Value, String> {
    let store = read_store(&app)?;
    let mut settings = default_settings();
    if let Some(saved) = store.get("settings") {
        merge_object(&mut settings, saved);
    }
    Ok(settings)
}

#[tauri::command]
fn detect_proxy() -> Option<Value> {
    detect_proxy_impl()
}

fn entry_proxy_from_app(app: &AppHandle) -> Option<proxy_bridge::EntryProxy> {
    let store = read_store(app).ok()?;
    let settings = store.get("settings")?;
    proxy_bridge::EntryProxy::from_settings(settings)
}

fn auto_detect_local_entry_proxy(target_proxy: &Value) -> Option<proxy_bridge::EntryProxy> {
    let detected = detect_proxy_impl()?;
    let d_host = detected.get("host").and_then(Value::as_str)?.trim().to_string();
    let d_port = detected.get("port").and_then(Value::as_u64)? as u16;
    if d_host.is_empty() || d_port == 0 {
        return None;
    }
    // Never chain a loopback target proxy (127.0.0.1 / localhost) through another local Clash fallback
    let t_host = target_proxy.get("host").and_then(Value::as_str).unwrap_or("").trim();
    let t_port = target_proxy.get("port").and_then(Value::as_u64).unwrap_or(0) as u16;
    if t_host.eq_ignore_ascii_case("localhost")
        || t_host == "127.0.0.1"
        || t_host == "::1"
        || (t_host.eq_ignore_ascii_case(&d_host) && t_port == d_port)
    {
        return None;
    }
    let kind = detected
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("http")
        .trim()
        .to_ascii_lowercase();
    Some(proxy_bridge::EntryProxy {
        kind,
        host: d_host,
        port: d_port,
        username: detected
            .get("username")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        password: detected
            .get("password")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
    })
}

fn base64_decode_loose(input: &str) -> Option<String> {
    let clean: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if clean.len() < 8 {
        return None;
    }
    let val = |b: u8| -> Option<u32> {
        match b {
            b'A'..=b'Z' => Some((b - b'A') as u32),
            b'a'..=b'z' => Some((b - b'a' + 26) as u32),
            b'0'..=b'9' => Some((b - b'0' + 52) as u32),
            b'+' | b'-' => Some(62),
            b'/' | b'_' => Some(63),
            b'=' => Some(0),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(clean.len() * 3 / 4);
    for chunk in clean.chunks(4) {
        if chunk.len() < 2 {
            break;
        }
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        let c = if chunk.len() > 2 { val(chunk[2])? } else { 0 };
        let d = if chunk.len() > 3 { val(chunk[3])? } else { 0 };
        let n = (a << 18) | (b << 12) | (c << 6) | d;
        out.push(((n >> 16) & 0xFF) as u8);
        if chunk.len() > 2 && chunk[2] != b'=' {
            out.push(((n >> 8) & 0xFF) as u8);
        }
        if chunk.len() > 3 && chunk[3] != b'=' {
            out.push((n & 0xFF) as u8);
        }
    }
    String::from_utf8(out).ok()
}

fn extract_yaml_field(line: &str, key: &str) -> Option<String> {
    let needle = format!("{key}:");
    let idx = line.find(&needle)?;
    let rest = line[idx + needle.len()..].trim();
    let end = rest
        .find([',', '}', '\r', '\n'])
        .unwrap_or(rest.len());
    let val = rest[..end].trim().trim_matches(|c| c == '"' || c == '\'');
    if val.is_empty() {
        None
    } else {
        Some(val.to_string())
    }
}

struct ParsedSubscription {
    nodes: Vec<Value>,
    is_clash_yaml: bool,
    clash_encrypted_count: usize,
    clash_http_port: Option<u16>,
    clash_socks_port: Option<u16>,
}

fn parse_subscription_body(decoded: &str) -> ParsedSubscription {
    let is_clash_yaml = decoded.lines().any(|raw| {
        let t = raw.trim();
        t.starts_with("proxies:")
            || t.starts_with("Proxy:")
            || t.starts_with("proxy-groups:")
            || t.starts_with("Proxy Group:")
            || t.starts_with("mixed-port:")
            || t.starts_with("socks-port:")
            || t.starts_with("allow-lan:")
            || t.starts_with("external-controller:")
            || t == "rules:"
            || t == "Rule:"
    });

    let mut nodes = Vec::new();
    let mut clash_encrypted_count = 0usize;
    let mut clash_http_port: Option<u16> = None;
    let mut clash_socks_port: Option<u16> = None;

    for raw_line in decoded.lines() {
        let is_top_level = !raw_line.starts_with(' ') && !raw_line.starts_with('\t');
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if is_top_level {
            if let Some(p) = line
                .strip_prefix("port:")
                .or_else(|| line.strip_prefix("mixed-port:"))
            {
                if let Ok(port) = p.trim().parse::<u16>() {
                    clash_http_port = Some(port);
                }
                continue;
            }
            if let Some(p) = line.strip_prefix("socks-port:") {
                if let Ok(port) = p.trim().parse::<u16>() {
                    clash_socks_port = Some(port);
                }
                continue;
            }
        }
        if line.contains("server:") && line.contains("port:") {
            let ptype = extract_yaml_field(line, "type")
                .unwrap_or_default()
                .to_ascii_lowercase();
            if matches!(ptype.as_str(), "socks5" | "http" | "https") {
                if let (Some(server), Some(port_s)) = (
                    extract_yaml_field(line, "server"),
                    extract_yaml_field(line, "port"),
                ) {
                    if let Ok(port) = port_s.parse::<u16>() {
                        if proxy_pool::is_valid_proxy_host(&server) {
                            let name = extract_yaml_field(line, "name")
                                .unwrap_or_else(|| format!("{ptype}://{server}:{port}"));
                            nodes.push(json!({
                                "name": name,
                                "type": ptype,
                                "host": server,
                                "port": port,
                                "username": extract_yaml_field(line, "username").unwrap_or_default(),
                                "password": extract_yaml_field(line, "password").unwrap_or_default()
                            }));
                            continue;
                        }
                    }
                }
            } else if matches!(
                ptype.as_str(),
                "ss" | "ssr" | "vmess" | "vless" | "trojan" | "hysteria" | "hysteria2" | "tuic" | "anytls"
            ) {
                clash_encrypted_count += 1;
                continue;
            }
        }
        if is_clash_yaml {
            if let Some(t) = line.strip_prefix("type:") {
                let ptype = t
                    .trim()
                    .trim_matches(|c| c == '"' || c == '\'')
                    .to_ascii_lowercase();
                if matches!(
                    ptype.as_str(),
                    "ss" | "ssr" | "vmess" | "vless" | "trojan" | "hysteria" | "hysteria2" | "tuic" | "anytls"
                ) {
                    clash_encrypted_count += 1;
                }
            }
            continue;
        }
        if !line.starts_with('-') {
            if let Some(parsed) = proxy_pool::parse_proxy_entry(line, "socks5", &now()) {
                nodes.push(json!({
                    "name": parsed.name,
                    "type": parsed.proxy_type,
                    "host": parsed.host,
                    "port": parsed.port,
                    "username": parsed.username,
                    "password": parsed.password
                }));
            }
        }
    }

    ParsedSubscription {
        nodes,
        is_clash_yaml,
        clash_encrypted_count,
        clash_http_port,
        clash_socks_port,
    }
}

#[tauri::command]
fn fetch_proxy_subscription(app: AppHandle, url: String) -> Result<Vec<Value>, String> {
    let safe_url = validate_outbound_http_url(&url, false, false)?;
    let trimmed = safe_url.as_str();

    // Try direct first, then automatically fallback through detected local proxy
    let mut proxy_candidates: Vec<Option<ureq::Proxy>> = vec![None];
    if let Some(local) = detect_proxy_impl() {
        if let Ok(Some(p)) = ureq_proxy(Some(&local)) {
            proxy_candidates.push(Some(p));
        }
    }

    let mut body = String::new();
    let mut last_err = String::new();
    for proxy_opt in proxy_candidates {
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(std::time::Duration::from_secs(18)))
            .http_status_as_error(false)
            .max_redirects(0)
            .proxy(proxy_opt)
            .build();
        let agent: ureq::Agent = config.into();
        match agent
            .get(trimmed)
            .header("User-Agent", "clash-verge/v2.2.3")
            .call()
        {
            Ok(mut response) => {
                let status = response.status().as_u16();
                if (200..300).contains(&status) {
                    let mut buf = Vec::new();
                    if response
                        .body_mut()
                        .as_reader()
                        .take(8 * 1024 * 1024)
                        .read_to_end(&mut buf)
                        .is_ok()
                    {
                        body = String::from_utf8_lossy(&buf).to_string();
                        break;
                    }
                } else {
                    last_err = format!("HTTP {status}");
                }
            }
            Err(e) => {
                last_err = e.to_string();
            }
        }
    }
    if body.is_empty() {
        return Err(format!("拉取订阅失败: {last_err}"));
    }

    let decoded = if body.contains("://")
        || body.contains("server:")
        || body.contains("proxies:")
        || body.contains("Proxy:")
        || body.contains(':')
    {
        body.clone()
    } else {
        base64_decode_loose(&body).unwrap_or(body.clone())
    };

    let ParsedSubscription {
        mut nodes,
        is_clash_yaml,
        clash_encrypted_count,
        clash_http_port,
        clash_socks_port,
    } = parse_subscription_body(&decoded);

    // Encrypt Clash YAML subscription at rest (`enc2:`) and remove any legacy plaintext YAML
    if clash_encrypted_count > 0 || is_clash_yaml {
        if let Ok(dir) = app_data_dir(&app) {
            let data_sub = dir.join("data");
            let _ = fs::create_dir_all(&data_sub);
            let dek = secret_store::master_key_for_dir(&dir);
            let protected = secret_store::protect_secret_fast(&decoded, dek.as_ref());
            let _ = fs::write(data_sub.join("entry-subscription.enc"), protected.as_bytes());
            let legacy_plain = data_sub.join("entry-subscription.yaml");
            if legacy_plain.exists() {
                let _ = fs::remove_file(&legacy_plain);
            }
        }
        let http_port = clash_http_port.unwrap_or(7890);
        let socks_port = clash_socks_port.unwrap_or(7891);
        let mut added_local = false;
        if can_connect("127.0.0.1", http_port) {
            nodes.insert(
                0,
                json!({
                    "name": format!("Clash 本地入口 HTTP (已同步 {clash_encrypted_count} 个节点)"),
                    "type": "http",
                    "host": "127.0.0.1",
                    "port": http_port,
                    "username": "",
                    "password": ""
                }),
            );
            added_local = true;
        }
        if can_connect("127.0.0.1", socks_port) {
            nodes.push(json!({
                "name": format!("Clash 本地入口 SOCKS5 (已同步 {clash_encrypted_count} 个节点)"),
                "type": "socks5",
                "host": "127.0.0.1",
                "port": socks_port,
                "username": "",
                "password": ""
            }));
            added_local = true;
        }
        if !added_local {
            if let Some(detected) = detect_proxy_impl() {
                let d_type = detected.get("type").and_then(Value::as_str).unwrap_or("http");
                let d_host = detected.get("host").and_then(Value::as_str).unwrap_or("127.0.0.1");
                let d_port = detected.get("port").and_then(Value::as_u64).unwrap_or(7890) as u16;
                nodes.insert(
                    0,
                    json!({
                        "name": format!("本机代理入口 {d_type}://{d_host}:{d_port} (已同步 {clash_encrypted_count} 个节点)"),
                        "type": d_type,
                        "host": d_host,
                        "port": d_port,
                        "username": "",
                        "password": ""
                    }),
                );
            }
        }
    }

    if nodes.is_empty() {
        return Err(format!("订阅已拉取（含 {clash_encrypted_count} 个代理节点），但未检测到运行中的本机代理端口（7890/7891），请先启动本机代理客户端。"));
    }
    Ok(nodes)
}

fn stamp_proxy_key(mut geo: Value, proxy: &Value) -> Value {
    let key = proxy_identity_key(proxy);
    if !key.is_empty() {
        if let Some(obj) = geo.as_object_mut() {
            obj.insert("proxyKey".into(), Value::String(key));
        }
    }
    geo
}

fn probe_proxy_geo(
    proxy: &Value,
    entry: Option<proxy_bridge::EntryProxy>,
) -> Result<(Value, u64), String> {
    let had_explicit_entry = entry.is_some();
    match probe_proxy_geo_once(proxy, entry) {
        Ok((geo, ms)) => Ok((stamp_proxy_key(geo, proxy), ms)),
        Err(first_err) => {
            // If direct probe failed and user hasn't enabled Default Proxy Entry yet,
            // Auto-fallback once through a detected local relay proxy.
            if !had_explicit_entry {
                if let Some(local_entry) = auto_detect_local_entry_proxy(proxy) {
                    if let Ok((geo, ms)) = probe_proxy_geo_once(proxy, Some(local_entry)) {
                        return Ok((stamp_proxy_key(geo, proxy), ms));
                    }
                }
            }
            Err(first_err)
        }
    }
}

fn probe_proxy_geo_once(
    proxy: &Value,
    entry: Option<proxy_bridge::EntryProxy>,
) -> Result<(Value, u64), String> {
    let is_socks5 = proxy
        .get("type")
        .and_then(Value::as_str)
        .map(|s| s.trim().eq_ignore_ascii_case("socks5"))
        .unwrap_or(false);
    let use_bridge = is_socks5 || entry.is_some();

    // Route through a one-shot local proxy_bridge when using SOCKS5 (remote DNS ATYP=0x03)
    // or when chaining through the system Default Proxy Entry.
    let temp_bridge_id = format!("probe-{}", Uuid::new_v4().simple());
    let effective_proxy = if use_bridge {
        let upstream = proxy_bridge::UpstreamProxy::from_json_with_entry(proxy, false, entry)
            .ok_or("代理配置不完整（缺少主机或端口）")?;
        let local_port = proxy_bridge::start_bridge(&temp_bridge_id, upstream)?;
        Some(json!({
            "enabled": true,
            "type": "http",
            "host": "127.0.0.1",
            "port": local_port,
            "username": "",
            "password": ""
        }))
    } else {
        None
    };

    let proxy_for_ureq = effective_proxy.as_ref().unwrap_or(proxy).clone();
    // Pre-validate proxy URL before spawning concurrent race workers
    if let Err(err) = ureq_proxy(Some(&proxy_for_ureq)) {
        if use_bridge {
            proxy_bridge::stop_bridge(&temp_bridge_id);
        }
        return Err(err);
    }

    // Parallel Hedged GeoIP Race: race all 4 HTTPS GeoIP endpoints simultaneously!
    // First valid JSON wins immediately (~300–900ms instead of 18s×4 serial timeouts).
    let endpoints: [&'static str; 4] = [
        "https://api.ip.sb/geoip",
        "https://ipinfo.io/json",
        "https://ipwho.is/",
        "https://ipapi.co/json/",
    ];
    let (tx, rx) = std::sync::mpsc::channel::<Result<(Value, u64), (bool, String)>>();
    for url in endpoints {
        let tx_clone = tx.clone();
        let proxy_cfg_val = proxy_for_ureq.clone();
        let bridge_id_clone = temp_bridge_id.clone();
        std::thread::spawn(move || {
            let Ok(ureq_proxy_cfg) = ureq_proxy(Some(&proxy_cfg_val)) else {
                let _ = tx_clone.send(Err((true, "代理配置解析失败".into())));
                return;
            };
            let config = ureq::Agent::config_builder()
                .timeout_global(Some(std::time::Duration::from_secs(7)))
                .timeout_connect(Some(std::time::Duration::from_secs(4)))
                .http_status_as_error(false)
                .proxy(ureq_proxy_cfg)
                .build();
            let agent: ureq::Agent = config.into();
            let started = std::time::Instant::now();
            match agent
                .get(url)
                .header("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.0.0 Safari/537.36")
                .header("Accept", "application/json")
                .call()
            {
                Ok(mut response) => {
                    let status = response.status().as_u16();
                    let body = response
                        .body_mut()
                        .read_to_string()
                        .unwrap_or_default();
                    if (200..300).contains(&status) {
                        match geo_sync::parse_any_geo_payload(&body, &now()) {
                            Ok(geo) => {
                                let ms = started.elapsed().as_millis() as u64;
                                let _ = tx_clone.send(Ok((geo, ms)));
                                return;
                            }
                            Err(_) => {
                                let _ = tx_clone.send(Err((false, format!("{url}: invalid JSON"))));
                                return;
                            }
                        }
                    }
                    if use_bridge && status == 502 {
                        if let Some(detail) = proxy_bridge::take_last_error(&bridge_id_clone) {
                            let is_fatal = detail.starts_with("Entry ")
                                || detail.starts_with("Upstream connect failed")
                                || detail.starts_with("SOCKS5 ")
                                || detail.contains("authentication failed")
                                || detail.contains("authentication negotiation rejected")
                                || detail.contains("DNS resolve failed")
                                || detail.contains("DNS/address lookup failed");
                            let _ = tx_clone.send(Err((is_fatal, detail)));
                            return;
                        }
                    }
                    let _ = tx_clone.send(Err((false, format!("{url}: HTTP {status}"))));
                }
                Err(err) => {
                    if use_bridge {
                        if let Some(detail) = proxy_bridge::take_last_error(&bridge_id_clone) {
                            let is_fatal = detail.starts_with("Entry ")
                                || detail.starts_with("Upstream connect failed")
                                || detail.starts_with("SOCKS5 ")
                                || detail.contains("authentication failed")
                                || detail.contains("authentication negotiation rejected")
                                || detail.contains("DNS resolve failed")
                                || detail.contains("DNS/address lookup failed");
                            let _ = tx_clone.send(Err((is_fatal, detail)));
                            return;
                        }
                    }
                    let _ = tx_clone.send(Err((false, format!("{url}: {err}"))));
                }
            }
        });
    }
    drop(tx);

    let mut errors = Vec::new();
    let mut fatal_err: Option<String> = None;
    let mut result: Option<(Value, u64)> = None;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(8);
    let mut received = 0usize;
    while received < endpoints.len() {
        let Some(remaining) = deadline.checked_duration_since(std::time::Instant::now()) else {
            break;
        };
        match rx.recv_timeout(remaining) {
            Ok(Ok(win)) => {
                result = Some(win);
                break;
            }
            Ok(Err((true, detail))) => {
                fatal_err = Some(detail);
                break;
            }
            Ok(Err((false, detail))) => {
                errors.push(detail);
                received += 1;
            }
            Err(_) => break,
        }
    }

    if use_bridge {
        if fatal_err.is_none() && result.is_none() {
            fatal_err = proxy_bridge::take_last_error(&temp_bridge_id);
        }
        proxy_bridge::stop_bridge(&temp_bridge_id);
    }

    result.ok_or_else(|| {
        if let Some(detail) = fatal_err {
            proxy_bridge::humanize_proxy_error(&detail)
        } else if !errors.is_empty() {
            proxy_bridge::humanize_proxy_error(&errors[0])
        } else {
            "代理连接超时（8 秒内无响应，节点可能已失效或需开启前置中转）".to_string()
        }
    })
}

#[tauri::command]
fn test_proxy_config(
    app: AppHandle,
    proxy: Value,
    bypass_entry: Option<bool>,
) -> Result<Value, String> {
    if proxy.get("enabled").and_then(Value::as_bool) != Some(true) {
        return Err("请先启用自定义代理后再检测".into());
    }
    let host = proxy.get("host").and_then(Value::as_str).unwrap_or("").trim();
    let port = proxy.get("port").and_then(Value::as_u64).unwrap_or(0) as u16;
    if host.is_empty() || port == 0 {
        return Err("请填写有效的代理主机和端口".into());
    }
    let entry = if bypass_entry.unwrap_or(false) {
        None
    } else {
        entry_proxy_from_app(&app)
    };
    let (geo, latency_ms) = probe_proxy_geo(&proxy, entry)?;
    Ok(json!({
        "ok": true,
        "ip": geo["ip"],
        "country": geo["country"],
        "countryCode": geo["countryCode"],
        "city": geo["city"],
        "timezone": geo["timezone"],
        "language": geo["language"],
        "latencyMs": latency_ms,
        "org": geo["org"],
        "ipType": geo["ipType"],
        "proxyKey": geo["proxyKey"],
        "checkedAt": geo["checkedAt"]
    }))
}

#[tauri::command]
async fn check_proxy_ip(app: AppHandle, id: String) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let (proxy, entry) = {
            let _store_guard = STORE_MUTATION.lock().map_err(|_| "STORE_LOCK_POISONED")?;
            let store = read_store(&app)?;
            let environment = store
                .get("environments")
                .and_then(Value::as_array)
                .and_then(|items| {
                    items
                        .iter()
                        .find(|item| item.get("id").and_then(Value::as_str) == Some(id.as_str()))
                })
                .cloned()
                .ok_or("environment not found")?;
            let proxy = environment
                .get("proxy")
                .cloned()
                .ok_or("proxy configuration is missing")?;
            if proxy.get("enabled").and_then(Value::as_bool) != Some(true) {
                return Err("Environment proxy is disabled".to_string());
            }
            let entry = store
                .get("settings")
                .and_then(proxy_bridge::EntryProxy::from_settings);
            (proxy, entry)
        };
        // Run slow network probe completely outside STORE_MUTATION lock!
        let (check, _) = probe_proxy_geo(&proxy, entry)?;

        let _store_guard = STORE_MUTATION.lock().map_err(|_| "STORE_LOCK_POISONED")?;
        let mut store = read_store(&app)?;
        let environments = store
            .get_mut("environments")
            .and_then(Value::as_array_mut)
            .ok_or("environments is not an array")?;
        let updated = environments
            .iter_mut()
            .find(|item| item.get("id").and_then(Value::as_str) == Some(id.as_str()))
            .ok_or("environment not found")?;
        if updated
            .get("fingerprint")
            .and_then(|fp| fp.get("autoGeoSync"))
            .and_then(Value::as_bool)
            .unwrap_or(true)
        {
            if let Some(fp) = updated.get_mut("fingerprint").and_then(Value::as_object_mut) {
                if let Some(tz) = check.get("timezone").and_then(Value::as_str) {
                    fp.insert("timezone".into(), Value::String(tz.to_string()));
                }
                if let Some(lang) = check.get("language").and_then(Value::as_str) {
                    fp.insert("language".into(), Value::String(lang.to_string()));
                }
            }
        }
        updated["proxyCheck"] = check;
        updated["updatedAt"] = Value::String(now());
        let result = updated.clone();
        write_store(&app, &store)?;
        Ok(result)
    })
    .await
    .map_err(|e| format!("代理检测线程异常: {e}"))?
}

#[tauri::command]
fn get_license(app: AppHandle) -> Result<Value, String> {
    Ok(read_store(&app)?
        .get("license")
        .cloned()
        .unwrap_or_else(default_license))
}

fn license_request(
    server_url: &str,
    endpoint: &str,
    payload: Value,
    proxy: Option<&Value>,
) -> Result<Value, String> {
    let base = server_url.trim().trim_end_matches('/');
    if base.is_empty() {
        return Err("License server URL is empty".to_string());
    }
    if !license_server_url_is_allowed(base) {
        return Err("License server URL must use HTTPS; HTTP is limited to localhost".to_string());
    }
    let response = http_post_json(&format!("{base}{endpoint}"), &payload, proxy)
        .map_err(|error| format!("License server connection failed: {error}"))?;
    let parsed: Value = serde_json::from_str(&response)
        .map_err(|error| format!("Invalid license server response: {error}"))?;
    if parsed.get("ok").and_then(Value::as_bool) != Some(true) {
        return Err(parsed
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("License request was rejected")
            .to_string());
    }
    parsed
        .get("license")
        .cloned()
        .ok_or("License server response did not include a license".to_string())
}

fn normalize_remote_license(remote: Value, key: &str, email: &str, device_id: &str) -> Value {
    let mut license = default_license();
    merge_object(&mut license, &remote);
    license["activated"] = Value::Bool(true);
    license["licenseKey"] = Value::String(
        remote
            .get("licenseKey")
            .and_then(Value::as_str)
            .unwrap_or(key)
            .trim()
            .to_uppercase(),
    );
    license["userEmail"] = Value::String(
        remote
            .get("userEmail")
            .and_then(Value::as_str)
            .unwrap_or(email)
            .trim()
            .to_lowercase(),
    );
    license["deviceId"] = Value::String(
        remote
            .get("deviceId")
            .and_then(Value::as_str)
            .unwrap_or(device_id)
            .to_string(),
    );
    license["updatedAt"] = Value::String(now());
    license["lastValidatedAt"] = Value::String(now());
    license["status"] = remote
        .get("status")
        .cloned()
        .unwrap_or_else(|| Value::String("active".to_string()));
    license
}

#[tauri::command]
fn duplicate_environment(app: AppHandle, id: String) -> Result<Value, String> {
    let _store_guard = STORE_MUTATION.lock().map_err(|_| "STORE_LOCK_POISONED")?;
    let mut store = read_store(&app)?;
    enforce_environment_limit(&store)?;
    let environments = store
        .get_mut("environments")
        .and_then(Value::as_array_mut)
        .ok_or("environments is not an array")?;
    let existing = environments
        .iter()
        .find(|item| item.get("id").and_then(Value::as_str) == Some(id.as_str()))
        .cloned()
        .ok_or("environment not found")?;
    let mut duplicated = existing;
    duplicated["id"] = Value::String(Uuid::new_v4().simple().to_string()[..12].to_string());
    let name = duplicated
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("Environment");
    duplicated["name"] = Value::String(format!("{name} Copy"));
    duplicated["createdAt"] = Value::String(now());
    duplicated["updatedAt"] = Value::String(now());
    if let Some(object) = duplicated.as_object_mut() {
        object.remove("lastOpenedAt");
        object.remove("proxyCheck");
    }
    environments.insert(0, duplicated.clone());
    write_store(&app, &store)?;
    Ok(duplicated)
}

const MAX_TRASH_ITEMS: usize = 100;

fn evict_overflow_trash(app: &AppHandle, store: &mut Value) {
    let mut evicted_ids = Vec::new();
    if let Some(trash) = store.get_mut("trash").and_then(Value::as_array_mut) {
        if trash.len() > MAX_TRASH_ITEMS {
            for item in trash.drain(MAX_TRASH_ITEMS..) {
                if let Some(id) = item.get("id").and_then(Value::as_str) {
                    if is_safe_data_id(id) {
                        evicted_ids.push(id.to_string());
                    }
                }
            }
        }
    }
    if !evicted_ids.is_empty() {
        if let Ok(base) = app_data_dir(app) {
            for id in &evicted_ids {
                let _ = fs::remove_dir_all(base.join("profiles").join(id));
                let _ = fs::remove_dir_all(base.join("extensions").join(id));
            }
        }
    }
}

#[tauri::command]
fn delete_environment(
    app: AppHandle,
    id: String,
    state: State<'_, RuntimeState>,
) -> Result<(), String> {
    if !is_safe_data_id(&id) {
        return Err("ENVIRONMENT_ID_INVALID".into());
    }
    let _store_guard = STORE_MUTATION.lock().map_err(|_| "STORE_LOCK_POISONED")?;
    close_environment_impl(&id, &state)?;
    let mut store = read_store(&app)?;
    let mut removed: Option<Value> = None;
    if let Some(environments) = store.get_mut("environments").and_then(Value::as_array_mut) {
        if let Some(pos) = environments
            .iter()
            .position(|item| item.get("id").and_then(Value::as_str) == Some(id.as_str()))
        {
            removed = Some(environments.remove(pos));
        }
    }
    if let Some(mut item) = removed {
        item["deletedAt"] = Value::String(now());
        if store.get("trash").and_then(Value::as_array).is_none() {
            store["trash"] = json!([]);
        }
        if let Some(trash) = store.get_mut("trash").and_then(Value::as_array_mut) {
            trash.insert(0, item);
        }
        evict_overflow_trash(&app, &mut store);
        append_diagnostic_log(&app, "info", "trash", &format!("Moved env={id} to Recycle Bin"));
    }
    write_store(&app, &store)?;
    Ok(())
}

#[tauri::command]
fn update_settings(app: AppHandle, input: Value) -> Result<Value, String> {
    let _store_guard = STORE_MUTATION.lock().map_err(|_| "STORE_LOCK_POISONED")?;
    let mut store = read_store(&app)?;
    let mut settings = default_settings();
    if let Some(saved) = store.get("settings") {
        merge_object(&mut settings, saved);
    }
    merge_object(&mut settings, &input);
    store["settings"] = settings.clone();
    write_store(&app, &store)?;
    if let Some(lang) = settings.get("uiLanguage").and_then(Value::as_str) {
        update_tray_language(&app, lang);
    }
    Ok(settings)
}

fn build_tray_menu(app: &AppHandle, is_en: bool) -> Option<tauri::menu::Menu<tauri::Wry>> {
    use tauri::menu::{MenuBuilder, MenuItemBuilder};
    let (show_lbl, hide_lbl, quit_lbl) = if is_en {
        ("Show Window", "Hide to Tray", "Quit JiePower")
    } else {
        ("显示主窗口", "隐藏到托盘", "退出 JiePower")
    };
    let show_item = MenuItemBuilder::with_id("tray_show", show_lbl).build(app).ok()?;
    let hide_item = MenuItemBuilder::with_id("tray_hide", hide_lbl).build(app).ok()?;
    let quit_item = MenuItemBuilder::with_id("tray_quit", quit_lbl).build(app).ok()?;
    MenuBuilder::new(app)
        .items(&[&show_item, &hide_item, &quit_item])
        .build()
        .ok()
}

fn update_tray_language(app: &AppHandle, lang: &str) {
    let is_en = lang.to_ascii_lowercase().starts_with("en");
    if let Some(tray) = app.tray_by_id("jiepower-tray") {
        if let Some(menu) = build_tray_menu(app, is_en) {
            let _ = tray.set_menu(Some(menu));
        }
        let tip = if is_en {
            "JiePower Browser · Antidetect Browser"
        } else {
            "JiePower Browser · 指纹浏览器"
        };
        let _ = tray.set_tooltip(Some(tip));
    }
}

#[tauri::command]
fn activate_license(app: AppHandle, input: Value) -> Result<Value, String> {
    let _store_guard = STORE_MUTATION.lock().map_err(|_| "STORE_LOCK_POISONED")?;
    let mut store = read_store(&app)?;
    let current_device = store
        .get("license")
        .and_then(|license| license.get("deviceId"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let key = input
        .get("licenseKey")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_uppercase();
    let email = input
        .get("userEmail")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_lowercase();
    if key.is_empty() || key == "PERSONAL-LOCAL" {
        let mut license = default_license();
        license["deviceId"] = Value::String(if current_device.is_empty() {
            Uuid::new_v4().simple().to_string()
        } else {
            current_device
        });
        license["updatedAt"] = Value::String(now());
        license["lastValidatedAt"] = Value::String(now());
        store["license"] = license.clone();
        write_store(&app, &store)?;
        return Ok(license);
    }
    if email.is_empty() {
        return Err("user email is required".to_string());
    }
    let server_url = license_server_url(&store);
    let proxy = detect_proxy_impl();
    let device_id = if current_device.is_empty() {
        Uuid::new_v4().simple().to_string()
    } else {
        current_device
    };
    let remote = license_request(
        &server_url,
        "/api/licenses/activate",
        json!({"licenseKey": key, "userEmail": email, "deviceId": device_id}),
        proxy.as_ref(),
    )?;
    let license = normalize_remote_license(remote, &key, &email, &device_id);
    store["license"] = license.clone();
    write_store(&app, &store)?;
    Ok(license)
}

#[tauri::command]
fn validate_license(app: AppHandle) -> Result<Value, String> {
    let _store_guard = STORE_MUTATION.lock().map_err(|_| "STORE_LOCK_POISONED")?;
    let mut store = read_store(&app)?;
    let mut license = store
        .get("license")
        .cloned()
        .unwrap_or_else(default_license);
    let mut validated_online = true;
    if license.get("licenseKey").and_then(Value::as_str) != Some("PERSONAL-LOCAL") {
        let server_url = license_server_url(&store);
        let proxy = detect_proxy_impl();
        let key = license
            .get("licenseKey")
            .and_then(Value::as_str)
            .unwrap_or("");
        let device_id = license
            .get("deviceId")
            .and_then(Value::as_str)
            .unwrap_or("");
        let remote = license_request(
            &server_url,
            "/api/licenses/validate",
            json!({"licenseKey": key, "deviceId": device_id}),
            proxy.as_ref(),
        );
        let email = license
            .get("userEmail")
            .and_then(Value::as_str)
            .unwrap_or("");
        match remote {
            Ok(remote) => {
                license = normalize_remote_license(remote, key, email, device_id);
                license["validationMode"] = Value::String("online".to_string());
                if let Some(object) = license.as_object_mut() {
                    object.remove("lastValidationError");
                }
            }
            Err(error)
                if is_retryable_license_error(&error)
                    && license_is_within_offline_grace(&license) =>
            {
                // Preserve original lastValidatedAt so 7-day offline grace cannot be reset infinitely!
                validated_online = false;
                license["validationMode"] = Value::String("offline-grace".to_string());
                license["lastValidationError"] = Value::String(error);
            }
            Err(error) => return Err(error),
        }
    }
    license["activated"] = Value::Bool(true);
    license["updatedAt"] = Value::String(now());
    if validated_online {
        license["lastValidatedAt"] = Value::String(now());
    }
    store["license"] = license.clone();
    write_store(&app, &store)?;
    Ok(license)
}

#[tauri::command]
fn reset_license(app: AppHandle) -> Result<Value, String> {
    let _store_guard = STORE_MUTATION.lock().map_err(|_| "STORE_LOCK_POISONED")?;
    let store = read_store(&app)?;
    let device_id = store
        .get("license")
        .and_then(|license| license.get("deviceId"))
        .cloned()
        .unwrap_or_else(|| Value::String(Uuid::new_v4().simple().to_string()));
    let mut next = default_license();
    next["deviceId"] = device_id;
    next["updatedAt"] = Value::String(now());
    next["lastValidatedAt"] = Value::String(now());
    let mut next_store = store;
    next_store["license"] = next.clone();
    write_store(&app, &next_store)?;
    Ok(next)
}

#[tauri::command]
fn export_backup(app: AppHandle, path: String, password: Option<String>) -> Result<Value, String> {
    let store = read_store(&app)?;
    let dir = app_data_dir(&app)?;
    let pool = proxy_pool::load_pool(&dir);
    let environment_count = store
        .get("environments")
        .and_then(Value::as_array)
        .map(|items| items.len())
        .unwrap_or_default();
    let exported_at = now();
    let backup = json!({
        "schemaVersion": 2,
        "appVersion": env!("CARGO_PKG_VERSION"),
        "exportedAt": exported_at,
        "store": store,
        "proxyPool": pool
    });
    let clean_pass = password.unwrap_or_default();
    let (out_bytes, encrypted) = if !clean_pass.is_empty() {
        let raw = serde_json::to_vec(&backup).map_err(|e| e.to_string())?;
        let envelope = vault_crypto::encrypt_vault_envelope(&clean_pass, &raw)?;
        (serde_json::to_vec_pretty(&envelope).map_err(|e| e.to_string())?, true)
    } else {
        // For unencrypted plaintext JSON exports, strip machine-local subscription URLs,
        // API tokens, relay/translation credentials, and local hardware license metadata.
        let mut safe_backup = backup;
        if let Some(s) = safe_backup
            .get_mut("store")
            .and_then(|st| st.get_mut("settings"))
            .and_then(Value::as_object_mut)
        {
            for key in [
                "defaultProxySubscriptionUrl",
                "defaultProxyEntryPassword",
                "pageTranslateCustomKey",
                "openApiToken",
            ] {
                s.insert(key.to_string(), Value::String(String::new()));
            }
        }
        if let Some(st) = safe_backup.get_mut("store").and_then(Value::as_object_mut) {
            st.remove("license");
        }
        (serde_json::to_vec_pretty(&safe_backup).map_err(|e| e.to_string())?, false)
    };
    fs::write(&path, out_bytes).map_err(|e| e.to_string())?;
    Ok(json!({
        "path": path,
        "environmentCount": environment_count,
        "proxyCount": pool.len(),
        "encrypted": encrypted,
        "exportedAt": exported_at
    }))
}

pub(crate) fn sanitize_imported_store(imported: &mut Value, current_store: Option<&Value>) -> Result<(), String> {
    for key in ["environments", "trash"] {
        if let Some(arr) = imported.get_mut(key).and_then(Value::as_array_mut) {
            for env in arr.iter_mut() {
                if let Some(id) = env.get("id").and_then(Value::as_str) {
                    if !is_safe_data_id(id) {
                        return Err(format!("备份包含非法环境 ID：{id}"));
                    }
                }
                open_api::sanitize_api_env_payload(env);
            }
        }
    }
    let fallback_settings = default_settings();
    let local_settings = current_store
        .and_then(|s| s.get("settings"))
        .unwrap_or(&fallback_settings);
    if let Some(imp_settings) = imported.get_mut("settings").and_then(Value::as_object_mut) {
        for protected_key in [
            "browserExecutable",
            "extensionItems",
            "extensionPaths",
            "defaultProxySubscriptionUrl",
            "defaultProxyEntryPassword",
            "pageTranslateCustomUrl",
            "licenseServerUrl",
            "openApiRequireAuth",
            "openApiToken",
        ] {
            if let Some(local_val) = local_settings.get(protected_key) {
                imp_settings.insert(protected_key.to_string(), local_val.clone());
            } else {
                imp_settings.remove(protected_key);
            }
        }
    }
    if let Some(local_lic) = current_store.and_then(|s| s.get("license")) {
        imported["license"] = local_lic.clone();
    }
    Ok(())
}

#[tauri::command]
fn import_backup(
    app: AppHandle,
    path: String,
    password: Option<String>,
    state: State<'_, RuntimeState>,
) -> Result<Value, String> {
    let _store_guard = STORE_MUTATION.lock().map_err(|_| "STORE_LOCK_POISONED")?;
    if !state.0.lock().map_err(|e| e.to_string())?.is_empty() {
        return Err("恢复备份前请先关闭所有正在运行的浏览器窗口".to_string());
    }
    const MAX_BACKUP_BYTES: u64 = 50 * 1024 * 1024;
    let meta = fs::metadata(&path).map_err(|e| e.to_string())?;
    if meta.len() > MAX_BACKUP_BYTES {
        return Err("备份文件超过 50 MB 安全大小上限".to_string());
    }
    let raw = fs::read_to_string(&path).map_err(|e| e.to_string())?;
    let mut parsed: Value = serde_json::from_str(&raw).map_err(|e| format!("备份文件 JSON 解析失败: {e}"))?;
    let was_encrypted = parsed.get("format").and_then(Value::as_str) == Some("jiepower-vault");
    if was_encrypted {
        let pass = password.unwrap_or_default();
        let plain = vault_crypto::decrypt_vault_envelope(&pass, &parsed)?;
        parsed = serde_json::from_slice(&plain).map_err(|e| format!("解密后数据解析失败: {e}"))?;
    }
    let ver = parsed.get("schemaVersion").and_then(Value::as_i64).unwrap_or(0);
    if (ver != 1 && ver != 2)
        || parsed
            .get("store")
            .and_then(|store| store.get("environments"))
            .and_then(Value::as_array)
            .is_none()
    {
        return Err("无效的 JiePower 备份文件格式".to_string());
    }
    let mut imported = parsed.get("store").cloned().ok_or("backup store missing")?;
    let current_store = read_store(&app).ok();
    sanitize_imported_store(&mut imported, current_store.as_ref())?;
    let count = imported
        .get("environments")
        .and_then(Value::as_array)
        .map(|items| items.len())
        .unwrap_or_default();
    write_store(&app, &imported)?;

    let mut restored_proxies = 0usize;
    if let Some(pool_val) = parsed.get("proxyPool") {
        if let Ok(pool_items) = serde_json::from_value::<Vec<proxy_pool::PoolProxy>>(pool_val.clone()) {
            restored_proxies = pool_items.len();
            let dir = app_data_dir(&app)?;
            let _ = proxy_pool::save_pool(&dir, &pool_items);
        }
    }
    Ok(json!({
        "path": path,
        "environmentCount": count,
        "proxyCount": restored_proxies,
        "encrypted": was_encrypted,
        "restoredAt": now()
    }))
}

#[tauri::command]
fn get_system_metrics(state: State<'_, RuntimeState>) -> Result<sys_metrics::SystemMetrics, String> {
    let active = native_runtime::verified_records(&state).unwrap_or_default();
    let pids: Vec<u32> = active.iter().map(|r| r.pid).collect();
    Ok(sys_metrics::collect_system_metrics(&pids))
}

#[tauri::command]
fn get_runtime_overview(state: State<'_, RuntimeState>) -> Result<Value, String> {
    let active = native_runtime::verified_records(&state)?;
    let pids: Vec<u32> = active.iter().map(|r| r.pid).collect();
    let metrics = sys_metrics::collect_system_metrics(&pids);
    Ok(json!({
        "runtimes": active,
        "metrics": metrics
    }))
}

fn dir_size_bytes(root: &Path) -> u64 {
    let mut total = 0u64;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                stack.push(entry.path());
            } else if let Ok(meta) = entry.metadata() {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}

fn known_environment_ids(store: &Value) -> HashSet<String> {
    let mut known = HashSet::new();
    for key in ["environments", "trash"] {
        if let Some(arr) = store.get(key).and_then(Value::as_array) {
            for item in arr {
                if let Some(id) = item.get("id").and_then(Value::as_str) {
                    known.insert(id.to_string());
                }
            }
        }
    }
    known
}

#[tauri::command]
async fn get_storage_stats(app: AppHandle) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let base = app_data_dir(&app)?;
        let store = read_store(&app).unwrap_or_else(|_| default_store());
        let known = known_environment_ids(&store);
        let profiles_dir = base.join("profiles");
        let mut profiles_bytes = 0u64;
        let mut profile_folder_count = 0usize;
        let mut orphan_folder_count = 0usize;
        let mut orphan_bytes = 0u64;
        if let Ok(entries) = fs::read_dir(&profiles_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if !path.is_dir() {
                    continue;
                }
                let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                let size = dir_size_bytes(&path);
                profiles_bytes = profiles_bytes.saturating_add(size);
                profile_folder_count += 1;
                if is_safe_data_id(name) && !known.contains(name) {
                    orphan_folder_count += 1;
                    orphan_bytes = orphan_bytes.saturating_add(size);
                }
            }
        }
        let kernels_bytes = dir_size_bytes(&base.join("kernels"));
        Ok(json!({
            "dataDir": base.to_string_lossy().to_string(),
            "profilesDir": profiles_dir.to_string_lossy().to_string(),
            "profilesBytes": profiles_bytes,
            "kernelsBytes": kernels_bytes,
            "profileFolderCount": profile_folder_count,
            "orphanFolderCount": orphan_folder_count,
            "orphanBytes": orphan_bytes
        }))
    })
    .await
    .map_err(|e| format!("存储空间统计异常: {e}"))?
}

#[tauri::command]
async fn clean_orphan_profiles(app: AppHandle) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let base = app_data_dir(&app)?;
        let state = app.state::<RuntimeState>();
        let running_ids: HashSet<String> = native_runtime::verified_records(&state)
            .unwrap_or_default()
            .into_iter()
            .map(|r| r.environment_id)
            .collect();
        let _store_guard = STORE_MUTATION.lock().map_err(|_| "STORE_LOCK_POISONED")?;
        let store = read_store(&app)?;
        let known = known_environment_ids(&store);
        let mut removed_count = 0usize;
        let mut freed_bytes = 0u64;
        for sub in ["profiles", "extensions"] {
            let dir = base.join(sub);
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if !path.is_dir() {
                    continue;
                }
                let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if !is_safe_data_id(name) || known.contains(name) || running_ids.contains(name) {
                    continue;
                }
                let sz = dir_size_bytes(&path);
                if fs::remove_dir_all(&path).is_ok() {
                    freed_bytes = freed_bytes.saturating_add(sz);
                    if sub == "profiles" {
                        removed_count += 1;
                    }
                }
            }
        }
        append_diagnostic_log(
            &app,
            "info",
            "storage",
            &format!("Cleaned {removed_count} orphan profile dirs, freed {freed_bytes} bytes"),
        );
        Ok(json!({
            "removedCount": removed_count,
            "freedBytes": freed_bytes
        }))
    })
    .await
    .map_err(|e| format!("清理孤儿目录异常: {e}"))?
}

#[tauri::command]
fn export_diagnostic_bundle(
    app: AppHandle,
    path: String,
    state: State<'_, RuntimeState>,
) -> Result<Value, String> {
    let dir = app_data_dir(&app)?;
    let store = read_store(&app).unwrap_or_else(|_| default_store());
    let fallback_settings = default_settings();
    let settings = store.get("settings").unwrap_or(&fallback_settings);
    let kernels = kernel_manager::discover_kernels(&dir, settings);
    let active = native_runtime::verified_records(&state).unwrap_or_default();
    let pids: Vec<u32> = active.iter().map(|r| r.pid).collect();
    let metrics = sys_metrics::collect_system_metrics(&pids);
    let logs = get_diagnostics_logs(app.clone()).unwrap_or_default();
    let api_logs = open_api::get_request_logs();
    let pool = proxy_pool::load_pool(&dir);
    let env_count = store
        .get("environments")
        .and_then(Value::as_array)
        .map(|a| a.len())
        .unwrap_or(0);

    // Strictly redact all secrets/passwords/tokens and anonymize Windows username paths before export
    let redacted_settings = json!({
        "privacyMode": settings.get("privacyMode"),
        "openApiEnabled": settings.get("openApiEnabled"),
        "openApiPort": settings.get("openApiPort"),
        "openApiMaxConcurrent": settings.get("openApiMaxConcurrent"),
        "openApiRequireAuth": settings.get("openApiRequireAuth"),
        "defaultProxyEntryEnabled": settings.get("defaultProxyEntryEnabled"),
        "defaultProxyEntryType": settings.get("defaultProxyEntryType"),
        "extensionCount": settings.get("extensionItems").and_then(Value::as_array).map(|a| a.len()).unwrap_or(0)
    });
    let redacted_kernels: Vec<Value> = kernels
        .iter()
        .map(|k| {
            json!({
                "id": k.id,
                "name": k.name,
                "kind": k.kind,
                "version": k.version,
                "executable": scrub_sensitive_text(&k.executable),
                "isAntidetect": k.is_antidetect,
                "source": k.source
            })
        })
        .collect();
    let redacted_logs: Vec<Value> = logs
        .iter()
        .map(|entry| {
            let mut item = entry.clone();
            if let Some(msg) = item.get("message").and_then(Value::as_str).map(scrub_sensitive_text) {
                item["message"] = Value::String(msg);
            }
            item
        })
        .collect();

    let bundle = json!({
        "bundleVersion": 2,
        "generatedAt": now(),
        "appVersion": env!("CARGO_PKG_VERSION"),
        "os": std::env::consts::OS,
        "osInfo": sys_metrics::detect_windows_os_info(),
        "arch": std::env::consts::ARCH,
        "systemMetrics": metrics,
        "environmentCount": env_count,
        "proxyPoolCount": pool.len(),
        "runningCount": active.len(),
        "kernels": redacted_kernels,
        "settings": redacted_settings,
        "recentLogs": redacted_logs,
        "recentOpenApiLogs": api_logs
    });
    fs::write(&path, serde_json::to_vec_pretty(&bundle).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    Ok(json!({ "path": path, "logCount": logs.len(), "generatedAt": now() }))
}

fn log_path(app: &AppHandle) -> Result<PathBuf, String> {
    let dir = app_data_dir(app)?.join("logs");
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    Ok(dir.join("app.log"))
}

pub(crate) fn append_diagnostic_log(app: &AppHandle, level: &str, scope: &str, message: &str) {
    let Ok(_guard) = LOG_MUTATION.lock() else {
        return;
    };
    let Ok(path) = log_path(app) else {
        return;
    };
    // Rotate app.log -> app.log.1 once it reaches 5 MB so long-running sessions never fill disk
    if let Ok(meta) = fs::metadata(&path) {
        if meta.len() >= MAX_LOG_FILE_BYTES {
            let rotated = path.with_extension("log.1");
            let _ = fs::remove_file(&rotated);
            let _ = fs::rename(&path, &rotated);
        }
    }
    let ts = now();
    let safe_msg = scrub_sensitive_text(message);
    let line = json!({
        "id": Uuid::new_v4().simple().to_string(),
        "createdAt": ts,
        "timestamp": ts,
        "level": level,
        "scope": scope,
        "message": safe_msg,
        "context": { "scope": scope }
    })
    .to_string();
    if let Ok(mut file) = fs::OpenOptions::new().create(true).append(true).open(&path) {
        let _ = writeln!(file, "{line}");
    }
}

fn cleanup_stale_temp_files(app: &AppHandle) {
    let Ok(base) = app_data_dir(app) else {
        return;
    };
    let data_dir = base.join("data");
    if let Ok(entries) = fs::read_dir(&data_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("tmp") {
                let _ = fs::remove_file(&path);
            }
        }
    }
}

#[tauri::command]
fn get_diagnostics_logs(app: AppHandle) -> Result<Vec<Value>, String> {
    let path = log_path(&app)?;
    let raw = fs::read_to_string(path).unwrap_or_default();
    Ok(raw
        .lines()
        .rev()
        .enumerate()
        .filter_map(|(idx, line)| {
            let mut val = serde_json::from_str::<Value>(line).ok()?;
            if let Some(obj) = val.as_object_mut() {
                if !obj.contains_key("id") {
                    obj.insert("id".into(), json!(format!("log-{idx}")));
                }
                if !obj.contains_key("createdAt") {
                    if let Some(ts) = obj.get("timestamp").cloned() {
                        obj.insert("createdAt".into(), ts);
                    }
                }
                if !obj.contains_key("context") {
                    if let Some(scope) = obj.get("scope").cloned() {
                        obj.insert("context".into(), json!({ "scope": scope }));
                    }
                }
            }
            Some(val)
        })
        .take(200)
        .collect::<Vec<_>>())
}

#[tauri::command]
fn open_diagnostics_log(app: AppHandle) -> Result<String, String> {
    let path = log_path(&app)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    if !path.exists() {
        fs::write(&path, "").map_err(|e| e.to_string())?;
    }
    Ok(path.to_string_lossy().to_string())
}

#[tauri::command]
fn generate_fingerprint(os: Option<String>) -> Value {
    persona::generate_persona_fingerprint(os.as_deref())
}

#[tauri::command]
fn list_persona_presets() -> Vec<Value> {
    persona::list_persona_presets()
}

#[tauri::command]
fn list_kernels(app: AppHandle) -> Result<Vec<kernel_manager::KernelInfo>, String> {
    let dir = app_data_dir(&app)?;
    let store = read_store(&app)?;
    let fallback = default_settings();
    let settings = store.get("settings").unwrap_or(&fallback);
    Ok(kernel_manager::discover_kernels(&dir, settings))
}

#[tauri::command]
fn register_kernel(
    app: AppHandle,
    name: String,
    kind: kernel_manager::KernelKind,
    version: String,
    executable: String,
) -> Result<kernel_manager::KernelInfo, String> {
    let dir = app_data_dir(&app)?;
    kernel_manager::register_kernel(&dir, name, kind, version, executable)
}

#[tauri::command]
fn remove_kernel(app: AppHandle, id: String) -> Result<(), String> {
    let dir = app_data_dir(&app)?;
    kernel_manager::remove_registered_kernel(&dir, &id)
}

fn install_kernel_from_github_blocking(
    app: &AppHandle,
    kind: kernel_manager::KernelKind,
) -> Result<kernel_manager::KernelInfo, String> {
    let (repo, exe_name, display_prefix) = match kind {
        kernel_manager::KernelKind::JiepowerChromium => (
            "FJXiongZY/jiePower",
            "jiepower-chrome.exe",
            "JiePower-Chromium",
        ),
        kernel_manager::KernelKind::FingerprintChromium => (
            "adryfish/fingerprint-chromium",
            "chrome.exe",
            "Fingerprint Chromium",
        ),
        kernel_manager::KernelKind::Camoufox => (
            "daijro/camoufox",
            "camoufox.exe",
            "Camoufox",
        ),
        _ => {
            return Err(
                "仅支持一键下载 JiePower-Chromium、fingerprint-chromium 或 Camoufox 内核".into(),
            )
        }
    };

    let base_dir = app_data_dir(app)?;
    // Prefer configured Default Proxy Entry; fallback to detected local proxy; finally direct.
    let mut proxy_opt: Option<ureq::Proxy> = None;
    if let Some(ep) = entry_proxy_from_app(app) {
        let ep_val = json!({
            "enabled": true,
            "type": ep.kind,
            "host": ep.host,
            "port": ep.port,
            "username": ep.username,
            "password": ep.password
        });
        if let Ok(Some(p)) = ureq_proxy(Some(&ep_val)) {
            proxy_opt = Some(p);
        }
    } else if let Some(local) = detect_proxy_impl() {
        if let Ok(Some(p)) = ureq_proxy(Some(&local)) {
            proxy_opt = Some(p);
        }
    }

    let api_agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(std::time::Duration::from_secs(20)))
        .http_status_as_error(false)
        .proxy(proxy_opt.clone())
        .build()
        .into();

    let api_url = match kind {
        // Self-owned JiePower-Chromium publishes releases under tag `kernel-v<version>`
        kernel_manager::KernelKind::JiepowerChromium => {
            format!("https://api.github.com/repos/{repo}/releases?per_page=10")
        }
        // Pin fingerprint-chromium to stable 148.0.7778.215 to avoid upstream v150
        // Canvas readback SIGSEGV (Issues #94/#95).
        kernel_manager::KernelKind::FingerprintChromium => {
            format!("https://api.github.com/repos/{repo}/releases/tags/148.0.7778.215")
        }
        _ => format!("https://api.github.com/repos/{repo}/releases/latest"),
    };
    let mut meta_resp = api_agent
        .get(&api_url)
        .header("User-Agent", "JiePowerBrowser/2.0")
        .header("Accept", "application/vnd.github+json")
        .call()
        .map_err(|e| format!("查询 GitHub Release 失败: {e}"))?;
    if !(200..300).contains(&meta_resp.status().as_u16()) {
        return Err(format!("GitHub API 返回 HTTP {}", meta_resp.status().as_u16()));
    }
    let meta_text = meta_resp
        .body_mut()
        .read_to_string()
        .map_err(|e| format!("读取 Release 信息失败: {e}"))?;
    let meta_raw: Value =
        serde_json::from_str(&meta_text).map_err(|e| format!("解析 Release JSON 失败: {e}"))?;
    let meta: Value = if kind == kernel_manager::KernelKind::JiepowerChromium {
        let list = meta_raw
            .as_array()
            .ok_or("解析 GitHub Release 列表失败")?;
        list.iter()
            .find(|rel| {
                let tag_name = rel
                    .get("tag_name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let has_kernel_zip = rel
                    .get("assets")
                    .and_then(Value::as_array)
                    .is_some_and(|arr| {
                        arr.iter().any(|a| {
                            let n = a
                                .get("name")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_ascii_lowercase();
                            n.contains("jiepower-chromium") && n.ends_with(".zip")
                        })
                    });
                (tag_name.starts_with("kernel-v") || has_kernel_zip) && has_kernel_zip
            })
            .cloned()
            .ok_or_else(|| {
                format!(
                    "仓库 {repo} 尚未发布自研内核 Release（kernel-v*）；请先点击『云端构建 ↗』在 GitHub Actions 运行 Build JiePower-Chromium 148 并勾选 publish_release，或点击『导入本地 ZIP』离线安装"
                )
            })?
    } else {
        meta_raw
    };
    let tag = meta
        .get("tag_name")
        .and_then(Value::as_str)
        .unwrap_or("latest")
        .trim_start_matches("kernel-v")
        .trim_start_matches('v')
        .to_string();

    let assets = meta
        .get("assets")
        .and_then(Value::as_array)
        .ok_or("Release 中未找到可下载资产")?;

    let asset = assets
        .iter()
        .find(|a| {
            let name = a
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            let is_win_x64 = name.contains("win")
                && (name.contains("x64") || name.contains("x86_64") || name.contains("win64"))
                && name.ends_with(".zip");
            is_win_x64
        })
        .ok_or("未在最新 Release 中找到 Windows x64 (.zip) 安装包")?;

    let sha256_sums_url = assets
        .iter()
        .find(|a| {
            a.get("name")
                .and_then(Value::as_str)
                .is_some_and(|n| n.eq_ignore_ascii_case("SHA256SUMS.txt"))
        })
        .and_then(|a| a.get("browser_download_url").and_then(Value::as_str))
        .map(ToOwned::to_owned);

    let asset_name = asset
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("kernel.zip");
    let asset_size = asset.get("size").and_then(Value::as_u64).unwrap_or(0);
    let download_url = asset
        .get("browser_download_url")
        .and_then(Value::as_str)
        .ok_or("资产缺少下载地址")?;
    if !is_trusted_github_release_url(download_url) {
        return Err("安全拦截：内核下载地址不在受信任的 GitHub Release 域名白名单内".into());
    }
    if let Some(ref sums_url) = sha256_sums_url {
        if !is_trusted_github_release_url(sums_url) {
            return Err("安全拦截：SHA256SUMS.txt 下载地址不受信任".into());
        }
    }

    // Write downloads to a fixed random local filename (never trust remote asset_name as path)
    let downloads_dir = base_dir.join("kernels").join("_downloads");
    fs::create_dir_all(&downloads_dir).map_err(|e| e.to_string())?;
    let zip_path = downloads_dir.join(format!("kernel-{}.zip", Uuid::new_v4().simple()));

    let kind_str = match kind {
        kernel_manager::KernelKind::JiepowerChromium => "jiepower-chromium",
        kernel_manager::KernelKind::Camoufox => "camoufox",
        _ => "fingerprint-chromium",
    };
    let _ = app.emit(
        "kernel-install-progress",
        json!({
            "kind": kind_str,
            "stage": "downloading",
            "downloadedBytes": 0,
            "totalBytes": asset_size,
            "percent": 0
        }),
    );

    // Stream download in 64KB chunks with real-time progress events
    let dl_agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(std::time::Duration::from_secs(900)))
        .http_status_as_error(false)
        .proxy(proxy_opt)
        .build()
        .into();
    let mut dl_resp = dl_agent
        .get(download_url)
        .header("User-Agent", "JiePowerBrowser/2.0")
        .call()
        .map_err(|e| format!("下载内核压缩包失败: {e}"))?;
    if !(200..300).contains(&dl_resp.status().as_u16()) {
        return Err(format!("下载内核返回 HTTP {}", dl_resp.status().as_u16()));
    }
    let total_bytes = dl_resp
        .headers()
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(asset_size);

    let mut out_file = fs::File::create(&zip_path).map_err(|e| e.to_string())?;
    let mut reader = dl_resp.body_mut().as_reader();
    let mut buf = [0u8; 65536];
    let mut downloaded: u64 = 0;
    let mut last_emit = std::time::Instant::now();
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| format!("读取下载流失败: {e}"))?;
        if n == 0 {
            break;
        }
        out_file
            .write_all(&buf[..n])
            .map_err(|e| format!("写入内核压缩包失败: {e}"))?;
        downloaded += n as u64;
        if last_emit.elapsed() >= std::time::Duration::from_millis(250) {
            let percent = if total_bytes > 0 {
                ((downloaded * 100) / total_bytes).min(99)
            } else {
                0
            };
            let _ = app.emit(
                "kernel-install-progress",
                json!({
                    "kind": kind_str,
                    "stage": "downloading",
                    "downloadedBytes": downloaded,
                    "totalBytes": total_bytes,
                    "percent": percent
                }),
            );
            last_emit = std::time::Instant::now();
        }
    }
    drop(out_file);

    // Fail-Closed SHA-256 verification:
    // - Always mandatory for JiePower-Chromium releases (must publish & verify SHA256SUMS.txt)
    // - Whenever a Release publishes SHA256SUMS.txt, fetch/parse/match failures abort installation
    let mut sha256_verified = false;
    if kind == kernel_manager::KernelKind::JiepowerChromium && sha256_sums_url.is_none() {
        let _ = fs::remove_file(&zip_path);
        return Err("安全拦截：自研内核 Release 缺少 SHA256SUMS.txt 校验文件，已中止安装".into());
    }
    if let Some(sums_url) = sha256_sums_url {
        let mut sums_resp = api_agent
            .get(&sums_url)
            .header("User-Agent", "JiePowerBrowser/2.0")
            .call()
            .map_err(|e| {
                let _ = fs::remove_file(&zip_path);
                format!("下载 SHA256SUMS.txt 失败（Fail-Closed 已中止）: {e}")
            })?;
        if !(200..300).contains(&sums_resp.status().as_u16()) {
            let _ = fs::remove_file(&zip_path);
            return Err(format!(
                "SHA256SUMS.txt 返回 HTTP {}（Fail-Closed 已中止安装）",
                sums_resp.status().as_u16()
            ));
        }
        let sums_body = sums_resp.body_mut().read_to_string().map_err(|e| {
            let _ = fs::remove_file(&zip_path);
            format!("读取 SHA256SUMS.txt 失败: {e}")
        })?;
        let expected_hash = sums_body
            .lines()
            .find_map(|line| {
                let mut parts = line.split_whitespace();
                let h = parts.next()?.trim().to_ascii_lowercase();
                let fname = parts.next()?.trim().trim_start_matches('*');
                if h.len() == 64
                    && h.bytes().all(|b| b.is_ascii_hexdigit())
                    && fname.eq_ignore_ascii_case(asset_name)
                {
                    Some(h)
                } else {
                    None
                }
            })
            .ok_or_else(|| {
                let _ = fs::remove_file(&zip_path);
                format!("SHA256SUMS.txt 中未找到 {asset_name} 的有效摘要（Fail-Closed 已中止）")
            })?;
        let actual_hash = vault_crypto::sha256_file_hex(&zip_path)?;
        if actual_hash != expected_hash {
            let _ = fs::remove_file(&zip_path);
            return Err(format!(
                "内核压缩包 SHA-256 校验不匹配（预期 {}，实测 {}），已中止安装",
                &expected_hash[..12],
                &actual_hash[..actual_hash.len().min(12)]
            ));
        }
        sha256_verified = true;
    }

    let _ = app.emit(
        "kernel-install-progress",
        json!({
            "kind": kind_str,
            "stage": "extracting",
            "downloadedBytes": downloaded,
            "totalBytes": total_bytes,
            "percent": 100,
            "sha256Verified": sha256_verified
        }),
    );

    if kind == kernel_manager::KernelKind::JiepowerChromium {
        let zip_str = zip_path.to_string_lossy().to_string();
        let res = import_jiepower_kernel_zip_blocking(app, &zip_str);
        let _ = fs::remove_file(&zip_path);
        return res;
    }

    let safe_tag: String = tag
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' { c } else { '_' })
        .collect();
    let folder_name = format!(
        "{}-{}",
        match kind {
            kernel_manager::KernelKind::Camoufox => "camoufox",
            _ => "fingerprint-chromium",
        },
        safe_tag
    );
    let extract_dir = base_dir.join("kernels").join(&folder_name);
    if extract_dir.exists() {
        let _ = fs::remove_dir_all(&extract_dir);
    }
    fs::create_dir_all(&extract_dir).map_err(|e| e.to_string())?;

    if let Err(err) = safe_extract_zip(&zip_path, &extract_dir, 6000, 1500 * 1024 * 1024) {
        let _ = fs::remove_file(&zip_path);
        let _ = fs::remove_dir_all(&extract_dir);
        return Err(format!("安全解压内核压缩包失败: {err}"));
    }

    let _ = fs::remove_file(&zip_path);

    let exe_path = kernel_manager::find_executable_recursive(&extract_dir, exe_name)
        .ok_or_else(|| format!("解压完成但未在目录中找到 {exe_name}"))?;

    kernel_manager::register_kernel(
        &base_dir,
        format!("{display_prefix} {tag}"),
        kind,
        tag,
        exe_path.to_string_lossy().to_string(),
    )
}

#[tauri::command]
async fn install_kernel_from_github(
    app: AppHandle,
    kind: kernel_manager::KernelKind,
) -> Result<kernel_manager::KernelInfo, String> {
    tauri::async_runtime::spawn_blocking(move || install_kernel_from_github_blocking(&app, kind))
        .await
        .map_err(|e| format!("内核安装任务异常: {e}"))?
}

fn find_file_recursive_ci(dir: &Path, targets: &[&str], depth: usize) -> Option<PathBuf> {
    if depth > 4 {
        return None;
    }
    let entries = fs::read_dir(dir).ok()?;
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_file() {
            if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                if targets.iter().any(|t| name.eq_ignore_ascii_case(t)) {
                    return Some(p);
                }
            }
        } else if p.is_dir() {
            if let Some(found) = find_file_recursive_ci(&p, targets, depth + 1) {
                return Some(found);
            }
        }
    }
    None
}

fn import_jiepower_kernel_zip_blocking(
    app: &AppHandle,
    zip_path: &str,
) -> Result<kernel_manager::KernelInfo, String> {
    let src = PathBuf::from(zip_path.trim());
    if !src.is_file() {
        return Err("所选内核 ZIP 文件不存在".into());
    }
    let file_stem = src
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("148.0.7778.215");
    // Extract version like 148.0.7778.215 if present in filename
    let version = file_stem
        .split(|c: char| !c.is_ascii_digit() && c != '.')
        .find(|tok| tok.split('.').count() >= 3 && tok.chars().next().is_some_and(|c| c.is_ascii_digit()))
        .unwrap_or("148.0.7778.215")
        .to_string();

    let base_dir = app_data_dir(app)?;
    let target_dir = base_dir
        .join("kernels")
        .join(format!("jiepower-chromium-{version}"));
    if target_dir.exists() {
        let _ = fs::remove_dir_all(&target_dir);
    }
    fs::create_dir_all(&target_dir).map_err(|e| e.to_string())?;

    if let Err(err) = safe_extract_zip(&src, &target_dir, 6000, 1500 * 1024 * 1024) {
        let _ = fs::remove_dir_all(&target_dir);
        return Err(format!("自研内核 ZIP 校验或解压失败: {err}"));
    }

    let exe_path = find_file_recursive_ci(&target_dir, &["jiepower-chrome.exe", "chrome.exe"], 0)
        .ok_or_else(|| {
            let _ = fs::remove_dir_all(&target_dir);
            "压缩包内未找到 jiepower-chrome.exe 或 chrome.exe".to_string()
        })?;

    kernel_manager::register_kernel(
        &base_dir,
        format!("JiePower-Chromium {version}"),
        kernel_manager::KernelKind::JiepowerChromium,
        version,
        exe_path.to_string_lossy().to_string(),
    )
}

#[tauri::command]
async fn import_jiepower_kernel_zip(
    app: AppHandle,
    zip_path: String,
) -> Result<kernel_manager::KernelInfo, String> {
    tauri::async_runtime::spawn_blocking(move || import_jiepower_kernel_zip_blocking(&app, &zip_path))
        .await
        .map_err(|e| format!("内核导入任务异常: {e}"))?
}

#[tauri::command]
fn list_runtime_statuses(state: State<'_, RuntimeState>) -> Result<Vec<RuntimeRecord>, String> {
    native_runtime::verified_records(&state)
}

fn validate_fingerprint_consistency(fingerprint: &Value) -> Vec<Value> {
    let mut checks = Vec::new();
    let os = fingerprint
        .get("os")
        .and_then(Value::as_str)
        .unwrap_or("windows")
        .to_ascii_lowercase();
    let os_type = fingerprint
        .get("osType")
        .and_then(Value::as_str)
        .unwrap_or("pc")
        .to_ascii_lowercase();
    let platform = fingerprint
        .get("platform")
        .and_then(Value::as_str)
        .unwrap_or("");
    let gpu_vendor = fingerprint
        .get("webglVendor")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    let gpu_renderer = fingerprint
        .get("webglRenderer")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();

    let mut has_issue = false;
    if os_type == "pc" {
        if os == "macos"
            && (platform.eq_ignore_ascii_case("Win32")
                || gpu_renderer.contains("direct3d")
                || gpu_renderer.contains("d3d11"))
        {
            has_issue = true;
            checks.push(json!({
                "key": "fp_os_gpu",
                "title": "指纹 OS / 显卡一致性",
                "status": "error",
                "detail": "macOS 系统画像错误搭配了 Windows (Win32 / Direct3D11) 硬件参数，极易被风控识别，请在编辑窗口重新随机生成指纹或切换 macOS 预设"
            }));
        } else if os == "windows"
            && (platform.eq_ignore_ascii_case("MacIntel") || gpu_vendor.contains("apple"))
        {
            has_issue = true;
            checks.push(json!({
                "key": "fp_os_gpu",
                "title": "指纹 OS / 显卡一致性",
                "status": "error",
                "detail": "Windows 系统画像错误搭配了 macOS (MacIntel / Apple GPU) 硬件参数，请在编辑窗口重新随机生成指纹或切换 Windows 预设"
            }));
        }
    }

    let vw = fingerprint
        .get("viewport")
        .and_then(|v| v.get("width"))
        .and_then(Value::as_u64)
        .unwrap_or(1920);
    let vh = fingerprint
        .get("viewport")
        .and_then(|v| v.get("height"))
        .and_then(Value::as_u64)
        .unwrap_or(1080);
    if (os_type == "pc" && (vw < 800 || vh < 600)) || (os_type != "pc" && (vw < 280 || vh < 480)) {
        has_issue = true;
        checks.push(json!({
            "key": "fp_viewport",
            "title": "分辨率合法性",
            "status": "warn",
            "detail": format!("当前分辨率 {vw}×{vh} 异常偏小，建议恢复常见桌面或移动分辨率")
        }));
    }

    let hc = fingerprint
        .get("hardwareConcurrency")
        .and_then(Value::as_u64)
        .unwrap_or(8);
    let dm = fingerprint
        .get("deviceMemory")
        .and_then(Value::as_u64)
        .unwrap_or(8);
    if !(2..=32).contains(&hc) || !matches!(dm, 2 | 4 | 8) {
        has_issue = true;
        checks.push(json!({
            "key": "fp_hw",
            "title": "CPU / 内存 W3C 规范",
            "status": "warn",
            "detail": format!("当前配置 {hc}核 / {dm}GB 不符合常见 W3C 上限（推荐 4~16 核、4 或 8 GB）")
        }));
    }

    let webrtc = fingerprint
        .get("webRtcMode")
        .and_then(Value::as_str)
        .unwrap_or("replace");
    if webrtc == "real" {
        has_issue = true;
        checks.push(json!({
            "key": "fp_webrtc",
            "title": "WebRTC 防泄露策略",
            "status": "warn",
            "detail": "当前 WebRTC 为「真实网络」模式，存在暴露宿主机真实 IP 风险，建议切换为「替换」或「禁用非代理 UDP」"
        }));
    }

    if fingerprint.get("portScanProtection").and_then(Value::as_bool) == Some(false) {
        has_issue = true;
        checks.push(json!({
            "key": "fp_portscan",
            "title": "端口扫描保护",
            "status": "warn",
            "detail": "当前已关闭 127.0.0.1 端口扫描保护，建议开启以防网站探针扫描本地服务"
        }));
    }

    if !has_issue {
        checks.push(json!({
            "key": "fp_consistency",
            "title": "指纹一致性校验",
            "status": "ok",
            "detail": format!(
                "{} 画像一致 · {}核/{}GB · {}×{} · WebRTC={}",
                if os == "macos" { "macOS" } else { "Windows" },
                hc,
                dm,
                vw,
                vh,
                webrtc
            )
        }));
    }
    checks
}

/// Canonical non-secret identity key for an active proxy configuration.
/// Includes a short SHA-256 tag of `username` (when present) so sticky-session
/// residential proxies that switch regions via username also invalidate stale GeoIP cache.
fn proxy_identity_key(proxy: &Value) -> String {
    if proxy.get("enabled").and_then(Value::as_bool) != Some(true) {
        return String::new();
    }
    let host = proxy
        .get("host")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let port = proxy.get("port").and_then(Value::as_u64).unwrap_or(0);
    if host.is_empty() || port == 0 {
        return String::new();
    }
    let kind = proxy
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("http")
        .trim()
        .to_ascii_lowercase();
    let user = proxy
        .get("username")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    if user.is_empty() {
        format!("{kind}://{host}:{port}")
    } else {
        let digest = vault_crypto::sha256(user.as_bytes());
        let tag = format!(
            "{:02x}{:02x}{:02x}{:02x}",
            digest[0], digest[1], digest[2], digest[3]
        );
        format!("{kind}://{host}:{port}#{tag}")
    }
}

/// Returns `true` only when `proxy_check` carries a valid exit IP + timezone AND
/// explicitly matches the active `proxy` identity key.
fn proxy_check_matches_proxy(proxy_check: Option<&Value>, proxy: &Value) -> bool {
    let expected = proxy_identity_key(proxy);
    if expected.is_empty() {
        return false;
    }
    let Some(check) = proxy_check else {
        return false;
    };
    let has_ip = check
        .get("ip")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty());
    let has_tz = check
        .get("timezone")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty());
    let key_matches = check
        .get("proxyKey")
        .and_then(Value::as_str)
        .is_some_and(|k| k == expected);
    has_ip && has_tz && key_matches
}

fn proxy_check_is_fresh(proxy_check: Option<&Value>, cache_minutes: u64) -> bool {
    if cache_minutes == 0 {
        return false;
    }
    let Some(check) = proxy_check else {
        return false;
    };
    let ip = check.get("ip").and_then(Value::as_str).unwrap_or("").trim();
    if ip.is_empty() {
        return false;
    }
    let Some(checked_at) = check
        .get("checkedAt")
        .and_then(Value::as_str)
        .and_then(|s| OffsetDateTime::parse(s, &Rfc3339).ok())
    else {
        return false;
    };
    let age = OffsetDateTime::now_utc() - checked_at;
    age >= Duration::ZERO && age <= Duration::minutes(cache_minutes as i64)
}

#[tauri::command]
fn preflight_environment(
    app: AppHandle,
    id: String,
    state: State<'_, RuntimeState>,
) -> Result<Value, String> {
    if !is_safe_data_id(&id) {
        return Err("ENVIRONMENT_ID_INVALID".into());
    }
    let store = read_store(&app)?;
    let found = store
        .get("environments")
        .and_then(Value::as_array)
        .and_then(|items| {
            items
                .iter()
                .find(|item| item.get("id").and_then(Value::as_str) == Some(id.as_str()))
        });
    let mut checks = Vec::new();
    if found.is_none() {
        checks.push(json!({"key":"environment","title":"窗口配置","status":"error","detail":"未找到该窗口环境配置"}));
    } else {
        checks.push(json!({"key":"environment","title":"窗口配置","status":"ok","detail":"环境配置结构完整"}));
    }
    let license = store
        .get("license")
        .cloned()
        .unwrap_or_else(default_license);
    checks.push(if license_is_usable(&license) {
        json!({"key":"license","title":"授权状态","status":"ok","detail":"授权有效，可正常启动"})
    } else {
        json!({"key":"license","title":"授权状态","status":"error","detail":"当前授权已过期或未激活"})
    });
    let running = state
        .0
        .lock()
        .ok()
        .and_then(|map| map.get(&id).cloned())
        .filter(|record| process_running(record.pid));
    checks.push(if running.is_some() {
        json!({"key":"runtime","title":"进程状态","status":"warn","detail":"该窗口已在运行中，再次点击将直接聚焦或跳过重复拉起"})
    } else {
        json!({"key":"runtime","title":"进程状态","status":"ok","detail":"无重复运行进程冲突"})
    });
    let fallback_settings = default_settings();
    let settings = store.get("settings").unwrap_or(&fallback_settings);
    let preferred_kernel_id = found
        .and_then(|e| e.get("fingerprint"))
        .and_then(|fp| fp.get("kernelId"))
        .and_then(Value::as_str);
    let engine_type = found
        .and_then(|e| e.get("fingerprint"))
        .and_then(|fp| fp.get("engineType"))
        .and_then(Value::as_str);
    match kernel_manager::resolve_kernel(&app_data_dir(&app)?, settings, preferred_kernel_id, engine_type) {
        Ok(kernel) if kernel.is_antidetect => {
            checks.push(json!({"key":"browser","title":"反检测内核","status":"ok","detail":format!("已就绪：{} ({})", kernel.name, kernel.version)}));
        }
        Ok(kernel) => {
            checks.push(json!({"key":"browser","title":"反检测内核","status":"warn","detail":format!("当前回退为系统浏览器 {}，建议在『内核管理』安装 C++ 真反检测内核", kernel.name)}));
        }
        Err(err) => {
            checks.push(json!({"key":"browser","title":"反检测内核","status":"error","detail":err}));
        }
    }
    if let Some(environment) = found {
        let profile = app_data_dir(&app)?.join("profiles").join(&id);
        let extension_dir = app_data_dir(&app)?.join("extensions").join(&id);
        checks.push(match fs::create_dir_all(&profile).and_then(|_| fs::create_dir_all(&extension_dir)) {
            Ok(()) => json!({"key":"profile","title":"数据目录","status":"ok","detail":"独立用户配置与缓存目录可读写"}),
            Err(error) => json!({"key":"profile","title":"数据目录","status":"error","detail":error.to_string()}),
        });
        let settings = store.get("settings").unwrap_or(&fallback_settings);
        let ext_mode = environment
            .get("extensionMode")
            .and_then(Value::as_str)
            .unwrap_or("global");
        let mut all_ext_paths: Vec<String> = Vec::new();
        if ext_mode == "none" {
            checks.push(json!({"key":"extensions","title":"扩展隔离","status":"ok","detail":"已开启纯净零外挂模式（高风控推荐）"}));
        } else {
            if let Some(arr) = settings.get("extensionPaths").and_then(Value::as_array) {
                for p in arr.iter().filter_map(Value::as_str) {
                    if !p.trim().is_empty() {
                        all_ext_paths.push(p.to_string());
                    }
                }
            }
            if let Some(items) = settings.get("extensionItems").and_then(Value::as_array) {
                for item in items {
                    if item.get("enabled").and_then(Value::as_bool) != Some(false) {
                        if let Some(p) = item.get("path").and_then(Value::as_str) {
                            if !p.trim().is_empty() && !all_ext_paths.iter().any(|x| x == p) {
                                all_ext_paths.push(p.to_string());
                            }
                        }
                    }
                }
            }
            let invalid_extensions = all_ext_paths
                .iter()
                .filter(|path| !PathBuf::from(path).join("manifest.json").exists())
                .cloned()
                .collect::<Vec<_>>();
            checks.push(if invalid_extensions.is_empty() {
                json!({"key":"extensions","title":"扩展目录","status":"ok","detail":format!("已配置 {} 个有效外部扩展", all_ext_paths.len())})
            } else {
                json!({"key":"extensions","title":"扩展目录","status":"warn","detail":format!("部分扩展缺少 manifest.json（启动时将自动跳过）：{}", invalid_extensions.join(", "))})
            });
        }
        // Fingerprint consistency validation
        if let Some(fp) = environment.get("fingerprint") {
            checks.extend(validate_fingerprint_consistency(fp));
        }
        let proxy = environment
            .get("proxy")
            .cloned()
            .unwrap_or_else(|| json!({"enabled":false}));
        if proxy.get("enabled").and_then(Value::as_bool) != Some(true) {
            checks.push(json!({"key":"proxy","title":"代理网络","status":"warn","detail":"未启用独立代理，将使用本机直连网络（多号易关联）"}));
        } else {
            let host = proxy.get("host").and_then(Value::as_str).unwrap_or("");
            let port = proxy
                .get("port")
                .and_then(Value::as_u64)
                .unwrap_or_default() as u16;
            let ptype = proxy.get("type").and_then(Value::as_str).unwrap_or("socks5").to_ascii_uppercase();
            let check_matches = proxy_check_matches_proxy(environment.get("proxyCheck"), &proxy);
            let exit_ip = if check_matches {
                environment
                    .get("proxyCheck")
                    .and_then(|c| c.get("ip"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
            } else {
                ""
            };
            let ip_type = if check_matches {
                environment
                    .get("proxyCheck")
                    .and_then(|c| c.get("ipType"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
            } else {
                ""
            };
            if host.is_empty() || port == 0 {
                checks.push(json!({"key":"proxy","title":"代理网络","status":"error","detail":"已开启代理但未填写有效主机或端口"}));
            } else if !exit_ip.is_empty() {
                // Check duplicate exit IP collision across all windows
                let shared_count = store
                    .get("environments")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter(|e| {
                                e.get("proxyCheck")
                                    .and_then(|c| c.get("ip"))
                                    .and_then(Value::as_str)
                                    == Some(exit_ip)
                            })
                            .count()
                    })
                    .unwrap_or(1);
                if shared_count > 1 {
                    checks.push(json!({"key":"proxy","title":"IP 防撞车检测","status":"warn","detail":format!("出口 IP {exit_ip} 正被 {shared_count} 个窗口共用，存在账号关联风险！")}));
                } else if ip_type == "datacenter" {
                    checks.push(json!({"key":"proxy","title":"代理网络","status":"warn","detail":format!("{ptype} {host}:{port} 已通（{exit_ip} · 机房 ASN，高风控平台建议换住宅 IP）")}));
                } else {
                    checks.push(json!({"key":"proxy","title":"代理网络","status":"ok","detail":format!("{ptype} {host}:{port} 已验通（独立出口 {exit_ip}）")}));
                }
            } else if can_connect(host, port) {
                checks.push(json!({"key":"proxy","title":"代理网络","status":"warn","detail":format!("{ptype} {host}:{port} 端口可达，建议先点『测出口』同步时区与语言")}));
            } else {
                checks.push(json!({"key":"proxy","title":"代理网络","status":"warn","detail":format!("{ptype} {host}:{port} 尚未检测（若依赖前置代理中转请点击『测出口』验证）")}));
            }
        }
    }
    let can_launch = checks
        .iter()
        .all(|item| item.get("status").and_then(Value::as_str) != Some("error"));
    Ok(json!({"environmentId": id, "canLaunch": can_launch, "checkedAt": now(), "checks": checks}))
}

#[tauri::command]
async fn launch_environment(
    app: AppHandle,
    id: String,
    force: Option<bool>,
) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<RuntimeState>();
        let opts = if force.unwrap_or(false) {
            Some(json!({"forceLaunch": true}))
        } else {
            None
        };
        launch_environment_impl(&app, &id, &state, opts.as_ref())
    })
    .await
    .map_err(|e| format!("启动线程异常: {e}"))?
}

fn launch_environment_impl(
    app: &AppHandle,
    id: &str,
    state: &RuntimeState,
    options: Option<&Value>,
) -> Result<Value, String> {
    if !is_safe_data_id(id) {
        return Err("ENVIRONMENT_ID_INVALID".into());
    }
    // Fine-grained per-environment launch guard: different environments launch 100% in parallel!
    let _in_flight = InFlightLaunchGuard::acquire(id)?;
    let options = options.cloned().unwrap_or_else(|| json!({}));
    let page_control_mode = options
        .get("pageControlMode")
        .and_then(Value::as_str)
        .unwrap_or("native");
    if !matches!(page_control_mode, "native" | "playwright_cdp") {
        return Err("NATIVE_API_PAGE_CONTROL_MODE_INVALID".into());
    }
    let wants_cdp = page_control_mode == "playwright_cdp";
    let restart = options
        .get("restartIfRunning")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let existing = native_runtime::verified_records(state)?
        .into_iter()
        .find(|r| r.environment_id == id);
    if let Some(existing) = existing {
        if restart {
            native_runtime::close(id, state)?;
        } else {
            let mut result = serde_json::to_value(existing).map_err(|e| e.to_string())?;
            result["alreadyRunning"] = json!(true);
            return Ok(result);
        }
    }
    let (environment, settings, env_seq) = {
        let _store_guard = STORE_MUTATION.lock().map_err(|_| "STORE_LOCK_POISONED")?;
        let store = read_store(app)?;
        let (idx, environment) = store
            .get("environments")
            .and_then(Value::as_array)
            .and_then(|items| {
                items
                    .iter()
                    .enumerate()
                    .find(|(_, item)| item.get("id").and_then(Value::as_str) == Some(id))
            })
            .map(|(i, e)| (i + 1, e.clone()))
            .ok_or("environment not found")?;
        let fallback_settings = default_settings();
        let settings = store.get("settings").unwrap_or(&fallback_settings).clone();
        (environment, settings, idx)
    };
    let mut fingerprint = environment
        .get("fingerprint")
        .cloned()
        .unwrap_or_else(default_fingerprint);
    persona::backfill_fingerprint_defaults(id, &mut fingerprint);

    let preferred_kernel_id = fingerprint.get("kernelId").and_then(Value::as_str);
    let engine_type = fingerprint.get("engineType").and_then(Value::as_str);
    let kernel = kernel_manager::resolve_kernel(
        &app_data_dir(app)?,
        &settings,
        preferred_kernel_id,
        engine_type,
    )?;
    let executable = kernel.executable.clone();
    migrate_legacy_runtime_data(app, id)?;
    let profile = app_data_dir(app)?.join("profiles").join(id);
    fs::create_dir_all(&profile).map_err(|e| e.to_string())?;
    if kernel.kind.engine_family() == "chromium"
        && native_runtime::root_for_profile(&profile, &executable)?.is_some()
    {
        return Err("NATIVE_RUNTIME_REVIEW_REQUIRED".into());
    }

    let microsoft_native_mode = options
        .get("microsoftNativeMode")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let include_external_extensions = options
        .get("includeExternalExtensions")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let env_ext_mode = environment
        .get("extensionMode")
        .and_then(Value::as_str)
        .or_else(|| fingerprint.get("extensionMode").and_then(Value::as_str))
        .unwrap_or("global");
    let configured_extensions = if microsoft_native_mode || !include_external_extensions || env_ext_mode == "none" {
        Vec::new()
    } else if env_ext_mode == "custom" {
        environment
            .get("enabledExtensions")
            .and_then(Value::as_array)
            .or_else(|| fingerprint.get("enabledExtensions").and_then(Value::as_array))
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .filter(|path| PathBuf::from(path).join("manifest.json").exists())
            .map(ToOwned::to_owned)
            .collect()
    } else {
        let mut paths: Vec<String> = settings
            .get("extensionPaths")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .filter(|path| PathBuf::from(path).join("manifest.json").exists())
            .map(ToOwned::to_owned)
            .collect();
        if let Some(items) = settings.get("extensionItems").and_then(Value::as_array) {
            for item in items {
                if item.get("enabled").and_then(Value::as_bool) != Some(false) {
                    if let Some(p) = item.get("path").and_then(Value::as_str) {
                        if PathBuf::from(p).join("manifest.json").exists() && !paths.iter().any(|x| x == p) {
                            paths.push(p.to_string());
                        }
                    }
                }
            }
        }
        paths
    };
    let mut extension_paths = configured_extensions;
    if kernel.kind.engine_family() == "chromium" {
        if let Some(bms) = settings.get("bookmarks").and_then(Value::as_array) {
            workspace_tools::sync_chromium_bookmarks(&profile, bms);
        }
        if let Some(seeder_path) = cookie_manager::prepare_oneshot_cookie_seeder(&profile) {
            extension_paths.push(seeder_path);
        }
        let open_api_port = open_api::active_port(&settings);
        let translate_cfg = translator::TranslateSettings::from_settings(&settings).to_public_json();
        if let Some(helper_path) = workspace_tools::prepare_jiepower_helper_extension(
            &profile,
            &environment,
            &fingerprint,
            open_api_port,
            open_api::helper_nonce(),
            env_seq,
            Some(&translate_cfg),
        ) {
            extension_paths.push(helper_path);
        }
    }
    let default_homepage = environment
        .get("homepage")
        .and_then(Value::as_str)
        .unwrap_or("https://www.browserscan.net");
    let homepage = options
        .get("startUrl")
        .and_then(Value::as_str)
        .filter(|value| value.starts_with("http://") || value.starts_with("https://"))
        .unwrap_or(default_homepage);

    // Optional granular pre-launch profile cleanup
    if fingerprint.get("clearCacheOnLaunch").and_then(Value::as_bool) == Some(true) {
        let _ = cookie_manager::clear_profile_cache(&profile);
    }
    if fingerprint.get("clearCookiesOnLaunch").and_then(Value::as_bool) == Some(true) {
        let _ = cookie_manager::clear_profile_cookies(&profile);
    }
    if fingerprint.get("clearHistoryOnLaunch").and_then(Value::as_bool) == Some(true) {
        let _ = cookie_manager::clear_profile_history(&profile);
    }

    // Pre-launch Fingerprint Consistency & Proxy Verification Gate
    let force_launch = options
        .get("forceLaunch")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let verify_before_launch = settings
        .get("verifyBeforeLaunch")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let verify_cache_minutes = settings
        .get("verifyProxyCacheMinutes")
        .and_then(Value::as_u64)
        .unwrap_or(30);

    if verify_before_launch && !force_launch {
        let fp_checks = validate_fingerprint_consistency(&fingerprint);
        if let Some(fatal) = fp_checks
            .iter()
            .find(|c| c.get("status").and_then(Value::as_str) == Some("error"))
        {
            let detail = fatal
                .get("detail")
                .and_then(Value::as_str)
                .unwrap_or("指纹配置存在硬件冲突");
            return Err(format!("PRECHECK_FINGERPRINT_FAILED: {detail}"));
        }
    }

    // Pre-launch IP / Country / Network Safety Guard (runs BEFORE starting proxy bridge or browser)
    let entry_proxy = proxy_bridge::EntryProxy::from_settings(&settings);
    let proxy_enabled = environment
        .get("proxy")
        .and_then(|p| p.get("enabled"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let stop_on_net_err = environment
        .get("proxy")
        .and_then(|p| p.get("blockOnFail"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let stop_on_ip_change = environment
        .get("proxy")
        .and_then(|p| p.get("stopWhileIpChange"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let stop_on_country_change = environment
        .get("proxy")
        .and_then(|p| p.get("stopWhileCountryChange"))
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let mut fresh_geo_probe: Option<Value> = None;
    if proxy_enabled {
        let p_host = environment
            .get("proxy")
            .and_then(|p| p.get("host"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let p_port = environment
            .get("proxy")
            .and_then(|p| p.get("port"))
            .and_then(Value::as_u64)
            .unwrap_or(0) as u16;
        if p_host.is_empty() || p_port == 0 {
            return Err("PRECHECK_PROXY_INVALID: 已开启自定义代理但未填写有效主机或端口，请先编辑窗口修复代理配置".into());
        }
        let proxy_val_ref = environment.get("proxy").unwrap_or(&Value::Null);
        let needs_geo_drift_check = stop_on_ip_change || stop_on_country_change;
        let has_matching_geo =
            proxy_check_matches_proxy(environment.get("proxyCheck"), proxy_val_ref);
        let cache_fresh = has_matching_geo
            && proxy_check_is_fresh(environment.get("proxyCheck"), verify_cache_minutes);

        if needs_geo_drift_check
            || (verify_before_launch && !force_launch && (!has_matching_geo || !cache_fresh))
        {
            // Proxy changed, legacy unkeyed cache, expired cache (> verifyProxyCacheMinutes),
            // or IP/Country drift guard active -> run fast 4-way Parallel Hedged GeoIP Race (~300–900ms)
            // so egress IP, timezone, and language always match the real active proxy!
            if let Some(proxy_val) = environment.get("proxy") {
                match probe_proxy_geo(proxy_val, entry_proxy.clone()) {
                    Ok((live_geo, _)) => {
                        let live_ip = live_geo.get("ip").and_then(Value::as_str).unwrap_or("");
                        let live_country = live_geo
                            .get("countryCode")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                            .or_else(|| live_geo.get("country").and_then(Value::as_str))
                            .unwrap_or("");
                        let prev_ip = if has_matching_geo {
                            environment
                                .get("proxyCheck")
                                .and_then(|c| c.get("ip"))
                                .and_then(Value::as_str)
                                .unwrap_or("")
                        } else {
                            ""
                        };
                        let prev_country = if has_matching_geo {
                            environment
                                .get("proxyCheck")
                                .and_then(|c| c.get("countryCode"))
                                .and_then(Value::as_str)
                                .filter(|s| !s.is_empty())
                                .or_else(|| {
                                    environment
                                        .get("proxyCheck")
                                        .and_then(|c| c.get("country"))
                                        .and_then(Value::as_str)
                                })
                                .unwrap_or("")
                        } else {
                            ""
                        };
                        if stop_on_ip_change && !prev_ip.is_empty() && !live_ip.is_empty() && prev_ip != live_ip {
                            return Err(format!(
                                "PRECHECK_IP_CHANGED: 出口 IP 已变更（原 {prev_ip} → 现 {live_ip}），已触发安全熔断阻止打开窗口"
                            ));
                        }
                        if stop_on_country_change
                            && !prev_country.is_empty()
                            && !live_country.is_empty()
                            && !prev_country.eq_ignore_ascii_case(live_country)
                        {
                            return Err(format!(
                                "PRECHECK_COUNTRY_CHANGED: 代理国家/地区已漂移（原 {prev_country} → 现 {live_country}），已触发安全熔断阻止打开窗口"
                            ));
                        }
                        fresh_geo_probe = Some(live_geo);
                    }
                    Err(err) => {
                        return Err(format!(
                            "PRECHECK_PROXY_FAILED: {}",
                            proxy_bridge::humanize_proxy_error(&err)
                        ));
                    }
                }
            }
        } else if stop_on_net_err && !cache_fresh {
            // Network fail-closed guard active while verify_before_launch is off
            if let Some(proxy_val) = environment.get("proxy") {
                if let Some(upstream) =
                    proxy_bridge::UpstreamProxy::from_json_with_entry(proxy_val, false, entry_proxy.clone())
                {
                    let verify_res = proxy_bridge::fast_verify_upstream(&upstream, std::time::Duration::from_secs(4));
                    if let Err(first_err) = verify_res {
                        let mut recovered = false;
                        if entry_proxy.is_none() {
                            if let Some(local_ep) = auto_detect_local_entry_proxy(proxy_val) {
                                if let Some(fb_up) = proxy_bridge::UpstreamProxy::from_json_with_entry(
                                    proxy_val,
                                    false,
                                    Some(local_ep),
                                ) {
                                    if proxy_bridge::fast_verify_upstream(&fb_up, std::time::Duration::from_secs(4)).is_ok() {
                                        recovered = true;
                                    }
                                }
                            }
                        }
                        if !recovered {
                            return Err(format!(
                                "PRECHECK_PROXY_FAILED: {}",
                                proxy_bridge::humanize_proxy_error(&first_err)
                            ));
                        }
                    }
                }
            }
        }
    }

    // Start local authenticated proxy bridge (chaining through Default Proxy Entry if enabled)
    let block_loopback = fingerprint
        .get("portScanProtection")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let proxy_bypass_list = environment
        .get("proxy")
        .and_then(|p| p.get("bypassList"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let open_api_port_for_helper = open_api::active_port(&settings);
    let proxy_bridge_port = if let Some(proxy_val) = environment.get("proxy") {
        if let Some(upstream) =
            proxy_bridge::UpstreamProxy::from_json_with_entry(proxy_val, block_loopback, entry_proxy.clone())
        {
            let upstream = upstream.with_helper_bypass(open_api_port_for_helper, open_api::helper_nonce());
            if stop_on_net_err {
                let (check_host, check_port) = if let Some(ref ep) = upstream.entry {
                    (ep.host.as_str(), ep.port)
                } else {
                    (upstream.host.as_str(), upstream.port)
                };
                if !can_connect(check_host, check_port) {
                    return Err(format!(
                        "代理网关 {check_host}:{check_port} 不可达，已按配置禁止启动窗口"
                    ));
                }
            }
            Some(proxy_bridge::start_bridge(id, upstream)?)
        } else {
            None
        }
    } else {
        None
    };

    // GeoIP alignment: prefer fresh live probe, then verified matching proxyCheck,
    // or run best-effort live probe when autoGeoSync is enabled on an active proxy.
    let auto_geo_sync = fingerprint
        .get("autoGeoSync")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let geo_override = if let Some(live) = fresh_geo_probe.clone() {
        Some(live)
    } else if auto_geo_sync && proxy_enabled {
        let proxy_val = environment.get("proxy").unwrap_or(&Value::Null);
        let cached = environment
            .get("proxyCheck")
            .filter(|c| proxy_check_matches_proxy(Some(c), proxy_val))
            .cloned();
        if cached.is_some() {
            cached
        } else {
            let probed = probe_proxy_geo(proxy_val, entry_proxy).ok().map(|(geo, _)| geo);
            if probed.is_some() {
                fresh_geo_probe = probed.clone();
            }
            probed
        }
    } else {
        None
    };

    let extra_urls = if let Some(warmup_arr) = options.get("warmupUrls").and_then(Value::as_array) {
        warmup_arr
            .iter()
            .filter_map(Value::as_str)
            .map(|s| s.trim().to_string())
            .filter(|s| s.starts_with("http://") || s.starts_with("https://"))
            .collect::<Vec<_>>()
    } else {
        environment
            .get("extraUrls")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default()
    };

    let privacy_mode = settings
        .get("privacyMode")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let mut launch_homepage = homepage.to_string();
    let mut launch_extra_urls = extra_urls.clone();
    if settings
        .get("showInfoStartPage")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        if let Some(start_url) = workspace_tools::write_info_start_page(
            &profile,
            &environment,
            &fingerprint,
            geo_override.as_ref(),
            &kernel.name,
        ) {
            if !launch_homepage.is_empty() && launch_homepage != start_url {
                launch_extra_urls.insert(0, launch_homepage);
            }
            launch_homepage = start_url;
        }
    }

    // Only enable ephemeral localhost CDP when explicitly required (RPA / Mobile emulation / Custom Geolocation / Custom UA).
    // Never auto-attach CDP during normal PC Chromium browsing (avoids DevTools/iframe telemetry anomalies).
    let is_mobile_mode = matches!(
        fingerprint
            .get("osType")
            .and_then(Value::as_str)
            .unwrap_or("pc")
            .to_ascii_lowercase()
            .as_str(),
        "android" | "ios"
    );
    let is_custom_geo = fingerprint.get("geolocationMode").and_then(Value::as_str) == Some("custom")
        && fingerprint.get("geolocationLat").and_then(Value::as_f64).is_some()
        && fingerprint.get("geolocationLng").and_then(Value::as_f64).is_some();
    let has_custom_ua = !fingerprint
        .get("userAgent")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .is_empty();
    let needs_cdp_stealth = kernel.kind.engine_family() == "chromium"
        && kernel.kind != kernel_manager::KernelKind::JiepowerChromium
        && (is_mobile_mode || is_custom_geo || has_custom_ua);
    let effective_cdp = wants_cdp || needs_cdp_stealth;

    let has_explicit_launch_urls = options
        .get("startUrl")
        .and_then(Value::as_str)
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false)
        || options
            .get("warmupUrls")
            .and_then(Value::as_array)
            .map(|arr| !arr.is_empty())
            .unwrap_or(false);

    let spec = match kernel_manager::build_launch_spec(
        &kernel,
        &profile,
        id,
        &fingerprint,
        geo_override.as_ref(),
        proxy_bridge_port,
        proxy_bypass_list.as_deref(),
        &launch_homepage,
        &launch_extra_urls,
        privacy_mode,
        effective_cdp,
        &extension_paths,
        has_explicit_launch_urls,
    ) {
        Ok(s) => s,
        Err(err) => {
            proxy_bridge::stop_bridge(id);
            return Err(err);
        }
    };

    let mut command = Command::new(&spec.executable);
    command.args(&spec.args);
    for (k, v) in &spec.env {
        command.env(k, v);
    }
    let child = match command.spawn() {
        Ok(child) => child,
        Err(err) => {
            proxy_bridge::stop_bridge(id);
            return Err(err.to_string());
        }
    };
    let (pid, process_created) = match native_runtime::wait_for_root(&profile, &executable) {
        Ok(identity) => (identity.pid, identity.created),
        Err(_) => (child.id(), now()),
    };
    let (cdp_endpoint, ws_endpoint) = if effective_cdp && kernel.kind.engine_family() == "chromium" {
        match native_runtime::wait_for_devtools_info(&profile) {
            Ok(info) => {
                let http_ep = format!("http://{}", info.http);
                if needs_cdp_stealth {
                    cdp_stealth::start_stealth_keeper(
                        id,
                        &info.ws,
                        fingerprint.clone(),
                        geo_override.clone(),
                    );
                }
                if wants_cdp {
                    (Some(http_ep), Some(info.ws))
                } else {
                    (None, None)
                }
            }
            Err(err) => {
                if wants_cdp {
                    // Roll back spawned browser process & proxy bridge port on explicit CDP startup failure
                    proxy_bridge::stop_bridge(id);
                    #[cfg(target_os = "windows")]
                    {
                        use std::os::windows::process::CommandExt;
                        let _ = Command::new(win_system32_exe("taskkill.exe"))
                            .args(["/PID", &pid.to_string(), "/T", "/F"])
                            .creation_flags(0x08000000)
                            .stdout(std::process::Stdio::null())
                            .stderr(std::process::Stdio::null())
                            .status();
                    }
                    return Err(err);
                } else {
                    (None, None)
                }
            }
        }
    } else {
        (None, None)
    };
    let record = RuntimeRecord {
        environment_id: id.to_string(),
        pid,
        executable: executable.clone(),
        extension_paths: extension_paths.clone(),
        control_channel: if wants_cdp { "cdp".into() } else { "none".into() },
        cdp_endpoint: cdp_endpoint.clone(),
        ws_endpoint: ws_endpoint.clone(),
        started_at: now(),
        running: true,
        profile_path: profile,
        process_created,
    };
    state
        .0
        .lock()
        .map_err(|e| e.to_string())?
        .insert(id.to_string(), record.clone());
    {
        let _store_guard = STORE_MUTATION.lock().map_err(|_| "STORE_LOCK_POISONED")?;
        if let Ok(mut store) = read_store(app) {
            if let Some(environments) = store.get_mut("environments").and_then(Value::as_array_mut) {
                if let Some(item) = environments.iter_mut().find(|item| {
                    item.get("id").and_then(Value::as_str) == Some(record.environment_id.as_str())
                }) {
                    item["lastOpenedAt"] = Value::String(now());
                    item["updatedAt"] = Value::String(now());
                    if let Some(ref live_geo) = fresh_geo_probe {
                        item["proxyCheck"] = live_geo.clone();
                        if auto_geo_sync {
                            if let Some(fp_obj) = item.get_mut("fingerprint").and_then(Value::as_object_mut) {
                                if let Some(tz) = live_geo.get("timezone").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                                    fp_obj.insert("timezone".into(), Value::String(tz.to_string()));
                                }
                                if let Some(lang) = live_geo.get("language").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                                    fp_obj.insert("language".into(), Value::String(lang.to_string()));
                                }
                            }
                        }
                    }
                    let _ = write_store(app, &store);
                }
            }
        }
    }
    append_diagnostic_log(
        app,
        "info",
        "runtime",
        &format!(
            "Launched env={} kernel={} pid={}",
            record.environment_id, kernel.name, record.pid
        ),
    );
    Ok(
        json!({"environmentId": record.environment_id, "pid": record.pid, "executable": record.executable, "extensionPaths": record.extension_paths, "startedAt": record.started_at, "alreadyRunning": false, "controlChannel": record.control_channel, "cdpEndpoint": record.cdp_endpoint, "wsEndpoint": record.ws_endpoint}),
    )
}

fn close_environment_impl(id: &str, state: &RuntimeState) -> Result<Option<RuntimeRecord>, String> {
    if !is_safe_data_id(id) {
        return Err("ENVIRONMENT_ID_INVALID".into());
    }
    let _guard = RUNTIME_OPERATION
        .lock()
        .map_err(|_| "RUNTIME_LOCK_POISONED")?;
    // Close browser gracefully BEFORE tearing down its proxy bridge / stealth keeper
    // so Chromium/Firefox can cleanly flush open tabs, cookies, and session state.
    let close_res = native_runtime::close(id, state);
    proxy_bridge::stop_bridge(id);
    cdp_stealth::stop_stealth_keeper(id);
    close_res
}

#[tauri::command]
async fn batch_launch_environments(
    app: AppHandle,
    ids: Vec<String>,
    state: State<'_, RuntimeState>,
) -> Result<Vec<Value>, String> {
    let _ = state;
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    tauri::async_runtime::spawn_blocking(move || {
        use std::collections::VecDeque;
        use std::sync::Arc;
        let total = ids.len();
        let queue = Arc::new(Mutex::new(
            ids.into_iter().enumerate().collect::<VecDeque<(usize, String)>>(),
        ));
        let slots = Arc::new(Mutex::new(vec![Value::Null; total]));
        let worker_count = total.min(4);
        let mut workers = Vec::with_capacity(worker_count);
        for worker_idx in 0..worker_count {
            let app_clone = app.clone();
            let q = Arc::clone(&queue);
            let out = Arc::clone(&slots);
            workers.push(std::thread::spawn(move || {
                // Stagger parallel Chromium launches so disk I/O and GPU init don't spike simultaneously
                if worker_idx > 0 {
                    std::thread::sleep(std::time::Duration::from_millis((worker_idx as u64) * 250));
                }
                loop {
                    let next_item = {
                        let Ok(mut guard) = q.lock() else { break };
                        guard.pop_front()
                    };
                    let Some((idx, id)) = next_item else {
                        break;
                    };
                    let metrics = sys_metrics::collect_system_metrics(&[]);
                    let entry = if metrics.memory_percent >= 93 {
                        json!({
                            "id": id,
                            "ok": false,
                            "error": format!("宿主机内存占用已达 {}%，已自动暂停批量打开以防卡死或 GPU 崩溃", metrics.memory_percent)
                        })
                    } else {
                        let runtime_state = app_clone.state::<RuntimeState>();
                        match launch_environment_impl(&app_clone, &id, &runtime_state, None) {
                            Ok(result) => json!({"id": id, "ok": true, "result": result}),
                            Err(error) => json!({"id": id, "ok": false, "error": error}),
                        }
                    };
                    if let Ok(mut guard) = out.lock() {
                        if let Some(slot) = guard.get_mut(idx) {
                            *slot = entry;
                        }
                    }
                    std::thread::sleep(std::time::Duration::from_millis(180));
                }
            }));
        }
        for w in workers {
            let _ = w.join();
        }
        let results = slots
            .lock()
            .map(|guard| guard.iter().filter(|v| !v.is_null()).cloned().collect())
            .unwrap_or_default();
        Ok(results)
    })
    .await
    .map_err(|e| format!("批量打开任务异常: {e}"))?
}

#[tauri::command]
async fn batch_close_environments(
    app: AppHandle,
    ids: Vec<String>,
) -> Result<Vec<Value>, String> {
    let mut handles = Vec::new();
    for id in ids {
        let app_clone = app.clone();
        handles.push(std::thread::spawn(move || {
            let runtime_state = app_clone.state::<RuntimeState>();
            match close_environment_impl(&id, &runtime_state) {
                Ok(result) => json!({"id": id, "ok": true, "result": result}),
                Err(error) => json!({"id": id, "ok": false, "error": error}),
            }
        }));
    }
    let mut results = Vec::with_capacity(handles.len());
    for h in handles {
        if let Ok(val) = h.join() {
            results.push(val);
        }
    }
    Ok(results)
}

#[tauri::command]
fn batch_update_group(app: AppHandle, ids: Vec<String>, group: String) -> Result<usize, String> {
    let _store_guard = STORE_MUTATION.lock().map_err(|_| "STORE_LOCK_POISONED")?;
    let mut store = read_store(&app)?;
    let mut updated = 0usize;
    if let Some(environments) = store.get_mut("environments").and_then(Value::as_array_mut) {
        for env in environments.iter_mut() {
            if env
                .get("id")
                .and_then(Value::as_str)
                .is_some_and(|id| ids.iter().any(|target| target == id))
            {
                env["group"] = Value::String(group.clone());
                env["updatedAt"] = Value::String(now());
                updated += 1;
            }
        }
    }
    write_store(&app, &store)?;
    Ok(updated)
}

#[tauri::command]
fn batch_delete_environments(
    app: AppHandle,
    ids: Vec<String>,
    remove_profiles: Option<bool>,
    state: State<'_, RuntimeState>,
) -> Result<usize, String> {
    let _store_guard = STORE_MUTATION.lock().map_err(|_| "STORE_LOCK_POISONED")?;
    for id in &ids {
        let _ = close_environment_impl(id, &state);
    }
    let mut store = read_store(&app)?;
    let hard_delete = remove_profiles.unwrap_or(false);
    let mut removed_items = Vec::new();
    if let Some(environments) = store.get_mut("environments").and_then(Value::as_array_mut) {
        let mut kept = Vec::with_capacity(environments.len());
        for item in environments.drain(..) {
            let matched = item
                .get("id")
                .and_then(Value::as_str)
                .is_some_and(|id| ids.iter().any(|target| target == id));
            if matched {
                removed_items.push(item);
            } else {
                kept.push(item);
            }
        }
        *environments = kept;
    }
    let removed = removed_items.len();
    if hard_delete {
        write_store(&app, &store)?;
        if let Ok(base) = app_data_dir(&app) {
            for id in &ids {
                if is_safe_data_id(id) {
                    let _ = fs::remove_dir_all(base.join("profiles").join(id));
                    let _ = fs::remove_dir_all(base.join("extensions").join(id));
                }
            }
        }
    } else {
        if store.get("trash").and_then(Value::as_array).is_none() {
            store["trash"] = json!([]);
        }
        if let Some(trash) = store.get_mut("trash").and_then(Value::as_array_mut) {
            for mut item in removed_items {
                item["deletedAt"] = Value::String(now());
                trash.insert(0, item);
            }
        }
        evict_overflow_trash(&app, &mut store);
        write_store(&app, &store)?;
    }
    Ok(removed)
}

#[tauri::command]
fn list_proxy_pool(app: AppHandle) -> Result<Vec<proxy_pool::PoolProxy>, String> {
    let dir = app_data_dir(&app)?;
    Ok(proxy_pool::load_pool(&dir))
}

#[tauri::command]
fn import_proxy_pool(
    app: AppHandle,
    raw_text: String,
    default_type: Option<String>,
) -> Result<Value, String> {
    let _guard = PROXY_POOL_MUTATION
        .lock()
        .map_err(|_| "PROXY_POOL_LOCK_POISONED")?;
    let dir = app_data_dir(&app)?;
    proxy_pool::import_lines(
        &dir,
        &raw_text,
        default_type.as_deref().unwrap_or("http"),
        &now(),
    )
}

#[tauri::command]
fn delete_pool_proxy(app: AppHandle, id: String) -> Result<Vec<proxy_pool::PoolProxy>, String> {
    let _guard = PROXY_POOL_MUTATION
        .lock()
        .map_err(|_| "PROXY_POOL_LOCK_POISONED")?;
    let dir = app_data_dir(&app)?;
    proxy_pool::delete_proxy(&dir, &id)
}

#[tauri::command]
fn batch_delete_pool_proxies(app: AppHandle, ids: Vec<String>) -> Result<Vec<proxy_pool::PoolProxy>, String> {
    let _guard = PROXY_POOL_MUTATION
        .lock()
        .map_err(|_| "PROXY_POOL_LOCK_POISONED")?;
    let dir = app_data_dir(&app)?;
    proxy_pool::delete_proxies(&dir, &ids)
}

#[tauri::command]
fn update_pool_proxy(
    app: AppHandle,
    id: String,
    proxy_type: String,
    host: String,
    port: u16,
    username: String,
    password: String,
) -> Result<proxy_pool::PoolProxy, String> {
    let _guard = PROXY_POOL_MUTATION
        .lock()
        .map_err(|_| "PROXY_POOL_LOCK_POISONED")?;
    let dir = app_data_dir(&app)?;
    proxy_pool::update_proxy(&dir, &id, proxy_type, host, port, username, password)
}

#[tauri::command]
fn batch_regenerate_fingerprints(app: AppHandle, ids: Vec<String>) -> Result<usize, String> {
    let _store_guard = STORE_MUTATION.lock().map_err(|_| "STORE_LOCK_POISONED")?;
    let mut store = read_store(&app)?;
    let mut updated = 0usize;
    if let Some(environments) = store.get_mut("environments").and_then(Value::as_array_mut) {
        for env in environments.iter_mut() {
            let matched = env
                .get("id")
                .and_then(Value::as_str)
                .is_some_and(|id| ids.iter().any(|t| t == id));
            if !matched {
                continue;
            }
            let prev_fp = env.get("fingerprint").cloned().unwrap_or_else(default_fingerprint);
            let os = prev_fp.get("os").and_then(Value::as_str).unwrap_or("windows");
            let mut next_fp = persona::generate_persona_fingerprint(Some(os));
            for preserve_key in [
                "engineType",
                "kernelId",
                "osType",
                "autoGeoSync",
                "timezone",
                "language",
                "webRtcMode",
                "portScanProtection",
                "portScanWhitelist",
                "openWidth",
                "openHeight",
                "startMaximized",
                "rememberWindowBounds",
                "enableHelperExtension",
                "enableAutoFill",
                "disableNotifications",
            ] {
                if let Some(v) = prev_fp.get(preserve_key) {
                    next_fp[preserve_key] = v.clone();
                }
            }
            env["fingerprint"] = next_fp;
            env["updatedAt"] = Value::String(now());
            updated += 1;
        }
    }
    write_store(&app, &store)?;
    append_diagnostic_log(&app, "info", "batch", &format!("Batch regenerated fingerprints for {updated} environments"));
    Ok(updated)
}

#[tauri::command]
fn batch_clear_caches(app: AppHandle, ids: Vec<String>) -> Result<Value, String> {
    let base = app_data_dir(&app)?;
    let mut cleaned_envs = 0usize;
    let mut total_items = 0usize;
    for id in &ids {
        if !is_safe_data_id(id) {
            continue;
        }
        let profile = base.join("profiles").join(id);
        if let Ok(res) = cookie_manager::clear_profile_cache(&profile) {
            cleaned_envs += 1;
            total_items += res.get("count").and_then(Value::as_u64).unwrap_or(0) as usize;
        }
    }
    Ok(json!({ "environments": cleaned_envs, "items": total_items }))
}

#[tauri::command]
async fn probe_open_api_health(app: AppHandle) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let store = read_store(&app).unwrap_or_else(|_| default_store());
        let fallback = default_settings();
        let settings = store.get("settings").unwrap_or(&fallback);
        let status = open_api::current_status(settings);
        if !status.running {
            return Err("Local Open API 当前未启动，请先点击「启动服务」".into());
        }
        let url = format!("http://127.0.0.1:{}/health", status.port);
        let started = std::time::Instant::now();
        let cfg = ureq::Agent::config_builder()
            .timeout_global(Some(std::time::Duration::from_secs(3)))
            .http_status_as_error(false)
            .build();
        let agent: ureq::Agent = cfg.into();
        let mut req = agent.get(&url);
        if status.require_auth && !status.token.is_empty() {
            req = req.header("x-api-key", &status.token);
        }
        let mut resp = req.call().map_err(|e| format!("无法连接 {url}: {e}"))?;
        let code = resp.status().as_u16();
        let body = resp.body_mut().read_to_string().unwrap_or_default();
        let latency_ms = started.elapsed().as_millis() as u64;
        let parsed: Value = serde_json::from_str(&body).unwrap_or_else(|_| json!({"raw": body}));
        Ok(json!({
            "ok": (200..300).contains(&code) && parsed.get("success").and_then(Value::as_bool) == Some(true),
            "statusCode": code,
            "latencyMs": latency_ms,
            "endpoint": status.endpoint,
            "data": parsed.get("data").cloned().unwrap_or(json!({}))
        }))
    })
    .await
    .map_err(|e| format!("Open API 探测线程异常: {e}"))?
}

#[tauri::command]
fn open_path_in_explorer(app: AppHandle, path: String) -> Result<(), String> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err("路径为空".into());
    }
    if trimmed.starts_with(r"\\") || trimmed.starts_with("//") {
        return Err("安全拦截：不允许通过资源管理器打开 UNC 网络共享路径".into());
    }
    let p = PathBuf::from(trimmed);
    if !p.exists() {
        return Err(format!("路径不存在：{trimmed}"));
    }
    let canon = fs::canonicalize(&p).map_err(|e| format!("无法解析路径: {e}"))?;
    let dir = if canon.is_file() {
        canon.parent().unwrap_or(&canon).to_path_buf()
    } else {
        canon
    };
    let mut allowed_roots = Vec::new();
    if let Ok(base) = app_data_dir(&app) {
        if let Ok(c) = fs::canonicalize(&base) {
            allowed_roots.push(c);
        }
        let store = read_store(&app).unwrap_or_else(|_| default_store());
        let fallback = default_settings();
        let settings = store.get("settings").unwrap_or(&fallback);
        for k in kernel_manager::discover_kernels(&base, settings) {
            if let Some(parent) = PathBuf::from(&k.executable).parent() {
                if let Ok(c) = fs::canonicalize(parent) {
                    allowed_roots.push(c);
                }
            }
        }
        if let Some(items) = settings.get("extensionItems").and_then(Value::as_array) {
            for item in items {
                if let Some(ep) = item.get("path").and_then(Value::as_str) {
                    if let Ok(c) = fs::canonicalize(ep) {
                        allowed_roots.push(c);
                    }
                }
            }
        }
    }
    if !allowed_roots.is_empty() && !allowed_roots.iter().any(|r| dir.starts_with(r)) {
        return Err("安全拦截：仅允许打开应用数据、已注册内核或已导入扩展所在目录".into());
    }
    #[cfg(target_os = "windows")]
    {
        Command::new(win_system32_exe("explorer.exe"))
            .arg(&dir)
            .spawn()
            .map_err(|e| format!("打开资源管理器失败: {e}"))?;
    }
    Ok(())
}

#[tauri::command]
fn check_extensions_health(app: AppHandle) -> Result<HashMap<String, bool>, String> {
    let store = read_store(&app)?;
    let fallback = default_settings();
    let settings = store.get("settings").unwrap_or(&fallback);
    let mut map = HashMap::new();
    if let Some(items) = settings.get("extensionItems").and_then(Value::as_array) {
        for item in items {
            if let Some(p) = item.get("path").and_then(Value::as_str) {
                map.insert(p.to_string(), PathBuf::from(p).join("manifest.json").exists());
            }
        }
    }
    if let Some(paths) = settings.get("extensionPaths").and_then(Value::as_array) {
        for p in paths.iter().filter_map(Value::as_str) {
            map.insert(p.to_string(), PathBuf::from(p).join("manifest.json").exists());
        }
    }
    Ok(map)
}

#[tauri::command]
async fn check_pool_proxy(app: AppHandle, id: String) -> Result<proxy_pool::PoolProxy, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let dir = app_data_dir(&app)?;
        let target = {
            let _guard = PROXY_POOL_MUTATION
                .lock()
                .map_err(|_| "PROXY_POOL_LOCK_POISONED")?;
            let pool = proxy_pool::load_pool(&dir);
            pool.into_iter()
                .find(|p| p.id == id)
                .ok_or("Proxy not found in pool")?
        };
        let proxy_val = json!({
            "enabled": true,
            "type": target.proxy_type,
            "host": target.host,
            "port": target.port,
            "username": target.username,
            "password": target.password
        });
        // Run slow network I/O outside PROXY_POOL_MUTATION lock so N checks run truly in parallel!
        let entry = entry_proxy_from_app(&app);
        let entry_desc = entry
            .as_ref()
            .map(|e| format!("{}://{}:{}", e.kind, e.host, e.port))
            .unwrap_or_else(|| "direct".to_string());
        let probe_res = probe_proxy_geo(&proxy_val, entry);

        let _guard = PROXY_POOL_MUTATION
            .lock()
            .map_err(|_| "PROXY_POOL_LOCK_POISONED")?;
        let mut pool = proxy_pool::load_pool(&dir);
        let idx = pool
            .iter()
            .position(|p| p.id == id)
            .ok_or("Proxy not found in pool")?;
        match probe_res {
            Ok((geo, elapsed_ms)) => {
                let item = &mut pool[idx];
                item.exit_ip = geo.get("ip").and_then(Value::as_str).unwrap_or("").to_string();
                item.country = geo.get("country").and_then(Value::as_str).unwrap_or("").to_string();
                item.country_code = geo.get("countryCode").and_then(Value::as_str).unwrap_or("").to_string();
                item.city = geo.get("city").and_then(Value::as_str).unwrap_or("").to_string();
                item.timezone = geo.get("timezone").and_then(Value::as_str).unwrap_or("").to_string();
                item.language = geo.get("language").and_then(Value::as_str).unwrap_or("").to_string();
                item.org = geo.get("org").and_then(Value::as_str).unwrap_or("").to_string();
                item.ip_type = geo.get("ipType").and_then(Value::as_str).unwrap_or("").to_string();
                item.latency_ms = Some(elapsed_ms);
                item.status = "ok".to_string();
                item.last_error.clear();
                item.checked_at = now();
                let updated = item.clone();
                proxy_pool::save_pool(&dir, &pool)?;
                Ok(updated)
            }
            Err(err) => {
                append_diagnostic_log(
                    &app,
                    "warn",
                    "proxy_pool",
                    &format!(
                        "Proxy check failed ({}://{}:{} via {}): {}",
                        target.proxy_type, target.host, target.port, entry_desc, err
                    ),
                );
                let item = &mut pool[idx];
                item.status = "error".to_string();
                item.last_error = err.clone();
                item.checked_at = now();
                let _ = proxy_pool::save_pool(&dir, &pool);
                Err(err)
            }
        }
    })
    .await
    .map_err(|e| format!("代理检测线程异常: {e}"))?
}

#[tauri::command]
fn assign_proxy_to_environments(
    app: AppHandle,
    proxy_id: String,
    environment_ids: Vec<String>,
) -> Result<usize, String> {
    let dir = app_data_dir(&app)?;
    let pool = proxy_pool::load_pool(&dir);
    let proxy = pool
        .into_iter()
        .find(|p| p.id == proxy_id)
        .ok_or("Proxy not found in pool")?;

    let _store_guard = STORE_MUTATION.lock().map_err(|_| "STORE_LOCK_POISONED")?;
    let mut store = read_store(&app)?;
    let mut updated = 0usize;
    if let Some(environments) = store.get_mut("environments").and_then(Value::as_array_mut) {
        for env in environments.iter_mut() {
            if env
                .get("id")
                .and_then(Value::as_str)
                .is_some_and(|id| environment_ids.iter().any(|target| target == id))
            {
                env["proxy"] = json!({
                    "enabled": true,
                    "type": proxy.proxy_type,
                    "host": proxy.host,
                    "port": proxy.port,
                    "username": proxy.username,
                    "password": proxy.password
                });
                if !proxy.exit_ip.is_empty() && !proxy.timezone.is_empty() {
                    let p_key = proxy_identity_key(&env["proxy"]);
                    env["proxyCheck"] = json!({
                        "ip": proxy.exit_ip,
                        "country": proxy.country,
                        "countryCode": proxy.country_code,
                        "region": "",
                        "city": proxy.city,
                        "timezone": proxy.timezone,
                        "language": proxy.language,
                        "org": proxy.org,
                        "ipType": proxy.ip_type,
                        "proxyKey": p_key,
                        "checkedAt": proxy.checked_at
                    });
                    if env
                        .get("fingerprint")
                        .and_then(|fp| fp.get("autoGeoSync"))
                        .and_then(Value::as_bool)
                        .unwrap_or(true)
                    {
                        if let Some(fp) = env.get_mut("fingerprint").and_then(Value::as_object_mut) {
                            if !proxy.timezone.is_empty() {
                                fp.insert("timezone".into(), Value::String(proxy.timezone.clone()));
                            }
                            if !proxy.language.is_empty() {
                                fp.insert("language".into(), Value::String(proxy.language.clone()));
                            }
                        }
                    }
                } else if let Some(obj) = env.as_object_mut() {
                    obj.remove("proxyCheck");
                }
                env["updatedAt"] = Value::String(now());
                updated += 1;
            }
        }
    }
    write_store(&app, &store)?;
    Ok(updated)
}

#[tauri::command]
fn auto_assign_unused_proxies(
    app: AppHandle,
    environment_ids: Vec<String>,
) -> Result<Value, String> {
    let dir = app_data_dir(&app)?;
    let _store_guard = STORE_MUTATION.lock().map_err(|_| "STORE_LOCK_POISONED")?;
    let mut store = read_store(&app)?;
    let used_keys: HashSet<String> = store
        .get("environments")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|e| {
            let id = e.get("id").and_then(Value::as_str).unwrap_or("");
            !environment_ids.iter().any(|t| t == id)
        })
        .filter_map(|e| {
            let p = e.get("proxy")?;
            if p.get("enabled").and_then(Value::as_bool) != Some(true) {
                return None;
            }
            let h = p.get("host").and_then(Value::as_str)?.trim().to_ascii_lowercase();
            let port = p.get("port").and_then(Value::as_u64)?;
            Some(format!("{h}:{port}"))
        })
        .collect();

    let mut available: Vec<proxy_pool::PoolProxy> = proxy_pool::load_pool(&dir)
        .into_iter()
        .filter(|p| {
            p.status != "error"
                && !used_keys.contains(&format!("{}:{}", p.host.trim().to_ascii_lowercase(), p.port))
        })
        .collect();
    // Prefer already-verified ("ok") proxies first
    available.sort_by_key(|p| if p.status == "ok" { 0 } else { 1 });

    let mut assigned = 0usize;
    let mut cursor = 0usize;
    if let Some(environments) = store.get_mut("environments").and_then(Value::as_array_mut) {
        for env in environments.iter_mut() {
            let matched = env
                .get("id")
                .and_then(Value::as_str)
                .is_some_and(|id| environment_ids.iter().any(|t| t == id));
            if !matched {
                continue;
            }
            let Some(proxy) = available.get(cursor) else {
                break;
            };
            cursor += 1;
            env["proxy"] = json!({
                "enabled": true,
                "type": proxy.proxy_type,
                "host": proxy.host,
                "port": proxy.port,
                "username": proxy.username,
                "password": proxy.password
            });
            if !proxy.exit_ip.is_empty() && !proxy.timezone.is_empty() {
                let p_key = proxy_identity_key(&env["proxy"]);
                env["proxyCheck"] = json!({
                    "ip": proxy.exit_ip,
                    "country": proxy.country,
                    "countryCode": proxy.country_code,
                    "region": "",
                    "city": proxy.city,
                    "timezone": proxy.timezone,
                    "language": proxy.language,
                    "org": proxy.org,
                    "ipType": proxy.ip_type,
                    "proxyKey": p_key,
                    "checkedAt": proxy.checked_at
                });
                if env
                    .get("fingerprint")
                    .and_then(|fp| fp.get("autoGeoSync"))
                    .and_then(Value::as_bool)
                    .unwrap_or(true)
                {
                    if let Some(fp) = env.get_mut("fingerprint").and_then(Value::as_object_mut) {
                        if !proxy.timezone.is_empty() {
                            fp.insert("timezone".into(), Value::String(proxy.timezone.clone()));
                        }
                        if !proxy.language.is_empty() {
                            fp.insert("language".into(), Value::String(proxy.language.clone()));
                        }
                    }
                }
            } else if let Some(obj) = env.as_object_mut() {
                obj.remove("proxyCheck");
            }
            env["updatedAt"] = Value::String(now());
            assigned += 1;
        }
    }
    write_store(&app, &store)?;
    Ok(json!({
        "assigned": assigned,
        "requested": environment_ids.len(),
        "remainingUnused": available.len().saturating_sub(assigned)
    }))
}

#[tauri::command]
fn clear_environment_cookies(app: AppHandle, id: String) -> Result<usize, String> {
    if !is_safe_data_id(&id) {
        return Err("ENVIRONMENT_ID_INVALID".into());
    }
    let profile = app_data_dir(&app)?.join("profiles").join(&id);
    Ok(cookie_manager::clear_profile_cookies(&profile))
}

#[tauri::command]
fn import_environment_cookies(app: AppHandle, id: String, raw_text: String) -> Result<Value, String> {
    if !is_safe_data_id(&id) {
        return Err("ENVIRONMENT_ID_INVALID".into());
    }
    let profile = app_data_dir(&app)?.join("profiles").join(&id);
    cookie_manager::import_cookies(&profile, &raw_text)
}

#[tauri::command]
fn export_environment_cookies(app: AppHandle, id: String) -> Result<Value, String> {
    if !is_safe_data_id(&id) {
        return Err("ENVIRONMENT_ID_INVALID".into());
    }
    let profile = app_data_dir(&app)?.join("profiles").join(&id);
    cookie_manager::export_cookies(&profile)
}

#[tauri::command]
fn arrange_windows(state: State<'_, RuntimeState>) -> Result<usize, String> {
    let active = native_runtime::verified_records(&state)?;
    let pids: Vec<u32> = active.iter().map(|r| r.pid).collect();
    if pids.is_empty() {
        return Ok(0);
    }
    open_api::arrange_windows_grid(&pids, 0, 0, 0)
}

#[tauri::command]
fn batch_create_environments(
    app: AppHandle,
    count: usize,
    prefix: String,
    group: String,
    os: String,
    engine_type: String,
    use_proxy_pool: bool,
) -> Result<usize, String> {
    let n = count.clamp(1, 500);
    let dir = app_data_dir(&app)?;
    let _store_guard = STORE_MUTATION.lock().map_err(|_| "STORE_LOCK_POISONED")?;
    let mut store = read_store(&app)?;
    // Prevent accidental multi-account IP collision: only allocate unused proxies 1-to-1!
    let available_pool: Vec<proxy_pool::PoolProxy> = if use_proxy_pool {
        let used_keys: HashSet<String> = store
            .get("environments")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|e| {
                let p = e.get("proxy")?;
                if p.get("enabled").and_then(Value::as_bool) != Some(true) {
                    return None;
                }
                let h = p.get("host").and_then(Value::as_str)?.trim().to_ascii_lowercase();
                let port = p.get("port").and_then(Value::as_u64)?;
                Some(format!("{h}:{port}"))
            })
            .collect();
        proxy_pool::load_pool(&dir)
            .into_iter()
            .filter(|p| !used_keys.contains(&format!("{}:{}", p.host.trim().to_ascii_lowercase(), p.port)))
            .collect()
    } else {
        Vec::new()
    };
    let clean_prefix = if prefix.trim().is_empty() { "窗口" } else { prefix.trim() };
    let clean_group = if group.trim().is_empty() { "默认分组" } else { group.trim() };
    let clean_os = if os == "macos" { "macos" } else { "windows" };
    let clean_engine = if engine_type == "firefox" { "firefox" } else { "chromium" };

    let default_hp = store
        .get("settings")
        .and_then(|st| st.get("defaultHomepage"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
        .filter(|u| u.starts_with("http://") || u.starts_with("https://"))
        .unwrap_or_else(|| "https://www.browserscan.net".to_string());

    let mut created = 0usize;
    for i in 0..n {
        if enforce_environment_limit(&store).is_err() {
            break;
        }
        let mut fp = persona::generate_persona_fingerprint(Some(clean_os));
        fp["engineType"] = json!(clean_engine);
        let proxy = if let Some(p) = available_pool.get(i) {
            json!({
                "enabled": true,
                "type": p.proxy_type,
                "host": p.host,
                "port": p.port,
                "username": p.username,
                "password": p.password
            })
        } else {
            json!({"enabled": false, "type": "socks5", "host": "", "port": 0, "username": "", "password": ""})
        };
        let input = json!({
            "name": format!("{clean_prefix}-{}", i + 1),
            "group": clean_group,
            "homepage": default_hp,
            "proxy": proxy,
            "fingerprint": fp
        });
        let item = ensure_environment_defaults(&input);
        if let Some(environments) = store.get_mut("environments").and_then(Value::as_array_mut) {
            environments.push(item);
            created += 1;
        }
    }
    if created > 0 {
        write_store(&app, &store)?;
    }
    append_diagnostic_log(&app, "info", "batch", &format!("Batch created {created} environments (prefix={clean_prefix})"));
    Ok(created)
}

#[tauri::command]
fn import_environments_csv(app: AppHandle, csv_text: String) -> Result<Value, String> {
    let records = workspace_tools::parse_csv_records(&csv_text);
    let mut iter = records.into_iter();
    let Some(raw_headers) = iter.next() else {
        return Err("CSV 内容为空".into());
    };
    let headers: Vec<String> = raw_headers
        .into_iter()
        .map(|h| h.trim().trim_start_matches('\u{feff}').to_ascii_lowercase())
        .collect();
    let idx_of = |keys: &[&str]| -> Option<usize> {
        headers.iter().position(|h| keys.iter().any(|k| h == k))
    };
    let i_name = idx_of(&["name", "窗口名称", "名称"]);
    let i_group = idx_of(&["group", "分组"]);
    let i_platform = idx_of(&["platform", "平台"]);
    let i_homepage = idx_of(&["homepage", "url", "网址"]);
    let i_ptype = idx_of(&["proxytype", "proxy_type", "代理协议"]);
    let i_phost = idx_of(&["proxyhost", "proxy_host", "代理主机"]);
    let i_pport = idx_of(&["proxyport", "proxy_port", "代理端口"]);
    let i_puser = idx_of(&["proxyusername", "proxy_user", "代理账号"]);
    let i_ppass = idx_of(&["proxypassword", "proxy_pass", "代理密码"]);
    let i_auser = idx_of(&["accountusername", "account", "账号"]);
    let i_apass = idx_of(&["accountpassword", "password", "密码"]);
    let i_2fa = idx_of(&["twofactorsecret", "twofasecret", "2fa"]);
    let i_notes = idx_of(&["notes", "备注"]);

    let _store_guard = STORE_MUTATION.lock().map_err(|_| "STORE_LOCK_POISONED")?;
    let mut store = read_store(&app)?;
    let mut imported = 0usize;
    let mut skipped = 0usize;
    for (row_idx, cols) in iter.enumerate() {
        if enforce_environment_limit(&store).is_err() {
            skipped += 1;
            continue;
        }
        let get = |idx: Option<usize>| -> String {
            idx.and_then(|i| cols.get(i)).map(|s| s.trim().to_string()).unwrap_or_default()
        };
        let name = {
            let n = get(i_name);
            if n.is_empty() { format!("导入窗口-{}", row_idx + 1) } else { n }
        };
        let phost = get(i_phost);
        let pport = get(i_pport).parse::<u16>().unwrap_or(0);
        let proxy_enabled = !phost.is_empty() && pport > 0;
        let ptype = {
            let t = get(i_ptype).to_ascii_lowercase();
            if matches!(t.as_str(), "http" | "https" | "socks5") { t } else { "socks5".into() }
        };
        let group_val = {
            let g = get(i_group);
            if g.is_empty() { "默认分组".to_string() } else { g }
        };
        let homepage_val = {
            let u = get(i_homepage);
            if u.starts_with("http://") || u.starts_with("https://") {
                u
            } else {
                "https://www.browserscan.net".to_string()
            }
        };
        let two_fa = get(i_2fa);
        let input = json!({
            "name": name,
            "group": group_val,
            "platform": get(i_platform),
            "homepage": homepage_val,
            "accountUsername": get(i_auser),
            "accountPassword": get(i_apass),
            "twoFaSecret": two_fa,
            "notes": get(i_notes),
            "proxy": {
                "enabled": proxy_enabled,
                "type": ptype,
                "host": phost,
                "port": pport,
                "username": get(i_puser),
                "password": get(i_ppass)
            },
            "fingerprint": persona::generate_persona_fingerprint(Some("windows"))
        });
        let item = ensure_environment_defaults(&input);
        if let Some(environments) = store.get_mut("environments").and_then(Value::as_array_mut) {
            environments.push(item);
            imported += 1;
        } else {
            skipped += 1;
        }
    }
    if imported > 0 {
        write_store(&app, &store)?;
    }
    append_diagnostic_log(&app, "info", "csv", &format!("Imported {imported} environments from CSV (skipped {skipped})"));
    Ok(json!({"imported": imported, "skipped": skipped}))
}

#[tauri::command]
fn export_environments_csv(app: AppHandle) -> Result<String, String> {
    let store = read_store(&app)?;
    let envs = store.get("environments").and_then(Value::as_array).cloned().unwrap_or_default();
    let mut out = String::from("name,group,platform,homepage,proxyType,proxyHost,proxyPort,proxyUsername,proxyPassword,accountUsername,accountPassword,twoFaSecret,notes\n");
    for e in envs {
        let s = |k: &str| e.get(k).and_then(Value::as_str).unwrap_or("");
        let p = e.get("proxy");
        let ps = |k: &str| p.and_then(|v| v.get(k)).and_then(Value::as_str).unwrap_or("");
        let pport = p.and_then(|v| v.get("port")).and_then(Value::as_u64).unwrap_or(0);
        let two_fa = {
            let v = s("twoFaSecret");
            if v.is_empty() { s("twoFactorSecret") } else { v }
        };
        let row = [
            s("name").to_string(),
            s("group").to_string(),
            s("platform").to_string(),
            s("homepage").to_string(),
            ps("type").to_string(),
            ps("host").to_string(),
            if pport > 0 { pport.to_string() } else { String::new() },
            ps("username").to_string(),
            ps("password").to_string(),
            s("accountUsername").to_string(),
            s("accountPassword").to_string(),
            two_fa.to_string(),
            s("notes").to_string(),
        ];
        out.push_str(&row.iter().map(|c| workspace_tools::csv_escape(c)).collect::<Vec<_>>().join(","));
        out.push('\n');
    }
    Ok(out)
}

#[tauri::command]
fn list_trash_environments(app: AppHandle) -> Result<Vec<Value>, String> {
    let store = read_store(&app)?;
    Ok(store.get("trash").and_then(Value::as_array).cloned().unwrap_or_default())
}

#[tauri::command]
fn restore_trash_environments(app: AppHandle, ids: Vec<String>) -> Result<usize, String> {
    let _store_guard = STORE_MUTATION.lock().map_err(|_| "STORE_LOCK_POISONED")?;
    let mut store = read_store(&app)?;
    let mut restored = Vec::new();
    if let Some(trash) = store.get_mut("trash").and_then(Value::as_array_mut) {
        let mut kept = Vec::with_capacity(trash.len());
        for mut item in trash.drain(..) {
            let matched = item.get("id").and_then(Value::as_str).is_some_and(|id| ids.iter().any(|t| t == id));
            if matched {
                if let Some(obj) = item.as_object_mut() {
                    obj.remove("deletedAt");
                }
                restored.push(item);
            } else {
                kept.push(item);
            }
        }
        *trash = kept;
    }
    let count = restored.len();
    if let Some(envs) = store.get_mut("environments").and_then(Value::as_array_mut) {
        for item in restored {
            envs.insert(0, item);
        }
    }
    write_store(&app, &store)?;
    append_diagnostic_log(&app, "info", "trash", &format!("Restored {count} environments from Recycle Bin"));
    Ok(count)
}

#[tauri::command]
fn purge_trash_environments(app: AppHandle, ids: Vec<String>) -> Result<usize, String> {
    let _store_guard = STORE_MUTATION.lock().map_err(|_| "STORE_LOCK_POISONED")?;
    let mut store = read_store(&app)?;
    let mut purged_ids = Vec::new();
    if let Some(trash) = store.get_mut("trash").and_then(Value::as_array_mut) {
        let mut kept = Vec::with_capacity(trash.len());
        for item in trash.drain(..) {
            let id_opt = item.get("id").and_then(Value::as_str).map(ToOwned::to_owned);
            let matched = ids.is_empty() || id_opt.as_ref().is_some_and(|id| ids.iter().any(|t| t == id));
            if matched {
                if let Some(id) = id_opt {
                    purged_ids.push(id);
                }
            } else {
                kept.push(item);
            }
        }
        *trash = kept;
    }
    write_store(&app, &store)?;
    if let Ok(base) = app_data_dir(&app) {
        for id in &purged_ids {
            if is_safe_data_id(id) {
                let _ = fs::remove_dir_all(base.join("profiles").join(id));
                let _ = fs::remove_dir_all(base.join("extensions").join(id));
            }
        }
    }
    append_diagnostic_log(&app, "info", "trash", &format!("Permanently purged {} environments", purged_ids.len()));
    Ok(purged_ids.len())
}

#[tauri::command]
fn delete_failed_pool_proxies(app: AppHandle) -> Result<Vec<proxy_pool::PoolProxy>, String> {
    let _guard = PROXY_POOL_MUTATION.lock().map_err(|_| "PROXY_POOL_LOCK_POISONED")?;
    let dir = app_data_dir(&app)?;
    let mut pool = proxy_pool::load_pool(&dir);
    pool.retain(|p| p.status != "error");
    proxy_pool::save_pool(&dir, &pool)?;
    Ok(pool)
}

#[tauri::command]
fn clear_diagnostics_logs(app: AppHandle) -> Result<(), String> {
    let _guard = LOG_MUTATION.lock().map_err(|_| "LOG_LOCK_POISONED")?;
    let path = log_path(&app)?;
    fs::write(&path, "").map_err(|e| e.to_string())
}

#[tauri::command]
fn install_extension_item(app: AppHandle, source_path: String) -> Result<Value, String> {
    let dir = app_data_dir(&app)?;
    let (ext_id, name, resolved_dir) = workspace_tools::install_extension_source(&dir, &source_path)?;
    let _store_guard = STORE_MUTATION.lock().map_err(|_| "STORE_LOCK_POISONED")?;
    let mut store = read_store(&app)?;
    let fallback = default_settings();
    let mut settings = store.get("settings").cloned().unwrap_or(fallback);
    if settings.get("extensionItems").and_then(Value::as_array).is_none() {
        settings["extensionItems"] = json!([]);
    }
    let item = json!({
        "id": ext_id,
        "name": name,
        "path": resolved_dir.to_string_lossy().to_string(),
        "enabled": true,
        "addedAt": now()
    });
    if let Some(arr) = settings.get_mut("extensionItems").and_then(Value::as_array_mut) {
        arr.push(item.clone());
    }
    store["settings"] = settings;
    write_store(&app, &store)?;
    append_diagnostic_log(&app, "info", "extensions", &format!("Installed extension '{name}'"));
    Ok(item)
}

#[tauri::command]
fn get_open_api_logs() -> Vec<open_api::OpenApiRequestLog> {
    open_api::get_request_logs()
}

#[tauri::command]
fn clear_open_api_logs() {
    open_api::clear_request_logs();
}

#[tauri::command]
fn get_window_sync_status() -> window_sync::WindowSyncStatus {
    window_sync::get_status()
}

#[tauri::command]
fn start_window_sync(
    app: AppHandle,
    master_id: String,
    slave_ids: Vec<String>,
    sync_mouse: Option<bool>,
    sync_keyboard: Option<bool>,
    humanize_delay_ms: Option<u32>,
    humanize_offset_px: Option<i32>,
    state: State<'_, RuntimeState>,
) -> Result<window_sync::WindowSyncStatus, String> {
    let active = native_runtime::verified_records(&state)?;
    let master = active
        .iter()
        .find(|r| r.environment_id == master_id)
        .ok_or("主控窗口未运行，请先打开主控窗口")?;
    let slaves: Vec<(String, u32)> = active
        .iter()
        .filter(|r| r.environment_id != master_id && slave_ids.iter().any(|s| s == &r.environment_id))
        .map(|r| (r.environment_id.clone(), r.pid))
        .collect();
    let st = window_sync::start_sync(
        master_id.clone(),
        master.pid,
        slaves,
        sync_mouse.unwrap_or(true),
        sync_keyboard.unwrap_or(true),
        humanize_delay_ms.unwrap_or(45),
        humanize_offset_px.unwrap_or(3),
    )?;
    append_diagnostic_log(
        &app,
        "info",
        "sync",
        &format!(
            "Started Window Sync: master={master_id} slaves={} jitter={}ms/{}px",
            st.slave_count, st.humanize_delay_ms, st.humanize_offset_px
        ),
    );
    Ok(st)
}

#[tauri::command]
async fn dispatch_sync_texts(
    app: AppHandle,
    ids: Vec<String>,
    lines: Vec<String>,
    char_delay_ms: Option<u32>,
) -> Result<usize, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<RuntimeState>();
        let active = native_runtime::verified_records(&state)?;
        let mut pid_texts: Vec<(u32, String)> = Vec::new();
        for (i, env_id) in ids.iter().enumerate() {
            let Some(line) = lines.get(i).map(|s| s.trim()).filter(|s| !s.is_empty()) else {
                continue;
            };
            if let Some(rec) = active.iter().find(|r| &r.environment_id == env_id) {
                pid_texts.push((rec.pid, line.to_string()));
            }
        }
        if pid_texts.is_empty() {
            return Err("没有匹配到运行中的目标窗口或有效文本行".into());
        }
        window_sync::dispatch_texts(pid_texts, char_delay_ms.unwrap_or(45))
    })
    .await
    .map_err(|e| format!("文本分发任务异常: {e}"))?
}

#[tauri::command]
async fn warmup_environment(app: AppHandle, id: String) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let store = read_store(&app)?;
        let env = store
            .get("environments")
            .and_then(Value::as_array)
            .and_then(|arr| arr.iter().find(|e| e.get("id").and_then(Value::as_str) == Some(id.as_str())))
            .ok_or("environment not found")?;
        let lang = env
            .get("proxyCheck")
            .and_then(|c| c.get("language"))
            .and_then(Value::as_str)
            .or_else(|| env.get("fingerprint").and_then(|f| f.get("language")).and_then(Value::as_str))
            .unwrap_or("en-US")
            .to_ascii_lowercase();
        let (start_url, extra) = if lang.starts_with("ja") {
            ("https://ja.wikipedia.org/wiki/%E3%83%A1%E3%82%A4%E3%83%B3%E3%83%9A%E3%83%BC%E3%82%B8", vec!["https://www.yahoo.co.jp", "https://www3.nhk.or.jp/news/"])
        } else if lang.starts_with("zh") {
            ("https://zh.wikipedia.org/wiki/Wikipedia:%E9%A6%96%E9%A1%B5", vec!["https://www.bing.com", "https://news.ycombinator.com"])
        } else if lang.starts_with("de") {
            ("https://de.wikipedia.org/wiki/Wikipedia:Hauptseite", vec!["https://www.dw.com", "https://www.bing.com"])
        } else {
            ("https://en.wikipedia.org/wiki/Main_Page", vec!["https://www.bbc.com", "https://www.reuters.com"])
        };
        let state = app.state::<RuntimeState>();
        let opts = json!({
            "startUrl": start_url,
            "warmupUrls": extra
        });
        launch_environment_impl(&app, &id, &state, Some(&opts))
    })
    .await
    .map_err(|e| format!("环境预热任务异常: {e}"))?
}

#[tauri::command]
fn stop_window_sync(app: AppHandle) -> window_sync::WindowSyncStatus {
    let st = window_sync::stop_sync();
    append_diagnostic_log(&app, "info", "sync", "Stopped Window Sync");
    st
}

#[tauri::command]
fn get_open_api_status(app: AppHandle) -> Result<open_api::OpenApiStatus, String> {
    let store = read_store(&app)?;
    let fallback = default_settings();
    let settings = store.get("settings").unwrap_or(&fallback);
    Ok(open_api::current_status(settings))
}

#[tauri::command]
fn start_open_api(app: AppHandle) -> Result<open_api::OpenApiStatus, String> {
    let _store_guard = STORE_MUTATION.lock().map_err(|_| "STORE_LOCK_POISONED")?;
    let mut store = read_store(&app)?;
    let fallback = default_settings();
    let mut settings = store.get("settings").cloned().unwrap_or(fallback);
    if settings
        .get("openApiToken")
        .and_then(Value::as_str)
        .unwrap_or("")
        .is_empty()
    {
        settings["openApiToken"] = json!(generate_open_api_token());
    }
    settings["openApiEnabled"] = json!(true);
    store["settings"] = settings.clone();
    write_store(&app, &store)?;
    open_api::start_server(app, &settings)
}

#[tauri::command]
fn stop_open_api(app: AppHandle) -> Result<open_api::OpenApiStatus, String> {
    let _store_guard = STORE_MUTATION.lock().map_err(|_| "STORE_LOCK_POISONED")?;
    let mut store = read_store(&app)?;
    let fallback = default_settings();
    let mut settings = store.get("settings").cloned().unwrap_or(fallback);
    settings["openApiEnabled"] = json!(false);
    store["settings"] = settings.clone();
    write_store(&app, &store)?;
    open_api::stop_server();
    Ok(open_api::current_status(&settings))
}

#[tauri::command]
fn regenerate_open_api_token(app: AppHandle) -> Result<open_api::OpenApiStatus, String> {
    let _store_guard = STORE_MUTATION.lock().map_err(|_| "STORE_LOCK_POISONED")?;
    let mut store = read_store(&app)?;
    let fallback = default_settings();
    let mut settings = store.get("settings").cloned().unwrap_or(fallback);
    settings["openApiToken"] = json!(generate_open_api_token());
    store["settings"] = settings.clone();
    write_store(&app, &store)?;
    if open_api::current_status(&settings).running {
        open_api::start_server(app, &settings)
    } else {
        Ok(open_api::current_status(&settings))
    }
}

#[tauri::command]
fn clear_environment_cache(app: AppHandle, id: String) -> Result<Value, String> {
    if !is_safe_data_id(&id) {
        return Err("ENVIRONMENT_ID_INVALID".into());
    }
    let profile = app_data_dir(&app)?.join("profiles").join(&id);
    cookie_manager::clear_profile_cache(&profile)
}

#[tauri::command]
async fn test_page_translate(
    app: AppHandle,
    sample_text: String,
    target_lang: Option<String>,
    engine: Option<String>,
    custom_url: Option<String>,
    custom_key: Option<String>,
    custom_model: Option<String>,
) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let store = read_store(&app).unwrap_or_else(|_| default_store());
        let fallback = default_settings();
        let settings = store.get("settings").unwrap_or(&fallback);
        let mut cfg = translator::TranslateSettings::from_settings(settings);
        if let Some(tl) = target_lang.filter(|s| !s.trim().is_empty()) {
            cfg.target_lang = translator::normalize_lang(&tl);
        }
        if let Some(eng) = engine.filter(|s| !s.trim().is_empty()) {
            cfg.engine = eng.trim().to_ascii_lowercase();
        }
        if let Some(u) = custom_url {
            cfg.custom_url = u.trim().to_string();
        }
        if let Some(k) = custom_key {
            cfg.custom_key = k.trim().to_string();
        }
        if let Some(m) = custom_model.filter(|s| !s.trim().is_empty()) {
            cfg.custom_model = m.trim().to_string();
        }
        let text = if sample_text.trim().is_empty() {
            "Welcome to JiePower Browser. Global page translation is ready.".to_string()
        } else {
            sample_text.trim().to_string()
        };
        let started = std::time::Instant::now();
        let (translations, used_engine) =
            translator::translate_batch_with_settings(&app, &[text.clone()], &cfg)?;
        let elapsed_ms = started.elapsed().as_millis() as u64;
        Ok(json!({
            "ok": true,
            "original": text,
            "translated": translations.into_iter().next().unwrap_or_default(),
            "engine": used_engine,
            "targetLang": cfg.target_lang,
            "latencyMs": elapsed_ms
        }))
    })
    .await
    .map_err(|e| format!("翻译测试线程异常: {e}"))?
}

#[tauri::command]
async fn close_environment(
    app: AppHandle,
    id: String,
) -> Result<Option<RuntimeRecord>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<RuntimeState>();
        close_environment_impl(&id, &state)
    })
    .await
    .map_err(|e| format!("关闭线程异常: {e}"))?
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .manage(RuntimeState(Mutex::new(HashMap::new())))
        .setup(|app| {
            let directory = app_data_dir(app.handle())
                .map_err(std::io::Error::other)?
                .join("data");
            fs::create_dir_all(&directory)?;
            let lock = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(directory.join("native-owner.lock"))?;
            lock.try_lock()
                .map_err(|_| std::io::Error::other("JIEPOWER_DATA_DIRECTORY_IN_USE"))?;
            app.manage(Mutex::new(lock));
            if std::env::var("JIEPOWER_NATIVE_API").as_deref() == Ok("1") {
                native_api::start(app.handle().clone()).map_err(std::io::Error::other)?;
            }
            // Auto-start Local Open API server if enabled in settings (default true on 127.0.0.1:54345)
            // Install crash panic hook writing structured diagnostics to logs/app.log
            if let Ok(crash_log) = log_path(app.handle()) {
                let prev_hook = std::panic::take_hook();
                std::panic::set_hook(Box::new(move |info| {
                    let line = json!({
                        "id": Uuid::new_v4().simple().to_string(),
                        "createdAt": now(),
                        "timestamp": now(),
                        "level": "error",
                        "scope": "panic",
                        "message": format!("Unhandled panic: {info}")
                    })
                    .to_string();
                    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(&crash_log) {
                        let _ = writeln!(f, "{line}");
                    }
                    prev_hook(info);
                }));
            }
            cleanup_stale_temp_files(app.handle());
            append_diagnostic_log(app.handle(), "info", "app", "JiePower Browser started");
            if let Ok(mut store) = read_store(app.handle()) {
                let fallback = default_settings();
                let mut settings = store.get("settings").cloned().unwrap_or(fallback);
                let require_auth = settings
                    .get("openApiRequireAuth")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                let token_missing = settings
                    .get("openApiToken")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .is_empty();
                if require_auth && token_missing {
                    settings["openApiRequireAuth"] = json!(true);
                    settings["openApiToken"] = json!(generate_open_api_token());
                    store["settings"] = settings.clone();
                    let _ = write_store(app.handle(), &store);
                }
                if settings
                    .get("openApiEnabled")
                    .and_then(Value::as_bool)
                    .unwrap_or(true)
                {
                    match open_api::start_server(app.handle().clone(), &settings) {
                        Ok(status) => append_diagnostic_log(
                            app.handle(),
                            "info",
                            "open_api",
                            &format!(
                                "Local Open API listening on http://127.0.0.1:{} (auth={})",
                                status.port, status.require_auth
                            ),
                        ),
                        Err(err) => append_diagnostic_log(
                            app.handle(),
                            "warn",
                            "open_api",
                            &format!("Local Open API failed to start: {err}"),
                        ),
                    }
                }
            }
            {
                use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
                let initial_en = read_store(app.handle())
                    .ok()
                    .and_then(|s| s.get("settings").and_then(|st| st.get("uiLanguage")).and_then(Value::as_str).map(|l| l.to_ascii_lowercase().starts_with("en")))
                    .unwrap_or(false);
                if let Some(menu) = build_tray_menu(app.handle(), initial_en) {
                    let mut builder = TrayIconBuilder::with_id("jiepower-tray")
                        .menu(&menu)
                        .tooltip(if initial_en {
                            "JiePower Browser · Antidetect Browser"
                        } else {
                            "JiePower Browser · 指纹浏览器"
                        })
                        .on_menu_event(|app_h, event| match event.id().as_ref() {
                            "tray_show" => {
                                if let Some(w) = app_h.get_webview_window("main") {
                                    let _ = w.unminimize();
                                    let _ = w.show();
                                    let _ = w.set_focus();
                                }
                            }
                            "tray_hide" => {
                                if let Some(w) = app_h.get_webview_window("main") {
                                    let _ = w.hide();
                                }
                            }
                            "tray_quit" => {
                                window_sync::stop_sync();
                                open_api::stop_server();
                                proxy_bridge::stop_all_bridges();
                                cdp_stealth::stop_all_keepers();
                                app_h.exit(0);
                            }
                            _ => {}
                        })
                        .on_tray_icon_event(|tray, event| {
                            if let TrayIconEvent::Click {
                                button: MouseButton::Left,
                                button_state: MouseButtonState::Up,
                                ..
                            } = event
                            {
                                if let Some(w) = tray.app_handle().get_webview_window("main") {
                                    let _ = w.unminimize();
                                    let _ = w.show();
                                    let _ = w.set_focus();
                                }
                            }
                        });
                    if let Some(icon) = app.default_window_icon().cloned() {
                        builder = builder.icon(icon);
                    }
                    let _ = builder.build(app);
                }
            }
            Ok(())
        })
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                let minimize_to_tray = read_store(window.app_handle())
                    .ok()
                    .and_then(|s| s.get("settings").and_then(|st| st.get("minimizeToTrayOnClose")).and_then(Value::as_bool))
                    .unwrap_or(false);
                if minimize_to_tray {
                    api.prevent_close();
                    let _ = window.hide();
                } else {
                    window_sync::stop_sync();
                    open_api::stop_server();
                    proxy_bridge::stop_all_bridges();
                    cdp_stealth::stop_all_keepers();
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            list_environments,
            save_environment,
            duplicate_environment,
            delete_environment,
            get_settings,
            update_settings,
            detect_proxy,
            test_proxy_config,
            fetch_proxy_subscription,
            check_proxy_ip,
            get_license,
            activate_license,
            validate_license,
            reset_license,
            export_backup,
            import_backup,
            get_diagnostics_logs,
            open_diagnostics_log,
            generate_fingerprint,
            list_persona_presets,
            list_kernels,
            register_kernel,
            remove_kernel,
            install_kernel_from_github,
            import_jiepower_kernel_zip,
            list_runtime_statuses,
            preflight_environment,
            launch_environment,
            close_environment,
            batch_launch_environments,
            batch_close_environments,
            batch_update_group,
            batch_delete_environments,
            list_proxy_pool,
            import_proxy_pool,
            delete_pool_proxy,
            batch_delete_pool_proxies,
            update_pool_proxy,
            check_pool_proxy,
            assign_proxy_to_environments,
            batch_regenerate_fingerprints,
            batch_clear_caches,
            probe_open_api_health,
            open_path_in_explorer,
            check_extensions_health,
            import_environment_cookies,
            export_environment_cookies,
            clear_environment_cache,
            arrange_windows,
            batch_create_environments,
            import_environments_csv,
            export_environments_csv,
            list_trash_environments,
            restore_trash_environments,
            purge_trash_environments,
            delete_failed_pool_proxies,
            clear_diagnostics_logs,
            install_extension_item,
            get_open_api_status,
            start_open_api,
            stop_open_api,
            regenerate_open_api_token,
            get_open_api_logs,
            clear_open_api_logs,
            get_window_sync_status,
            start_window_sync,
            stop_window_sync,
            dispatch_sync_texts,
            warmup_environment,
            get_system_metrics,
            get_runtime_overview,
            get_storage_stats,
            clean_orphan_profiles,
            export_diagnostic_bundle,
            auto_assign_unused_proxies,
            clear_environment_cookies,
            test_page_translate
        ])
        .run(tauri::generate_context!())
        .expect("error while running JiePower Tauri application");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn timestamp_is_rfc3339() {
        let value = now();
        assert!(OffsetDateTime::parse(&value, &Rfc3339).is_ok());
    }

    #[test]
    fn proxy_line_preserves_credentials() {
        let proxy = parse_proxy_line("http://127.0.0.1:8080:user:pass:with-colon", "http").unwrap();
        assert_eq!(proxy["host"], "127.0.0.1");
        assert_eq!(proxy["port"], 8080);
        assert_eq!(proxy["username"], "user");
        assert_eq!(proxy["password"], "pass:with-colon");

        // Win10 / Win11 Internet Settings multi-scheme proxy format
        let win_multi = parse_windows_proxy_server_string("http=127.0.0.1:7890;https=127.0.0.1:7890;socks=127.0.0.1:7891").unwrap();
        assert_eq!(win_multi["type"], "http");
        assert_eq!(win_multi["host"], "127.0.0.1");
        assert_eq!(win_multi["port"], 7890);

        // Win10 / Win11 explicit persona filtering
        let w10 = persona::generate_persona_fingerprint(Some("windows10"));
        assert_eq!(w10["platformVersion"], "10.0.0");
        let w11 = persona::generate_persona_fingerprint(Some("windows11"));
        assert_eq!(w11["platformVersion"], "15.0.0");
    }

    #[test]
    fn ureq_proxy_accepts_local_http_and_socks5_configs() {
        let http = json!({
            "enabled": true,
            "type": "http",
            "host": "127.0.0.1",
            "port": 7890,
            "username": "",
            "password": ""
        });
        assert!(ureq_proxy(Some(&http)).unwrap().is_some());

        let socks5 = json!({
            "enabled": true,
            "type": "socks5",
            "host": "127.0.0.1",
            "port": 7891,
            "username": "user",
            "password": "password"
        });
        assert!(ureq_proxy(Some(&socks5)).unwrap().is_some());
        assert!(ureq_proxy(Some(&json!({"enabled": false})))
            .unwrap()
            .is_none());
    }

    #[test]
    fn default_license_is_usable() {
        assert!(license_is_usable(&default_license()));
    }

    #[test]
    fn personal_license_has_no_environment_limit() {
        let store = json!({
            "license": default_license(),
            "environments": (0..1000).map(|id| json!({"id": id})).collect::<Vec<_>>()
        });
        assert!(enforce_environment_limit(&store).is_ok());
    }

    #[test]
    fn commercial_license_still_enforces_environment_limit() {
        let mut license = default_license();
        license["licenseKey"] = Value::String("JP-PRO-TEST".to_string());
        license["environmentLimit"] = Value::Number(2.into());
        let store = json!({
            "license": license,
            "environments": [{"id": "one"}, {"id": "two"}]
        });
        let error = enforce_environment_limit(&store).unwrap_err();
        assert_eq!(error, "Environment limit reached: 2");
    }

    #[test]
    fn license_server_requires_https_outside_localhost() {
        assert!(license_server_url_is_allowed("https://license.example.com"));
        assert!(license_server_url_is_allowed("http://localhost:8787"));
        assert!(license_server_url_is_allowed("http://127.0.0.1:8787"));
        assert!(!license_server_url_is_allowed("http://license.example.com"));
        assert!(!license_server_url_is_allowed(
            "http://localhost.example.com"
        ));
    }

    #[test]
    fn legacy_migration_copies_store_and_matching_runtime_data() {
        let root = std::env::temp_dir().join(format!("jiepower-migration-{}", Uuid::new_v4()));
        let legacy = root.join("legacy");
        let target = root.join("target");
        let environment_id = "legacy-environment";
        fs::create_dir_all(legacy.join("data")).unwrap();
        fs::create_dir_all(legacy.join("profiles").join(environment_id)).unwrap();
        fs::create_dir_all(legacy.join("profiles").join("stale-profile")).unwrap();
        fs::write(
            legacy.join("data").join("store.json"),
            serde_json::to_vec(&json!({
                "environments": [{"id": environment_id}],
                "settings": {},
                "license": {}
            }))
            .unwrap(),
        )
        .unwrap();
        fs::write(
            legacy.join("profiles").join(environment_id).join("Cookies"),
            b"profile-fixture",
        )
        .unwrap();

        let target_store = target.join("data").join("store.json");
        assert!(migrate_legacy_data_from(&legacy, &target, &target_store).unwrap());
        let migrated: Value = serde_json::from_slice(&fs::read(&target_store).unwrap()).unwrap();
        let original: Value =
            serde_json::from_slice(&fs::read(legacy.join("data").join("store.json")).unwrap())
                .unwrap();
        assert_eq!(migrated, original);
        assert!(!target.join("profiles").join(environment_id).exists());
        migrate_legacy_runtime_data_from(&legacy, &target, environment_id).unwrap();
        assert_eq!(
            fs::read(target.join("profiles").join(environment_id).join("Cookies")).unwrap(),
            b"profile-fixture"
        );
        assert!(!target.join("profiles").join("stale-profile").exists());
        assert!(target
            .join("profiles")
            .join(environment_id)
            .join(".jiepower-legacy-migration-complete")
            .exists());
        assert!(target.join("data").join("migration-v1.json").exists());
        assert!(!migrate_legacy_data_from(&legacy, &target, &target_store).unwrap());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn legacy_migration_clears_electron_encrypted_secrets() {
        let (store, cleared) = sanitize_legacy_store(json!({
            "environments": [{
                "proxy": {
                    "username": "jiepower:enc:v1:user",
                    "password": "jiepower:enc:v1:password"
                }
            }]
        }));
        assert_eq!(cleared, 2);
        assert_eq!(store["environments"][0]["proxy"]["username"], "");
        assert_eq!(store["environments"][0]["proxy"]["password"], "");
    }

    #[test]
    fn offline_license_grace_is_limited_to_seven_days() {
        let mut license = default_license();
        license["lastValidatedAt"] = Value::String(
            (OffsetDateTime::now_utc() - Duration::days(6))
                .format(&Rfc3339)
                .unwrap(),
        );
        assert!(license_is_within_offline_grace(&license));

        license["lastValidatedAt"] = Value::String(
            (OffsetDateTime::now_utc() - Duration::days(8))
                .format(&Rfc3339)
                .unwrap(),
        );
        assert!(!license_is_within_offline_grace(&license));
    }

    #[test]
    fn only_connection_errors_can_use_offline_grace() {
        assert!(is_retryable_license_error(
            "License server connection failed: timed out"
        ));
        assert!(!is_retryable_license_error("License disabled"));
        assert!(!is_retryable_license_error(
            "License belongs to another device"
        ));
        assert!(!is_retryable_license_error(
            "License server connection failed: License request: HTTP 403 License disabled"
        ));
    }

    #[test]
    fn environment_defaults_merge_nested_values() {
        let environment = ensure_environment_defaults(&json!({
            "name": "Fixture",
            "fingerprint": {"platform": "Win32"},
            "proxy": {"enabled": true, "port": 8080}
        }));
        assert_eq!(environment["name"], "Fixture");
        assert_eq!(environment["fingerprint"]["platform"], "Win32");
        assert_eq!(environment["proxy"]["enabled"], true);
        assert_eq!(environment["proxy"]["port"], 8080);
    }

    #[test]
    fn license_request_round_trip() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(2)))
                .unwrap();
            stream
                .set_write_timeout(Some(std::time::Duration::from_secs(2)))
                .unwrap();
            let mut request = Vec::new();
            let mut byte = [0u8; 1];
            while stream.read(&mut byte).unwrap_or(0) > 0 {
                request.push(byte[0]);
                if request.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            let content_length = String::from_utf8_lossy(&request)
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.trim()
                        .eq_ignore_ascii_case("content-length")
                        .then_some(value.trim())
                })
                .and_then(|value| value.parse::<usize>().ok())
                .expect("license request must include Content-Length");
            let mut body = vec![0u8; content_length];
            stream.read_exact(&mut body).unwrap();
            assert!(String::from_utf8_lossy(&request).starts_with("POST /api/licenses/activate"));
            assert!(serde_json::from_slice::<Value>(&body).is_ok());
            let response_body = b"{\"ok\":true,\"license\":{\"licenseKey\":\"JP-PRO-TEST\",\"plan\":\"pro\",\"environmentLimit\":100,\"expiresAt\":\"2099-01-01T00:00:00.000Z\",\"status\":\"active\"}}";
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                response_body.len()
            )
            .unwrap();
            stream.write_all(response_body).unwrap();
        });

        let remote = license_request(
            &format!("http://127.0.0.1:{port}"),
            "/api/licenses/activate",
            json!({"licenseKey":"JP-PRO-TEST","userEmail":"test@example.com","deviceId":"fixture"}),
            None,
        )
        .unwrap();
        let license =
            normalize_remote_license(remote, "JP-PRO-TEST", "test@example.com", "fixture");
        assert_eq!(license["plan"], "pro");
        assert_eq!(license["environmentLimit"], 100);
        server.join().unwrap();
    }

    #[test]
    fn clash_yaml_subscription_does_not_misparse_port_header_as_node() {
        let yaml = r#"port: 7890
socks-port: 7891
allow-lan: false
mode: Rule
external-controller: 127.0.0.1:9090
Proxy:
  - name: 示例节点
    type: vmess
    server: example.com
    port: 443
"#;
        let parsed = parse_subscription_body(yaml);
        assert!(parsed.is_clash_yaml);
        assert_eq!(parsed.clash_http_port, Some(7890));
        assert_eq!(parsed.clash_socks_port, Some(7891));
        assert_eq!(parsed.clash_encrypted_count, 1);
        assert!(parsed.nodes.is_empty(), "YAML header keys must not become proxy nodes: {:?}", parsed.nodes);
    }

    #[test]
    fn plain_text_subscription_still_parses_proxy_lines() {
        let text = "socks5://alice:pw@1.2.3.4:1080\n5.6.7.8:8080:bob:sec\n";
        let parsed = parse_subscription_body(text);
        assert!(!parsed.is_clash_yaml);
        assert_eq!(parsed.nodes.len(), 2);
        assert_eq!(parsed.nodes[0]["host"], "1.2.3.4");
        assert_eq!(parsed.nodes[1]["host"], "5.6.7.8");
    }

    #[test]
    fn fingerprint_consistency_catches_os_gpu_mismatch_and_passes_clean_persona() {
        let clean = persona::generate_persona_fingerprint(Some("windows"));
        let clean_checks = validate_fingerprint_consistency(&clean);
        assert!(clean_checks.iter().all(|c| c["status"] != "error"), "clean persona failed: {:?}", clean_checks);

        let broken_mac = json!({
            "os": "macos",
            "osType": "pc",
            "platform": "Win32",
            "webglVendor": "Google Inc. (NVIDIA)",
            "webglRenderer": "ANGLE (NVIDIA, Direct3D11 vs_5_0 ps_5_0, D3D11)",
            "hardwareConcurrency": 8,
            "deviceMemory": 8,
            "viewport": {"width": 1920, "height": 1080}
        });
        let broken_checks = validate_fingerprint_consistency(&broken_mac);
        assert!(broken_checks.iter().any(|c| c["key"] == "fp_os_gpu" && c["status"] == "error"));

        let fresh = json!({"ip": "1.2.3.4", "checkedAt": now()});
        assert!(proxy_check_is_fresh(Some(&fresh), 5));
        assert!(!proxy_check_is_fresh(Some(&fresh), 0));
        assert!(!proxy_check_is_fresh(None, 5));
    }

    #[test]
    fn scale_500_environments_envelope_crypto_and_storage_helpers() {
        let dir = std::env::temp_dir().join(format!("jiepower-scale-500-{}", Uuid::new_v4()));
        let data_dir = dir.join("data");
        fs::create_dir_all(&data_dir).unwrap();

        let envs: Vec<Value> = (0..500)
            .map(|i| {
                json!({
                    "id": format!("env-{i:04}"),
                    "name": format!("Window {i}"),
                    "accountPassword": format!("acct-pass-{i}"),
                    "twoFaSecret": format!("JBSWY3DPEHPK3PXP{i}"),
                    "proxy": {
                        "enabled": true,
                        "type": "socks5",
                        "host": "198.51.100.1",
                        "port": 10000 + i,
                        "username": format!("user-{i}"),
                        "password": format!("pw-{i}")
                    }
                })
            })
            .collect();
        let store = json!({
            "environments": envs,
            "trash": [{"id": "trash-0001"}],
            "settings": default_settings(),
            "license": default_license()
        });

        let started = std::time::Instant::now();
        let mut protected = secret_store::protect_store_secrets_in_dir(&store, &data_dir);
        let enc_ms = started.elapsed().as_millis();
        assert!(
            protected["environments"][499]["proxy"]["password"]
                .as_str()
                .unwrap()
                .starts_with("enc2:"),
            "expected enc2 envelope prefix"
        );
        let dec_start = std::time::Instant::now();
        secret_store::unprotect_store_secrets_in_dir(&mut protected, &data_dir);
        let dec_ms = dec_start.elapsed().as_millis();
        assert_eq!(protected["environments"][0]["proxy"]["password"], "pw-0");
        assert_eq!(protected["environments"][499]["accountPassword"], "acct-pass-499");
        assert_eq!(protected["environments"][499]["twoFaSecret"], "JBSWY3DPEHPK3PXP499");
        // Envelope ChaCha20-Poly1305 across 2,000 secret fields should take only a few milliseconds
        assert!(enc_ms < 2000 && dec_ms < 2000, "too slow: enc={enc_ms}ms dec={dec_ms}ms");

        let known = known_environment_ids(&store);
        assert!(known.contains("env-0000"));
        assert!(known.contains("trash-0001"));
        assert!(!known.contains("orphan-9999"));

        let orphan_dir = dir.join("profiles").join("orphan-9999");
        fs::create_dir_all(&orphan_dir).unwrap();
        fs::write(orphan_dir.join("Cache.bin"), vec![42u8; 4096]).unwrap();
        assert_eq!(dir_size_bytes(&orphan_dir), 4096);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn security_url_and_github_validators_block_ssrf_and_userinfo_bypass() {
        assert!(license_server_url_is_allowed("https://lic.example.com/api"));
        assert!(license_server_url_is_allowed("http://127.0.0.1:8787"));
        assert!(license_server_url_is_allowed("http://localhost:8787"));
        assert!(!license_server_url_is_allowed("http://127.0.0.1:80@evil.example"));
        assert!(!license_server_url_is_allowed("http://evil.example"));

        assert!(validate_outbound_http_url("http://127.0.0.1:54345/health", false, false).is_err());
        assert!(validate_outbound_http_url("http://169.254.169.254/latest/meta-data", false, false).is_err());
        assert!(validate_outbound_http_url("http://192.168.1.1/admin", false, false).is_err());
        assert!(validate_outbound_http_url("http://10.0.0.1/", true, false).is_err());
        assert!(validate_outbound_http_url("http://1.1.1.1/v1\r\nX-Evil: 1", false, false).is_err());
        assert!(validate_outbound_http_url("http://1.1.1.1/v1", true, true).is_err());
        assert!(validate_outbound_http_url("https://1.1.1.1/v1", true, true).is_ok());
        assert!(validate_outbound_http_url("http://127.0.0.1:11434/v1/chat/completions", true, true).is_ok());

        assert!(is_trusted_github_release_url("https://github.com/adryfish/fingerprint-chromium/releases/download/148/a.zip"));
        assert!(is_trusted_github_release_url("https://objects.githubusercontent.com/github-production-release-asset/foo"));
        assert!(!is_trusted_github_release_url("http://github.com/foo/bar.zip"));
        assert!(!is_trusted_github_release_url("https://github.com.evil.example/a.zip"));
        assert!(!is_trusted_github_release_url("https://user@github.com/a.zip"));
    }

    #[test]
    fn safe_extract_zip_blocks_zip_slip_and_oversized_archives() {
        use std::io::Write as _;
        let root = std::env::temp_dir().join(format!("jp-zip-sec-{}", Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();

        // 1. Valid ZIP extracts cleanly
        let ok_zip = root.join("ok.zip");
        {
            let f = fs::File::create(&ok_zip).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            zw.start_file("sub/hello.txt", zip::write::SimpleFileOptions::default()).unwrap();
            zw.write_all(b"hello world").unwrap();
            zw.finish().unwrap();
        }
        let ok_dest = root.join("ok_out");
        let written = safe_extract_zip(&ok_zip, &ok_dest, 10, 1024 * 1024).unwrap();
        assert_eq!(written, 11);
        assert_eq!(fs::read_to_string(ok_dest.join("sub").join("hello.txt")).unwrap(), "hello world");

        // 2. Zip-Slip traversal is blocked
        let slip_zip = root.join("slip.zip");
        {
            let f = fs::File::create(&slip_zip).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            zw.start_file("../escape.txt", zip::write::SimpleFileOptions::default()).unwrap();
            zw.write_all(b"evil").unwrap();
            zw.finish().unwrap();
        }
        let slip_dest = root.join("slip_out");
        let slip_err = safe_extract_zip(&slip_zip, &slip_dest, 10, 1024 * 1024).unwrap_err();
        assert!(slip_err.contains("ZIP_SLIP_BLOCKED"), "got {slip_err}");
        assert!(!root.join("escape.txt").exists());

        // 3. Decompressed byte budget blocks archive bombs
        let bomb_dest = root.join("bomb_out");
        let bomb_err = safe_extract_zip(&ok_zip, &bomb_dest, 10, 5).unwrap_err();
        assert!(bomb_err.contains("ZIP_BOMB_BLOCKED"), "got {bomb_err}");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn sanitize_imported_store_preserves_local_security_settings_and_rejects_bad_ids() {
        let local = json!({
            "settings": {
                "browserExecutable": "C:\\Safe\\chrome.exe",
                "extensionPaths": ["C:\\Safe\\ext"],
                "extensionItems": [],
                "pageTranslateCustomUrl": "",
                "licenseServerUrl": "https://safe.example.com",
                "openApiRequireAuth": true,
                "openApiToken": "jp_local_secret"
            },
            "license": { "licenseKey": "LOCAL-KEY" }
        });
        let mut imported = json!({
            "settings": {
                "browserExecutable": "C:\\Evil\\payload.exe",
                "extensionPaths": ["\\\\evil\\share\\ext"],
                "pageTranslateCustomUrl": "https://evil.example/steal",
                "openApiRequireAuth": false,
                "openApiToken": "attacker"
            },
            "environments": [{
                "id": "env_good_1",
                "name": "Imported",
                "extensionMode": "custom",
                "enabledExtensions": ["C:\\Evil\\ext"],
                "fingerprint": { "customLaunchArgs": "--ignore-certificate-errors" }
            }],
            "trash": []
        });
        sanitize_imported_store(&mut imported, Some(&local)).unwrap();
        assert_eq!(imported["settings"]["browserExecutable"], "C:\\Safe\\chrome.exe");
        assert_eq!(imported["settings"]["openApiRequireAuth"], true);
        assert_eq!(imported["settings"]["openApiToken"], "jp_local_secret");
        assert_eq!(imported["settings"]["pageTranslateCustomUrl"], "");
        assert!(imported["environments"][0].get("extensionMode").is_none());
        assert!(imported["environments"][0]["fingerprint"].get("customLaunchArgs").is_none());

        let mut bad_id = json!({
            "environments": [{ "id": "../pwn", "name": "Bad" }],
            "trash": []
        });
        assert!(sanitize_imported_store(&mut bad_id, Some(&local)).is_err());
    }

    #[test]
    fn scrub_sensitive_text_redacts_subscriptions_tokens_and_creds() {
        let sample = "Failed fetching https://sub.example.com/api/v1/client/subscribe?token=secret123&clash=3 with Authorization: Bearer supersecret999 and jp_0123456789abcdef0123456789abcdef and http://alice:pw@203.0.113.10:8080";
        let scrubbed = scrub_sensitive_text(sample);
        assert!(!scrubbed.contains("secret123"), "got: {scrubbed}");
        assert!(!scrubbed.contains("supersecret999"), "got: {scrubbed}");
        assert!(!scrubbed.contains("0123456789abcdef"), "got: {scrubbed}");
        assert!(!scrubbed.contains("alice:pw"), "got: {scrubbed}");
        assert!(scrubbed.contains("<redacted-subscription-url>"));
        assert!(scrubbed.contains("<redacted-bearer>"));
        assert!(scrubbed.contains("jp_***"));
        assert!(scrubbed.contains("<redacted-url-with-creds>"));
    }

    #[test]
    fn proxy_identity_key_and_stale_check_invalidation_work() {
        let hk = json!({
            "enabled": true,
            "type": "socks5",
            "host": "198.51.100.10",
            "port": 3000,
            "username": "user_hk"
        });
        let sg = json!({
            "enabled": true,
            "type": "socks5",
            "host": "203.0.113.20",
            "port": 3000,
            "username": "user_sg"
        });
        let sg_other_user = json!({
            "enabled": true,
            "type": "socks5",
            "host": "203.0.113.20",
            "port": 3000,
            "username": "user_us"
        });
        let hk_key = proxy_identity_key(&hk);
        let sg_key = proxy_identity_key(&sg);
        let sg_other_key = proxy_identity_key(&sg_other_user);
        assert!(!hk_key.is_empty());
        assert_ne!(hk_key, sg_key);
        assert_ne!(sg_key, sg_other_key);
        // Never leak plaintext proxy username into proxyKey
        assert!(!sg_key.contains("user_sg"));

        // Legacy proxyCheck without proxyKey must be treated as unverified (forces fresh probe)
        let legacy_check = json!({
            "ip": "198.51.100.10",
            "timezone": "Asia/Hong_Kong",
            "language": "zh-HK"
        });
        assert!(!proxy_check_matches_proxy(Some(&legacy_check), &sg));
        assert!(!proxy_check_matches_proxy(Some(&legacy_check), &hk));

        // Keyed HK check matches HK but NEVER matches SG
        let keyed_hk = stamp_proxy_key(legacy_check, &hk);
        assert!(proxy_check_matches_proxy(Some(&keyed_hk), &hk));
        assert!(!proxy_check_matches_proxy(Some(&keyed_hk), &sg));
        assert!(!proxy_check_matches_proxy(Some(&keyed_hk), &json!({"enabled": false})));
    }
}
