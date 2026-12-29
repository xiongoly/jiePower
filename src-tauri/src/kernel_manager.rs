//! Multi-engine browser kernel manager and launch adapter.
//!
//! Supports:
//! - `jiepower-chromium`: Self-patched Chromium (reads `<profile>/jiepower_fp.json`, zero CLI noise)
//! - `fingerprint-chromium`: Open-source `adryfish/fingerprint-chromium` C++ kernel
//! - `camoufox`: Open-source `daijro/camoufox` Firefox C++ antidetect kernel
//! - `system-chrome`: Fallback local Chrome/Edge (explicitly marked non-antidetect)

use crate::persona;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum KernelKind {
    JiepowerChromium,
    FingerprintChromium,
    Camoufox,
    SystemChrome,
}

impl KernelKind {
    pub fn is_antidetect(&self) -> bool {
        !matches!(self, KernelKind::SystemChrome)
    }

    pub fn engine_family(&self) -> &'static str {
        match self {
            KernelKind::Camoufox => "firefox",
            _ => "chromium",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KernelInfo {
    pub id: String,
    pub name: String,
    pub kind: KernelKind,
    pub version: String,
    pub executable: String,
    pub is_antidetect: bool,
    pub source: String,
}

#[derive(Clone, Debug)]
pub struct LaunchSpec {
    pub executable: String,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
}

fn kernels_registry_path(app_data_dir: &Path) -> PathBuf {
    app_data_dir.join("data").join("kernels.json")
}

pub fn load_registered_kernels(app_data_dir: &Path) -> Vec<KernelInfo> {
    let path = kernels_registry_path(app_data_dir);
    let Ok(bytes) = fs::read(path) else {
        return Vec::new();
    };
    serde_json::from_slice::<Vec<KernelInfo>>(&bytes).unwrap_or_default()
}

pub fn save_registered_kernels(app_data_dir: &Path, kernels: &[KernelInfo]) -> Result<(), String> {
    let path = kernels_registry_path(app_data_dir);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let bytes = serde_json::to_vec_pretty(kernels).map_err(|e| e.to_string())?;
    fs::write(path, bytes).map_err(|e| e.to_string())
}

pub fn register_kernel(
    app_data_dir: &Path,
    name: String,
    kind: KernelKind,
    version: String,
    executable: String,
) -> Result<KernelInfo, String> {
    let exe_path = PathBuf::from(executable.trim());
    if !exe_path.exists() || !exe_path.is_file() {
        return Err(format!("Kernel executable not found: {}", executable.trim()));
    }
    let mut kernels = load_registered_kernels(app_data_dir);
    let id = format!(
        "{}-{}",
        match kind {
            KernelKind::JiepowerChromium => "jp-chromium",
            KernelKind::FingerprintChromium => "fp-chromium",
            KernelKind::Camoufox => "camoufox",
            KernelKind::SystemChrome => "sys-chrome",
        },
        uuid::Uuid::new_v4().to_string().split('-').next().unwrap_or("custom")
    );
    let info = KernelInfo {
        id,
        name: if name.trim().is_empty() {
            exe_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("Custom Kernel")
                .to_string()
        } else {
            name.trim().to_string()
        },
        is_antidetect: kind.is_antidetect(),
        kind,
        version: if version.trim().is_empty() {
            "custom".to_string()
        } else {
            version.trim().to_string()
        },
        executable: exe_path.to_string_lossy().to_string(),
        source: "registered".to_string(),
    };
    kernels.retain(|k| !k.executable.eq_ignore_ascii_case(&info.executable));
    kernels.push(info.clone());
    save_registered_kernels(app_data_dir, &kernels)?;
    Ok(info)
}

pub fn remove_registered_kernel(app_data_dir: &Path, id: &str) -> Result<(), String> {
    let mut kernels = load_registered_kernels(app_data_dir);
    kernels.retain(|k| k.id != id);
    save_registered_kernels(app_data_dir, &kernels)
}

/// Recursively locate an executable by filename inside an extracted kernel archive.
pub fn find_executable_recursive(dir: &Path, filename: &str) -> Option<PathBuf> {
    let entries = fs::read_dir(dir).ok()?;
    let mut subdirs = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_file() {
            if path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case(filename))
            {
                return Some(path);
            }
        } else if path.is_dir() {
            subdirs.push(path);
        }
    }
    for sub in subdirs {
        if let Some(found) = find_executable_recursive(&sub, filename) {
            return Some(found);
        }
    }
    None
}

/// Discover all available kernels in priority order:
/// 1. Registered custom kernels
/// 2. Bundled/downloaded kernels under `<app_data_dir>/kernels/`
/// 3. Configured `settings.browserExecutable`
/// 4. System Chrome/Edge fallback
pub fn discover_kernels(app_data_dir: &Path, settings: &Value) -> Vec<KernelInfo> {
    let mut results = Vec::new();
    let mut seen_paths = std::collections::HashSet::new();

    let mut push_unique = |info: KernelInfo| {
        let key = info.executable.to_ascii_lowercase();
        if Path::new(&info.executable).exists() && seen_paths.insert(key) {
            results.push(info);
        }
    };

    for k in load_registered_kernels(app_data_dir) {
        push_unique(k);
    }

    // Scan `<app_data_dir>/kernels/*/`
    let kernels_dir = app_data_dir.join("kernels");
    if let Ok(entries) = fs::read_dir(&kernels_dir) {
        for entry in entries.flatten() {
            let dir = entry.path();
            if !dir.is_dir() {
                continue;
            }
            let folder_name = entry.file_name().to_string_lossy().to_string();
            let lower = folder_name.to_ascii_lowercase();
            let candidates = [
                ("jiepower-chrome.exe", KernelKind::JiepowerChromium),
                ("chrome.exe", if lower.contains("jiepower") { KernelKind::JiepowerChromium } else { KernelKind::FingerprintChromium }),
                ("camoufox.exe", KernelKind::Camoufox),
            ];
            for (exe_name, kind) in candidates {
                let candidate = dir.join(exe_name);
                let resolved = if candidate.exists() {
                    Some(candidate)
                } else {
                    find_executable_recursive(&dir, exe_name)
                };
                if let Some(found_exe) = resolved {
                    push_unique(KernelInfo {
                        id: format!("local-{folder_name}"),
                        name: folder_name.clone(),
                        is_antidetect: kind.is_antidetect(),
                        kind,
                        version: extract_semver4(&folder_name).unwrap_or_else(|| folder_name.clone()),
                        executable: found_exe.to_string_lossy().to_string(),
                        source: "local-kernels-dir".to_string(),
                    });
                    break;
                }
            }
        }
    }

    // Settings-specified executable
    if let Some(configured) = settings
        .get("browserExecutable")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let lower = configured.to_ascii_lowercase();
        let kind = if lower.contains("camoufox") {
            KernelKind::Camoufox
        } else if lower.contains("jiepower") {
            KernelKind::JiepowerChromium
        } else if lower.contains("fingerprint") || lower.contains("ungoogled") {
            KernelKind::FingerprintChromium
        } else {
            KernelKind::SystemChrome
        };
        push_unique(KernelInfo {
            id: "settings-default".to_string(),
            name: "Configured Browser".to_string(),
            is_antidetect: kind.is_antidetect(),
            kind,
            version: "configured".to_string(),
            executable: configured.to_string(),
            source: "settings".to_string(),
        });
    }

    // System fallback
    for (id, name, path) in [
        ("system-chrome-64", "System Chrome (Non-Antidetect)", r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
        ("system-chrome-86", "System Chrome x86 (Non-Antidetect)", r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"),
        ("system-edge-64", "System Edge (Non-Antidetect)", r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"),
        ("system-edge-86", "System Edge x86 (Non-Antidetect)", r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
    ] {
        push_unique(KernelInfo {
            id: id.to_string(),
            name: name.to_string(),
            kind: KernelKind::SystemChrome,
            version: "system".to_string(),
            executable: path.to_string(),
            is_antidetect: false,
            source: "system".to_string(),
        });
    }

    results
}

pub fn resolve_kernel(
    app_data_dir: &Path,
    settings: &Value,
    preferred_kernel_id: Option<&str>,
    engine_type: Option<&str>,
) -> Result<KernelInfo, String> {
    let kernels = discover_kernels(app_data_dir, settings);
    if kernels.is_empty() {
        return Err("No browser kernel found. Please install fingerprint-chromium, Camoufox, or Chrome.".into());
    }

    if let Some(pref_id) = preferred_kernel_id.filter(|s| !s.trim().is_empty()) {
        if let Some(found) = kernels.iter().find(|k| k.id == pref_id) {
            return Ok(found.clone());
        }
    }

    let wanted_family = engine_type.unwrap_or("chromium");
    // Priority #1 for Chromium family: self-owned JiePower-Chromium (zero-argv + Edge-Aware Canvas)
    if wanted_family == "chromium" {
        if let Some(found) = kernels
            .iter()
            .find(|k| k.kind == KernelKind::JiepowerChromium)
        {
            return Ok(found.clone());
        }
    }
    // Priority #2: antidetect kernel matching the requested engine family
    if let Some(found) = kernels
        .iter()
        .find(|k| k.is_antidetect && k.kind.engine_family() == wanted_family)
    {
        return Ok(found.clone());
    }
    // Next prefer any antidetect kernel
    if let Some(found) = kernels.iter().find(|k| k.is_antidetect) {
        return Ok(found.clone());
    }
    // Finally fallback to system Chrome/Edge
    Ok(kernels[0].clone())
}

fn is_safe_launch_url(url: &str, profile_dir: &Path) -> bool {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') || trimmed.contains('\r') || trimmed.contains('\n') {
        return false;
    }
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        return true;
    }
    // Only allow our own generated local info start page inside the environment profile directory
    let expected = format!(
        "file:///{}",
        profile_dir
            .join("jiepower_start.html")
            .to_string_lossy()
            .replace('\\', "/")
    );
    trimmed.eq_ignore_ascii_case(&expected)
}

fn sanitize_cipher_suite_blacklist(raw: &str) -> Option<String> {
    let valid: Vec<String> = raw
        .split(|c: char| c == ',' || c == ';' || c.is_ascii_whitespace())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| {
            s.len() == 6
                && s.starts_with("0x")
                && s[2..].chars().all(|c| c.is_ascii_hexdigit())
        })
        .collect();
    if valid.is_empty() {
        None
    } else {
        Some(valid.join(","))
    }
}

fn sanitize_proxy_bypass_list(raw: &str) -> Option<String> {
    let valid: Vec<String> = raw
        .split(|c: char| c == ',' || c == ';' || c == '\n' || c == '\r')
        .map(str::trim)
        .filter(|s| {
            !s.is_empty()
                && s.len() <= 128
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '*' | ':' | '/' | '[' | ']' | '<' | '>'))
        })
        .map(ToOwned::to_owned)
        .collect();
    if valid.is_empty() {
        None
    } else {
        Some(valid.join(";"))
    }
}

pub(crate) fn parse_safe_custom_args(raw: &str) -> Vec<String> {
    // Strict allowlist of non-security UI / rendering Chromium switches.
    // Prevents proxy bypass, TLS bypass, sandbox weakening, file SOP bypass, or CDP origin exposure.
    const ALLOWED_EXACT: &[&str] = &[
        "--force-dark-mode",
        "--mute-audio",
        "--disable-gpu",
        "--disable-smooth-scrolling",
        "--start-maximized",
        "--disable-notifications",
        "--hide-scrollbars",
        "--disable-background-timer-throttling",
        "--disable-renderer-backgrounding",
        "--enable-features=OverlayScrollbar",
    ];
    const ALLOWED_PREFIXES: &[&str] = &[
        "--force-device-scale-factor=",
        "--window-size=",
        "--window-position=",
        "--lang=",
    ];
    raw.split(|c: char| c.is_whitespace() || c == ';')
        .map(str::trim)
        .filter(|tok| {
            if !tok.starts_with("--") || tok.len() < 4 || tok.len() > 80 {
                return false;
            }
            if !tok
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'=' | b'.' | b',' | b'_'))
            {
                return false;
            }
            let lower = tok.to_ascii_lowercase();
            ALLOWED_EXACT.iter().any(|a| *a == lower)
                || ALLOWED_PREFIXES.iter().any(|p| lower.starts_with(p))
        })
        .map(ToOwned::to_owned)
        .collect()
}

/// Extract a pure 4-segment Chromium version (`148.0.7778.215`) from version strings or folder names.
fn extract_semver4(raw: &str) -> Option<String> {
    raw.split(|c: char| !c.is_ascii_digit() && c != '.')
        .find(|tok| {
            let mut segs = tok.split('.');
            let count = tok.split('.').count();
            count == 4 && segs.all(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit()))
        })
        .map(ToOwned::to_owned)
}

/// Check if a Chromium profile already has a non-empty saved session (`Default/Sessions/Session_*` or `Tabs_*`).
fn has_saved_chromium_session(profile_dir: &Path) -> bool {
    let sessions_dir = profile_dir.join("Default").join("Sessions");
    let Ok(entries) = fs::read_dir(&sessions_dir) else {
        return false;
    };
    entries.flatten().any(|entry| {
        let name = entry.file_name();
        let s = name.to_string_lossy();
        (s.starts_with("Session_") || s.starts_with("Tabs_"))
            && entry.metadata().map(|m| m.is_file() && m.len() > 0).unwrap_or(false)
    })
}

/// Check if a Firefox/Camoufox profile already has a saved session store file.
fn has_saved_firefox_session(profile_dir: &Path) -> bool {
    let candidates = [
        profile_dir.join("sessionstore.jsonlz4"),
        profile_dir.join("sessionstore-backups").join("recovery.jsonlz4"),
        profile_dir.join("sessionstore-backups").join("previous.jsonlz4"),
    ];
    candidates
        .iter()
        .any(|p| p.metadata().map(|m| m.is_file() && m.len() > 0).unwrap_or(false))
}

/// Merge standard permission, DNS, session-restore & Accept-Language defaults into
/// `<profile>/Default/Preferences` without clobbering existing Chromium profile preferences.
fn sync_chromium_preferences(
    profile_dir: &Path,
    fingerprint: &Value,
    language: &str,
    proxied: bool,
    restore_session: bool,
) {
    let default_dir = profile_dir.join("Default");
    if fs::create_dir_all(&default_dir).is_err() {
        return;
    }
    let prefs_path = default_dir.join("Preferences");
    let mut prefs: Value = fs::read_to_string(&prefs_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .filter(Value::is_object)
        .unwrap_or_else(|| json!({}));

    // Default false so Notification.permission stays `"default"` like stock Chrome (not anomalous global `"denied"`).
    let disable_notifications = fingerprint
        .get("disableNotifications")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let geo_mode = fingerprint
        .get("geolocationMode")
        .and_then(Value::as_str)
        .unwrap_or("auto");
    // Only auto-allow (1) when explicit custom spoofing is active; keep `"auto"`/`"prompt"` at 3 (prompt)
    // so unspoofed PC sessions never silently leak host Windows Location / Wi-Fi BSSID!
    let geo_setting: i64 = match geo_mode {
        "block" => 2,
        "custom" => 1,
        _ => 3,
    };

    // Build realistic Chrome intl.accept_languages (e.g. "ja-JP,ja,en-US,en" or "en-US,en")
    // so navigator.language, navigator.languages, Web Workers, and Accept-Language HTTP header match natively without CDP!
    let clean_lang = language.trim();
    let accept_langs = if clean_lang.is_empty() {
        "en-US,en".to_string()
    } else {
        let base = clean_lang.split('-').next().unwrap_or(clean_lang);
        let mut parts: Vec<String> = vec![clean_lang.to_string()];
        if !base.eq_ignore_ascii_case(clean_lang) {
            parts.push(base.to_string());
        }
        if !base.eq_ignore_ascii_case("en") {
            parts.push("en-US".to_string());
            parts.push("en".to_string());
        } else if !clean_lang.eq_ignore_ascii_case("en-US") && !parts.iter().any(|p| p.eq_ignore_ascii_case("en")) {
            parts.push("en".to_string());
        }
        parts.join(",")
    };

    if let Some(root) = prefs.as_object_mut() {
        let intl_obj = root
            .entry("intl")
            .or_insert_with(|| json!({}))
            .as_object_mut();
        if let Some(intl) = intl_obj {
            intl.insert("accept_languages".to_string(), json!(accept_langs));
            intl.insert("selected_languages".to_string(), json!(accept_langs));
        }
        // Keep bookmarks bar hidden by default so chromeHeightDelta matches stock Chrome (95px instead of 129px)
        let bm_bar = root
            .entry("bookmark_bar")
            .or_insert_with(|| json!({}))
            .as_object_mut();
        if let Some(bm) = bm_bar {
            bm.entry("show_on_all_tabs").or_insert_with(|| json!(false));
        }
        if proxied {
            let net_obj = root
                .entry("net")
                .or_insert_with(|| json!({}))
                .as_object_mut();
            if let Some(n) = net_obj {
                n.insert("network_prediction_options".to_string(), json!(2));
            }
            let dns_obj = root
                .entry("dns_prefetching")
                .or_insert_with(|| json!({}))
                .as_object_mut();
            if let Some(d) = dns_obj {
                d.insert("enabled".to_string(), json!(false));
            }
        }
        let profile_obj = root
            .entry("profile")
            .or_insert_with(|| json!({}))
            .as_object_mut();
        if let Some(p) = profile_obj {
            if restore_session {
                // Normalize unclean crash flags so `--restore-last-session` silently restores
                // historical tabs without a "Restore pages?" crash bubble.
                // (Avoid mutating `session.restore_on_startup` directly in Preferences because
                // Chromium's PrefHashFilter treats unsigned edits as tampering and resets it.)
                p.insert("exit_type".to_string(), json!("Normal"));
                p.insert("exited_cleanly".to_string(), json!(true));
            }
            let defaults = p
                .entry("default_content_setting_values")
                .or_insert_with(|| json!({}))
                .as_object_mut();
            if let Some(d) = defaults {
                d.insert(
                    "notifications".to_string(),
                    json!(if disable_notifications { 2 } else { 3 }),
                );
                d.insert("geolocation".to_string(), json!(geo_setting));
            }
        }
    }
    if let Ok(bytes) = serde_json::to_vec(&prefs) {
        let _ = fs::write(&prefs_path, bytes);
    }

    // Disable built-in Async DNS & DNS-over-HTTPS in `<profile>/Local State` when proxied so
    // Chromium relies purely on remote proxy CONNECT/ATYP=0x03 hostname resolution without
    // needing `--host-resolver-rules` (which triggers Chrome's yellow unsupported-flag infobar).
    if proxied {
        let local_state_path = profile_dir.join("Local State");
        let mut local_state: Value = fs::read_to_string(&local_state_path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .filter(Value::is_object)
            .unwrap_or_else(|| json!({}));
        if let Some(root) = local_state.as_object_mut() {
            let doh = root
                .entry("dns_over_https")
                .or_insert_with(|| json!({}))
                .as_object_mut();
            if let Some(d) = doh {
                d.insert("mode".to_string(), json!("off"));
            }
            let async_dns = root
                .entry("async_dns")
                .or_insert_with(|| json!({}))
                .as_object_mut();
            if let Some(a) = async_dns {
                a.insert("enabled".to_string(), json!(false));
            }
        }
        if let Ok(bytes) = serde_json::to_vec(&local_state) {
            let _ = fs::write(&local_state_path, bytes);
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn build_launch_spec(
    kernel: &KernelInfo,
    profile_dir: &Path,
    environment_id: &str,
    fingerprint: &Value,
    geo_override: Option<&Value>,
    proxy_bridge_port: Option<u16>,
    proxy_bypass_list: Option<&str>,
    homepage: &str,
    extra_urls: &[String],
    privacy_mode: bool,
    wants_cdp: bool,
    external_extensions: &[String],
    force_open_urls: bool,
) -> Result<LaunchSpec, String> {
    // Always write `<profile>/jiepower_fp.json` for JiePower-Chromium & diagnostics
    let _ = persona::write_profile_fingerprint_config(
        profile_dir,
        environment_id,
        fingerprint,
        geo_override,
    )?;

    let clear_history_on_launch = fingerprint
        .get("clearHistoryOnLaunch")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let restore_session = !clear_history_on_launch
        && fingerprint
            .get("restoreTabs")
            .and_then(Value::as_bool)
            .unwrap_or(true);

    let seed = fingerprint
        .get("seed")
        .and_then(Value::as_u64)
        .map(|v| v as u32)
        .unwrap_or_else(|| persona::stable_seed_from_id(environment_id));
    let os = fingerprint
        .get("os")
        .and_then(Value::as_str)
        .unwrap_or("windows");
    let platform_version = fingerprint
        .get("platformVersion")
        .and_then(Value::as_str)
        .unwrap_or("15.0.0");
    let brand = fingerprint
        .get("brand")
        .and_then(Value::as_str)
        .unwrap_or("Chrome");
    let brand_version = fingerprint
        .get("brandVersion")
        .and_then(Value::as_str)
        .unwrap_or("");
    let concurrency = fingerprint
        .get("hardwareConcurrency")
        .and_then(Value::as_u64)
        .unwrap_or(8);
    let timezone = geo_override
        .and_then(|g| g.get("timezone"))
        .and_then(Value::as_str)
        .or_else(|| fingerprint.get("timezone").and_then(Value::as_str))
        .filter(|s| !s.is_empty())
        .unwrap_or("America/New_York");
    let language = geo_override
        .and_then(|g| g.get("language"))
        .and_then(Value::as_str)
        .or_else(|| fingerprint.get("language").and_then(Value::as_str))
        .filter(|s| !s.is_empty())
        .unwrap_or("en-US");

    match kernel.kind {
        KernelKind::Camoufox => {
            let width = fingerprint
                .get("viewport")
                .and_then(|v| v.get("width"))
                .and_then(Value::as_u64)
                .unwrap_or(1920);
            let height = fingerprint
                .get("viewport")
                .and_then(|v| v.get("height"))
                .and_then(Value::as_u64)
                .unwrap_or(1080);
            // Realistic desktop taskbar delta (40px) so availHeight < screen.height & outerHeight <= availHeight
            let avail_height = height.saturating_sub(40).max(480);
            let open_w = fingerprint
                .get("openWidth")
                .and_then(Value::as_u64)
                .unwrap_or(1280)
                .clamp(360, width);
            let open_h = fingerprint
                .get("openHeight")
                .and_then(Value::as_u64)
                .unwrap_or(800)
                .clamp(300, avail_height);

            let (lang_base, lang_region) = match language.split_once('-') {
                Some((l, r)) => (l.to_ascii_lowercase(), Some(r.to_ascii_uppercase())),
                None => (language.to_ascii_lowercase(), None),
            };
            let langs_arr = if lang_region.is_some() {
                json!([language, lang_base])
            } else {
                json!([language])
            };
            let dpr = fingerprint
                .get("deviceScaleFactor")
                .and_then(Value::as_f64)
                .unwrap_or(1.0)
                .clamp(1.0, 3.0);
            let oscpu = if os.eq_ignore_ascii_case("macos") {
                "Intel Mac OS X 10.15"
            } else {
                "Windows NT 10.0; Win64; x64"
            };
            let nav_platform = if os.eq_ignore_ascii_case("macos") {
                "MacIntel"
            } else {
                "Win32"
            };
            let ff_ua = if os.eq_ignore_ascii_case("macos") {
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:159.0) Gecko/20100101 Firefox/159.0"
            } else {
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:159.0) Gecko/20100101 Firefox/159.0"
            };
            let mut camou_cfg = json!({
                "window.outerWidth": open_w,
                "window.outerHeight": open_h,
                "window.devicePixelRatio": dpr,
                "screen.width": width,
                "screen.height": height,
                "screen.availWidth": width,
                "screen.availHeight": avail_height,
                "screen.colorDepth": 24,
                "screen.pixelDepth": 24,
                "navigator.userAgent": ff_ua,
                "navigator.hardwareConcurrency": concurrency,
                "navigator.platform": nav_platform,
                "navigator.oscpu": oscpu,
                "navigator.maxTouchPoints": 0,
                "navigator.language": language,
                "navigator.languages": langs_arr,
                "timezone": timezone,
                "locale:language": lang_base,
                "fonts": persona::fonts_for_os(os),
                "fonts:spacing_seed": seed,
            });
            if let Some(ref reg) = lang_region {
                camou_cfg["locale:region"] = json!(reg);
            }
            if let Some(vendor) = fingerprint
                .get("webglVendor")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                // Avoid Chrome-only ANGLE Metal syntax on macOS Firefox
                let ff_vendor = if os.eq_ignore_ascii_case("macos") && vendor.contains("Apple") {
                    "Apple"
                } else {
                    vendor
                };
                camou_cfg["webGl:vendor"] = json!(ff_vendor);
            }
            if let Some(renderer) = fingerprint
                .get("webglRenderer")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                let ff_renderer = if os.eq_ignore_ascii_case("macos") && renderer.contains("Apple M3") {
                    "Apple M3"
                } else if os.eq_ignore_ascii_case("macos") && renderer.contains("Apple M2") {
                    "Apple M2"
                } else if os.eq_ignore_ascii_case("macos") && renderer.contains("Apple") {
                    "Apple M1"
                } else {
                    renderer
                };
                camou_cfg["webGl:renderer"] = json!(ff_renderer);
            }
            if let Some(ip) = geo_override.and_then(|g| g.get("ip")).and_then(Value::as_str) {
                if !ip.is_empty() {
                    camou_cfg["webrtc:ipv4"] = json!(ip);
                }
            }
            let geo_mode = fingerprint
                .get("geolocationMode")
                .and_then(Value::as_str)
                .unwrap_or("auto");
            if geo_mode != "block" {
                let (lat, lon) = if geo_mode == "custom" {
                    (
                        fingerprint.get("geolocationLat").and_then(Value::as_f64),
                        fingerprint.get("geolocationLng").and_then(Value::as_f64),
                    )
                } else {
                    (
                        geo_override
                            .and_then(|g| g.get("latitude"))
                            .and_then(Value::as_f64)
                            .or_else(|| fingerprint.get("geolocationLat").and_then(Value::as_f64)),
                        geo_override
                            .and_then(|g| g.get("longitude"))
                            .and_then(Value::as_f64)
                            .or_else(|| fingerprint.get("geolocationLng").and_then(Value::as_f64)),
                    )
                };
                if let (Some(la), Some(lo)) = (lat, lon) {
                    let acc = fingerprint
                        .get("geolocationAccuracy")
                        .and_then(Value::as_f64)
                        .unwrap_or(35.0)
                        .clamp(5.0, 5000.0);
                    camou_cfg["geolocation:latitude"] = json!(la);
                    camou_cfg["geolocation:longitude"] = json!(lo);
                    camou_cfg["geolocation:accuracy"] = json!(acc);
                }
            }

            // Always rewrite Firefox user.js cleanly so switching proxy -> direct never leaves stale dead proxy ports!
            let mut prefs_lines = Vec::new();
            if let Some(port) = proxy_bridge_port {
                prefs_lines.push("user_pref(\"network.proxy.type\", 1);".to_string());
                prefs_lines.push("user_pref(\"network.proxy.http\", \"127.0.0.1\");".to_string());
                prefs_lines.push(format!("user_pref(\"network.proxy.http_port\", {port});"));
                prefs_lines.push("user_pref(\"network.proxy.ssl\", \"127.0.0.1\");".to_string());
                prefs_lines.push(format!("user_pref(\"network.proxy.ssl_port\", {port});"));
                prefs_lines.push("user_pref(\"network.proxy.share_proxy_settings\", true);".to_string());
                prefs_lines.push("user_pref(\"network.proxy.socks\", \"\");".to_string());
                prefs_lines.push("user_pref(\"network.proxy.socks_port\", 0);".to_string());
                prefs_lines.push("user_pref(\"network.proxy.socks_remote_dns\", true);".to_string());
                prefs_lines.push("user_pref(\"network.http.http3.enabled\", false);".to_string());
                prefs_lines.push("user_pref(\"media.peerconnection.ice.proxy_only_if_behind_proxy\", true);".to_string());
                let port_scan_protection = fingerprint
                    .get("portScanProtection")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                if port_scan_protection {
                    // Route loopback through proxy_bridge so localhost port-scan probes are blocked
                    prefs_lines.push("user_pref(\"network.proxy.allow_hijacking_localhost\", true);".to_string());
                    if let Some(bypass) = proxy_bypass_list.and_then(sanitize_proxy_bypass_list) {
                        let ff_bypass = bypass
                            .split(';')
                            .filter(|s| {
                                let l = s.trim().to_ascii_lowercase();
                                !matches!(l.as_str(), "localhost" | "127.0.0.1" | "::1" | "[::1]")
                            })
                            .collect::<Vec<_>>()
                            .join(", ");
                        prefs_lines.push(format!("user_pref(\"network.proxy.no_proxies_on\", \"{ff_bypass}\");"));
                    } else {
                        prefs_lines.push("user_pref(\"network.proxy.no_proxies_on\", \"\");".to_string());
                    }
                } else if let Some(bypass) = proxy_bypass_list.and_then(sanitize_proxy_bypass_list) {
                    let ff_bypass = bypass.replace(';', ", ");
                    prefs_lines.push(format!("user_pref(\"network.proxy.no_proxies_on\", \"{ff_bypass}\");"));
                } else {
                    prefs_lines.push("user_pref(\"network.proxy.no_proxies_on\", \"localhost, 127.0.0.1\");".to_string());
                }
            } else {
                prefs_lines.push("user_pref(\"network.proxy.type\", 0);".to_string());
                prefs_lines.push("user_pref(\"network.proxy.socks\", \"\");".to_string());
                prefs_lines.push("user_pref(\"network.proxy.socks_port\", 0);".to_string());
            }
            // Always block local IPv6 & Mozilla DoH (TRR) bypass so neither proxy nor system TUN/VPN leaks ISP DNS
            prefs_lines.push("user_pref(\"network.dns.disableIPv6\", true);".to_string());
            prefs_lines.push("user_pref(\"network.trr.mode\", 5);".to_string());
            // Prevent Chinese/host Windows SAPI voices from leaking into non-matching Camoufox locales
            let speech_real = fingerprint.get("speechVoicesMode").and_then(Value::as_str) == Some("real");
            if !speech_real {
                prefs_lines.push("user_pref(\"media.webspeech.synth.enabled\", false);".to_string());
            }
            let webrtc_disabled = fingerprint.get("webRtcMode").and_then(Value::as_str) == Some("disable");
            prefs_lines.push(format!(
                "user_pref(\"media.peerconnection.enabled\", {});",
                if webrtc_disabled { "false" } else { "true" }
            ));
            prefs_lines.push(format!(
                "user_pref(\"geo.enabled\", {});",
                if geo_mode == "block" { "false" } else { "true" }
            ));
            // Keep window.Notification intact like stock Firefox; use permission default (2=deny, 0=prompt) instead of deleting API!
            let disable_notifs = fingerprint
                .get("disableNotifications")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            prefs_lines.push("user_pref(\"dom.webnotifications.enabled\", true);".to_string());
            prefs_lines.push(format!(
                "user_pref(\"permissions.default.desktop-notification\", {});",
                if disable_notifs { 2 } else { 0 }
            ));
            let disable_autoplay = fingerprint
                .get("disableAutoplay")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            prefs_lines.push(format!(
                "user_pref(\"media.autoplay.default\", {});",
                if disable_autoplay { 5 } else { 1 }
            ));
            let ff_accept_lang = if lang_region.is_some() {
                format!("{language}, {lang_base}")
            } else {
                language.to_string()
            };
            prefs_lines.push(format!(
                "user_pref(\"intl.accept_languages\", \"{ff_accept_lang}\");"
            ));
            if restore_session {
                prefs_lines.push("user_pref(\"browser.startup.page\", 3);".to_string());
                prefs_lines.push("user_pref(\"browser.sessionstore.resume_from_crash\", true);".to_string());
                prefs_lines.push("user_pref(\"browser.sessionstore.max_resumed_crashes\", -1);".to_string());
            } else {
                prefs_lines.push("user_pref(\"browser.startup.page\", 1);".to_string());
            }
            let _ = fs::write(profile_dir.join("user.js"), prefs_lines.join("\n") + "\n");

            let should_restore_tabs =
                restore_session && !force_open_urls && has_saved_firefox_session(profile_dir);
            let mut args = vec![
                "-profile".to_string(),
                profile_dir.to_string_lossy().to_string(),
                "-no-remote".to_string(),
            ];
            if !should_restore_tabs {
                let safe_homepage = if is_safe_launch_url(homepage, profile_dir) {
                    homepage.trim().to_string()
                } else {
                    "https://www.browserscan.net".to_string()
                };
                args.push(safe_homepage);
                for url in extra_urls {
                    if is_safe_launch_url(url, profile_dir) {
                        args.push(url.trim().to_string());
                    }
                }
            }
            let camou_prefs = json!({
                "intl.locale.requested": language,
                "intl.accept_languages": ff_accept_lang,
                "network.dns.disableIPv6": true,
                "network.trr.mode": 5,
                "media.webspeech.synth.enabled": speech_real
            });
            // Chunk CAMOU_CONFIG_1..N at <=1800 bytes so Windows's 2047-char per-var Camoufox limit NEVER truncates JSON!
            let cfg_str = camou_cfg.to_string();
            let mut env: Vec<(String, String)> = Vec::new();
            const CHUNK_LIMIT: usize = 1800;
            let mut idx = 1usize;
            let mut start = 0usize;
            while start < cfg_str.len() {
                let mut end = (start + CHUNK_LIMIT).min(cfg_str.len());
                while end < cfg_str.len() && !cfg_str.is_char_boundary(end) {
                    end -= 1;
                }
                env.push((format!("CAMOU_CONFIG_{idx}"), cfg_str[start..end].to_string()));
                idx += 1;
                start = end;
            }
            env.push(("CAMOU_PREFS_1".to_string(), camou_prefs.to_string()));
            Ok(LaunchSpec {
                executable: kernel.executable.clone(),
                args,
                env,
            })
        }
        KernelKind::JiepowerChromium | KernelKind::FingerprintChromium | KernelKind::SystemChrome => {
            // Never pass `--enable-automation` or `--disable-blink-features=AutomationControlled`:
            // without `--enable-automation`, Chrome natively reports `navigator.webdriver === false`,
            // and omitting `--disable-blink-features=AutomationControlled` eliminates Chrome's yellow
            // "unsupported command-line flag" infobar and keeps innerHeight identical to stock Chrome.
            let should_restore_tabs =
                restore_session && !force_open_urls && has_saved_chromium_session(profile_dir);
            let mut args = vec![
                format!("--user-data-dir={}", profile_dir.to_string_lossy()),
                "--no-first-run".to_string(),
                "--no-default-browser-check".to_string(),
            ];
            if should_restore_tabs {
                args.push("--restore-last-session".to_string());
            } else {
                args.push("--new-window".to_string());
            }

            // Note: JiepowerChromium reads all fingerprint settings directly from
            // `<profile>/jiepower_fp.json` (Patch 001), keeping argv identical to stock Chrome!
            if kernel.kind == KernelKind::FingerprintChromium {
                let os_type = fingerprint
                    .get("osType")
                    .and_then(Value::as_str)
                    .unwrap_or("pc")
                    .to_ascii_lowercase();
                let is_mobile_fp = os_type == "android" || os_type == "ios";
                // Fingerprint Chromium 148 maps `seed % 3` -> deviceMemory {0: 8, 1: 16, 2: 32}.
                // Aligning `fp_seed` to a multiple of 3 keeps `navigator.deviceMemory === 8` per W3C spec.
                let fp_seed = (seed - (seed % 3)).max(3);
                args.push(format!("--fingerprint={fp_seed}"));
                // Avoid passing conflicting desktop `--fingerprint-platform=windows` in mobile emulation mode,
                // while still keeping `--fingerprint-brand=Chrome` so Sec-CH-UA brands include "Google Chrome".
                if !is_mobile_fp {
                    args.push(format!("--fingerprint-platform={os}"));
                    args.push(format!("--fingerprint-platform-version={platform_version}"));
                }
                args.push(format!("--fingerprint-brand={brand}"));
                // Pass authentic Chrome release version (even when kernel.version is a folder name)
                // so Sec-CH-UA-Full-Version-List never invents nonexistent patch builds.
                let effective_brand_ver = if !brand_version.is_empty() {
                    brand_version.to_string()
                } else {
                    extract_semver4(&kernel.version)
                        .or_else(|| extract_semver4(&kernel.name))
                        .unwrap_or_default()
                };
                if !effective_brand_ver.is_empty() {
                    args.push(format!("--fingerprint-brand-version={effective_brand_ver}"));
                }
                args.push(format!("--fingerprint-hardware-concurrency={concurrency}"));
                args.push(format!("--timezone={timezone}"));
                args.push(format!("--lang={language}"));

                let mut disabled = Vec::new();
                // Fingerprint Chromium's naive 2D canvas noise alters solid fillRect pixels (detected by solid-fill Canvas Lie checks).
                // Disable it in default "safe" mode unless user explicitly selects canvasMode="noise".
                let canvas_mode = fingerprint
                    .get("canvasMode")
                    .and_then(Value::as_str)
                    .unwrap_or("safe");
                if canvas_mode != "noise"
                    || fingerprint.get("canvasNoise").and_then(Value::as_bool) == Some(false)
                {
                    disabled.push("canvas");
                }
                if fingerprint.get("audioNoise").and_then(Value::as_bool) == Some(false) {
                    disabled.push("audio");
                }
                if fingerprint.get("clientRectsNoise").and_then(Value::as_bool) == Some(false) {
                    disabled.push("clientrects");
                }
                if fingerprint.get("fontProtection").and_then(Value::as_bool) == Some(false) {
                    disabled.push("font");
                }
                if !disabled.is_empty() {
                    args.push(format!("--disable-spoofing={}", disabled.join(",")));
                }
            }

            if !external_extensions.is_empty() {
                // Only pass --load-extension (never --disable-extensions-except) so user-installed Chrome Web Store extensions keep working!
                args.push(format!("--load-extension={}", external_extensions.join(",")));
            }

            if privacy_mode {
                // Keep privacy flags minimal & authentic (matching stock Chrome behavior)
                args.extend([
                    "--disable-background-mode".to_string(),
                    "--disable-sync".to_string(),
                    "--no-pings".to_string(),
                ]);
            }

            let webrtc_mode = fingerprint
                .get("webRtcMode")
                .and_then(Value::as_str)
                .unwrap_or("replace");
            // Always disable non-proxied UDP when proxied (including JiePower-Chromium replace mode)
            // so STUN UDP packets never bypass the proxy tunnel and leak real ISP IP.
            if matches!(webrtc_mode, "disable" | "proxy")
                || (webrtc_mode == "replace" && (proxy_bridge_port.is_some() || kernel.kind != KernelKind::JiepowerChromium))
            {
                args.push("--force-webrtc-ip-handling-policy=disable_non_proxied_udp".to_string());
            }

            sync_chromium_preferences(
                profile_dir,
                fingerprint,
                &language,
                proxy_bridge_port.is_some(),
                restore_session,
            );

            let os_type = fingerprint
                .get("osType")
                .and_then(Value::as_str)
                .unwrap_or("pc")
                .to_ascii_lowercase();
            let is_mobile = os_type == "android" || os_type == "ios";

            // Window size, position & maximized state
            let start_maximized = fingerprint
                .get("startMaximized")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let remember_bounds = fingerprint
                .get("rememberWindowBounds")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let default_w = if is_mobile { 430 } else { 1280 };
            let default_h = if is_mobile { 900 } else { 800 };
            let open_w = fingerprint
                .get("openWidth")
                .and_then(Value::as_u64)
                .unwrap_or(default_w)
                .clamp(360, 3840);
            let open_h = fingerprint
                .get("openHeight")
                .and_then(Value::as_u64)
                .unwrap_or(default_h)
                .clamp(300, 2160);
            if start_maximized && !is_mobile {
                args.push("--start-maximized".to_string());
            } else if remember_bounds {
                if let Some(bounds) = fingerprint.get("lastWindowBounds").and_then(Value::as_object) {
                    let bw = bounds.get("width").and_then(Value::as_i64).unwrap_or(0);
                    let bh = bounds.get("height").and_then(Value::as_i64).unwrap_or(0);
                    let bl = bounds.get("left").and_then(Value::as_i64).unwrap_or(0);
                    let bt = bounds.get("top").and_then(Value::as_i64).unwrap_or(0);
                    if bw >= 320 && bh >= 240 && bw <= 3840 && bh <= 2160 && bl >= 0 && bt >= 0 && bl <= 3840 && bt <= 2160 {
                        args.push(format!("--window-position={bl},{bt}"));
                        args.push(format!("--window-size={bw},{bh}"));
                    } else {
                        args.push(format!("--window-size={open_w},{open_h}"));
                    }
                } else {
                    args.push(format!("--window-size={open_w},{open_h}"));
                }
            } else {
                args.push(format!("--window-size={open_w},{open_h}"));
            }

            if let Some(port) = proxy_bridge_port {
                args.push(format!("--proxy-server=http://127.0.0.1:{port}"));
                // Prevent QUIC UDP bypass; remote hostname resolution is handled by proxy_bridge
                // (CONNECT / SOCKS5 ATYP=0x03) plus Local State DoH/async_dns disable, avoiding
                // `--host-resolver-rules` which triggers Chrome's yellow unsupported-flag infobar.
                args.push("--disable-quic".to_string());
                let port_scan_protection = fingerprint
                    .get("portScanProtection")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                let user_bypass = proxy_bypass_list.and_then(sanitize_proxy_bypass_list);
                if port_scan_protection {
                    // `<-loopback>` disables Chromium's implicit loopback proxy bypass so webpage
                    // probes to 127.0.0.1 / localhost / ::1 are intercepted & blocked by proxy_bridge.
                    let filtered_user: Vec<&str> = user_bypass
                        .as_deref()
                        .unwrap_or("")
                        .split(';')
                        .map(str::trim)
                        .filter(|s| {
                            !s.is_empty()
                                && !matches!(
                                    s.to_ascii_lowercase().as_str(),
                                    "localhost" | "127.0.0.1" | "::1" | "[::1]" | "<-loopback>"
                                )
                        })
                        .collect();
                    let bypass = if filtered_user.is_empty() {
                        "<-loopback>".to_string()
                    } else {
                        format!("<-loopback>;{}", filtered_user.join(";"))
                    };
                    args.push(format!("--proxy-bypass-list={bypass}"));
                } else if let Some(bypass) = user_bypass {
                    args.push(format!("--proxy-bypass-list={bypass}"));
                }
            }

            // Native Chromium TLS / SSL cipher suite blacklist (JA3/JA4 tuning)
            if let Some(raw_suites) = fingerprint.get("disableSslCipherSuites").and_then(Value::as_str) {
                if let Some(suites) = sanitize_cipher_suite_blacklist(raw_suites) {
                    args.push(format!("--cipher-suite-blacklist={suites}"));
                }
            }

            if fingerprint.get("muteAudio").and_then(Value::as_bool) == Some(true) {
                args.push("--mute-audio".to_string());
            }
            if fingerprint.get("hardwareAcceleration").and_then(Value::as_bool) == Some(false) {
                args.push("--disable-gpu".to_string());
            }
            if fingerprint.get("disableImages").and_then(Value::as_bool) == Some(true) {
                args.push("--blink-settings=imagesEnabled=false".to_string());
            }
            if fingerprint.get("disableNotifications").and_then(Value::as_bool) == Some(true) {
                args.push("--disable-notifications".to_string());
            }
            if fingerprint.get("disableAutoplay").and_then(Value::as_bool) == Some(true) {
                args.push("--autoplay-policy=document-user-activation-required".to_string());
            }
            // FingerprintChromium spoofs WebGL GPU in C++ but leaves WebGPU exposing the host GPU.
            // Disabling WebGPUService prevents WebGL/WebGPU hardware vendor contradictions.
            let webgpu_mode = fingerprint
                .get("webGpuMode")
                .and_then(Value::as_str)
                .unwrap_or("match-webgl");
            if webgpu_mode == "disable"
                || (kernel.kind == KernelKind::FingerprintChromium && webgpu_mode == "match-webgl")
            {
                args.push("--disable-features=WebGPUService".to_string());
            }

            // Safe user-supplied custom Chromium launch flags
            if let Some(raw_custom) = fingerprint.get("customLaunchArgs").and_then(Value::as_str) {
                args.extend(parse_safe_custom_args(raw_custom));
            }

            if wants_cdp {
                args.push("--remote-debugging-address=127.0.0.1".to_string());
                args.push("--remote-debugging-port=0".to_string());
            }

            if !should_restore_tabs {
                let safe_homepage = if is_safe_launch_url(homepage, profile_dir) {
                    homepage.trim().to_string()
                } else {
                    "https://www.browserscan.net".to_string()
                };
                args.push(safe_homepage);
                for url in extra_urls {
                    if is_safe_launch_url(url, profile_dir) {
                        args.push(url.trim().to_string());
                    }
                }
            }
            Ok(LaunchSpec {
                executable: kernel.executable.clone(),
                args,
                env: Vec::new(),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_chromium_spec_includes_seed_and_proxy_bridge() {
        let kernel = KernelInfo {
            id: "fp-test".into(),
            name: "Fingerprint Chromium".into(),
            kind: KernelKind::FingerprintChromium,
            version: "144".into(),
            executable: "C:\\kernels\\chrome.exe".into(),
            is_antidetect: true,
            source: "test".into(),
        };
        let profile = std::env::temp_dir().join(format!("jiepower-km-{}", uuid::Uuid::new_v4()));
        let fp = persona::generate_persona_fingerprint(Some("windows"));
        let geo = json!({"ip": "198.51.100.8", "timezone": "America/Chicago", "language": "en-US"});
        let spec = build_launch_spec(
            &kernel,
            &profile,
            "env-1",
            &fp,
            Some(&geo),
            Some(54321),
            Some("localhost,*.internal"),
            "https://browserscan.net",
            &[],
            true,
            false,
            &[],
            false,
        )
        .unwrap();

        let fp_seed_arg = spec
            .args
            .iter()
            .find_map(|a| a.strip_prefix("--fingerprint="))
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap();
        assert_eq!(fp_seed_arg % 3, 0, "FingerprintChromium seed must be multiple of 3 for W3C deviceMemory=8");
        let prefs: Value = serde_json::from_str(
            &fs::read_to_string(profile.join("Default").join("Preferences")).unwrap(),
        )
        .unwrap();
        assert_eq!(prefs["intl"]["accept_languages"], "en-US,en");
        assert!(spec.args.iter().any(|a| a == "--timezone=America/Chicago"));
        assert!(spec.args.iter().any(|a| a == "--proxy-server=http://127.0.0.1:54321"));
        assert!(spec.args.iter().any(|a| a == "--proxy-bypass-list=<-loopback>;*.internal"));
        assert!(spec.args.iter().any(|a| a == "--disable-quic"));
        assert!(
            !spec.args.iter().any(|a| a.starts_with("--host-resolver-rules")),
            "Must not pass --host-resolver-rules (triggers Chrome yellow infobar & shrinks innerHeight)"
        );
        assert!(!spec.args.iter().any(|a| a.starts_with("--remote-debugging")));
        assert!(profile.join("jiepower_fp.json").exists());
        assert!(profile.join("Default").join("Preferences").exists());
        let local_state: Value = serde_json::from_str(
            &fs::read_to_string(profile.join("Local State")).unwrap(),
        )
        .unwrap();
        assert_eq!(local_state["dns_over_https"]["mode"], "off");
        assert_eq!(local_state["async_dns"]["enabled"], false);
        let _ = fs::remove_dir_all(profile);
    }

    #[test]
    fn jiepower_chromium_keeps_argv_clean_of_fingerprint_flags() {
        let kernel = KernelInfo {
            id: "jp-test".into(),
            name: "JiePower Chromium".into(),
            kind: KernelKind::JiepowerChromium,
            version: "144".into(),
            executable: "C:\\kernels\\jiepower-chrome.exe".into(),
            is_antidetect: true,
            source: "test".into(),
        };
        let profile = std::env::temp_dir().join(format!("jiepower-km2-{}", uuid::Uuid::new_v4()));
        let mut fp = persona::generate_persona_fingerprint(Some("windows"));
        fp["disableSslCipherSuites"] = json!("0x002f, invalid, 0x0035");
        fp["customLaunchArgs"] = json!("--force-dark-mode --no-sandbox --proxy-server=evil:80");
        fp["lastWindowBounds"] = json!({"left": 120, "top": 80, "width": 1360, "height": 840});
        let spec = build_launch_spec(
            &kernel,
            &profile,
            "env-2",
            &fp,
            None,
            None,
            None,
            "https://browserscan.net",
            &[],
            true,
            false,
            &[],
            false,
        )
        .unwrap();

        assert!(!spec.args.iter().any(|a| a.starts_with("--fingerprint")));
        assert!(spec.args.iter().any(|a| a == "--cipher-suite-blacklist=0x002f,0x0035"));
        assert!(spec.args.iter().any(|a| a == "--window-position=120,80"));
        assert!(spec.args.iter().any(|a| a == "--window-size=1360,840"));
        assert!(spec.args.iter().any(|a| a == "--force-dark-mode"));
        assert!(!spec.args.iter().any(|a| a == "--no-sandbox"));
        assert!(!spec.args.iter().any(|a| a.contains("AutomationControlled")));
        assert!(!spec.args.iter().any(|a| a.contains("evil:80")));
        assert!(profile.join("jiepower_fp.json").exists());
        let _ = fs::remove_dir_all(profile);
    }

    #[test]
    fn camoufox_direct_resets_stale_proxy_and_sets_realistic_avail_height() {
        let kernel = KernelInfo {
            id: "camou-test".into(),
            name: "Camoufox".into(),
            kind: KernelKind::Camoufox,
            version: "159".into(),
            executable: "C:\\kernels\\camoufox.exe".into(),
            is_antidetect: true,
            source: "test".into(),
        };
        let profile = std::env::temp_dir().join(format!("jiepower-camou-{}", uuid::Uuid::new_v4()));
        let mut fp = persona::generate_persona_fingerprint(Some("windows"));
        fp["viewport"] = json!({"width": 1920, "height": 1080});
        fp["openWidth"] = json!(1280);
        fp["openHeight"] = json!(800);
        fp["webRtcMode"] = json!("disable");
        fp["geolocationMode"] = json!("block");

        // 1. Launch with proxy
        let _ = build_launch_spec(
            &kernel,
            &profile,
            "env-camou",
            &fp,
            None,
            Some(51234),
            Some("localhost,*.corp"),
            "https://browserscan.net",
            &[],
            true,
            false,
            &[],
            false,
        )
        .unwrap();
        let user_js_proxied = fs::read_to_string(profile.join("user.js")).unwrap();
        assert!(user_js_proxied.contains("network.proxy.type\", 1"));
        assert!(user_js_proxied.contains("51234"));
        assert!(user_js_proxied.contains("media.peerconnection.enabled\", false"));
        assert!(user_js_proxied.contains("geo.enabled\", false"));

        // 2. Switch back to direct (None proxy_bridge_port) -> must reset to proxy.type = 0!
        let spec_direct = build_launch_spec(
            &kernel,
            &profile,
            "env-camou",
            &fp,
            None,
            None,
            None,
            "https://browserscan.net",
            &[],
            true,
            false,
            &[],
            false,
        )
        .unwrap();
        let user_js_direct = fs::read_to_string(profile.join("user.js")).unwrap();
        assert!(user_js_direct.contains("network.proxy.type\", 0"));
        assert!(!user_js_direct.contains("51234"));
        assert!(user_js_direct.contains("network.dns.disableIPv6\", true"));
        assert!(user_js_direct.contains("network.trr.mode\", 5"));

        // 3. Verify realistic taskbar geometry & chunked CAMOU_CONFIG_1..N (<=1800 chars per var)
        let mut camou_joined = String::new();
        for (k, v) in &spec_direct.env {
            if k.starts_with("CAMOU_CONFIG_") {
                assert!(v.len() <= 1800, "Camoufox env chunk {k} exceeded 1800 bytes ({})", v.len());
                camou_joined.push_str(v);
            }
        }
        let camou_val: Value = serde_json::from_str(&camou_joined).unwrap();
        assert_eq!(camou_val["screen.height"], 1080);
        assert_eq!(camou_val["screen.availHeight"], 1040);
        assert!(camou_val["window.outerHeight"].as_u64().unwrap() <= 1040);
        assert!(camou_val["navigator.userAgent"].as_str().unwrap().contains("Firefox/159.0"));
        assert!(camou_val["fonts:spacing_seed"].as_u64().is_some());
        assert_eq!(camou_val["screen.colorDepth"], 24);
        assert!(user_js_direct.contains("dom.webnotifications.enabled\", true"));
        assert!(user_js_direct.contains("media.webspeech.synth.enabled\", false"));

        let _ = fs::remove_dir_all(profile);
    }

    #[test]
    fn mobile_chromium_omits_desktop_platform_flag_and_keeps_webstore_extensions() {
        let kernel = KernelInfo {
            id: "fp-mob".into(),
            name: "Fingerprint Chromium".into(),
            kind: KernelKind::FingerprintChromium,
            version: "148".into(),
            executable: "C:\\kernels\\chrome.exe".into(),
            is_antidetect: true,
            source: "test".into(),
        };
        let profile = std::env::temp_dir().join(format!("jiepower-mob-{}", uuid::Uuid::new_v4()));
        let mut fp = persona::generate_persona_fingerprint(Some("windows"));
        fp["osType"] = json!("android");
        let ext = vec!["C:\\ext\\helper".to_string()];
        let spec = build_launch_spec(
            &kernel,
            &profile,
            "env-mob",
            &fp,
            None,
            None,
            None,
            "https://browserscan.net",
            &[],
            true,
            true,
            &ext,
            false,
        )
        .unwrap();

        assert!(!spec.args.iter().any(|a| a.starts_with("--fingerprint-platform=")));
        assert!(spec.args.iter().any(|a| a == "--load-extension=C:\\ext\\helper"));
        assert!(!spec.args.iter().any(|a| a.starts_with("--disable-extensions-except")));
        let _ = fs::remove_dir_all(profile);
    }

    #[test]
    fn resolve_kernel_prioritizes_jiepower_chromium_over_fingerprint_chromium() {
        let base = std::env::temp_dir().join(format!("jiepower-prio-{}", uuid::Uuid::new_v4()));
        let fp_dir = base.join("kernels").join("fingerprint-chromium-148.0.7778.215");
        let jp_dir = base.join("kernels").join("jiepower-chromium-148.0.7778.215");
        fs::create_dir_all(&fp_dir).unwrap();
        fs::create_dir_all(&jp_dir).unwrap();
        let fp_exe = fp_dir.join("chrome.exe");
        let jp_exe = jp_dir.join("jiepower-chrome.exe");
        fs::write(&fp_exe, b"fp").unwrap();
        fs::write(&jp_exe, b"jp").unwrap();

        // Register FingerprintChromium BEFORE JiepowerChromium to prove kind-priority wins over order
        let _ = register_kernel(
            &base,
            "Fingerprint Chromium 148".into(),
            KernelKind::FingerprintChromium,
            "148.0.7778.215".into(),
            fp_exe.to_string_lossy().to_string(),
        )
        .unwrap();
        let _ = register_kernel(
            &base,
            "JiePower-Chromium 148".into(),
            KernelKind::JiepowerChromium,
            "148.0.7778.215".into(),
            jp_exe.to_string_lossy().to_string(),
        )
        .unwrap();

        let resolved = resolve_kernel(&base, &json!({}), None, Some("chromium")).unwrap();
        assert_eq!(resolved.kind, KernelKind::JiepowerChromium);
        assert!(resolved.executable.ends_with("jiepower-chrome.exe"));

        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn chromium_restores_historical_tabs_when_session_exists() {
        let kernel = KernelInfo {
            id: "fp-sess".into(),
            name: "Fingerprint Chromium".into(),
            kind: KernelKind::FingerprintChromium,
            version: "148.0.7778.215".into(),
            executable: "C:\\kernels\\chrome.exe".into(),
            is_antidetect: true,
            source: "test".into(),
        };
        let profile = std::env::temp_dir().join(format!("jiepower-sess-{}", uuid::Uuid::new_v4()));
        let fp = persona::generate_persona_fingerprint(Some("windows"));

        // 1. First launch (no saved session): opens homepage + extra URLs and writes restore_on_startup=1
        let spec_first = build_launch_spec(
            &kernel,
            &profile,
            "env-sess",
            &fp,
            None,
            None,
            None,
            "https://example.com",
            &["https://example.org".to_string()],
            true,
            false,
            &[],
            false,
        )
        .unwrap();
        assert!(spec_first.args.iter().any(|a| a == "--new-window"));
        assert!(!spec_first.args.iter().any(|a| a == "--restore-last-session"));
        assert!(spec_first.args.iter().any(|a| a == "https://example.com"));
        assert!(spec_first.args.iter().any(|a| a == "https://example.org"));
        let prefs: Value = serde_json::from_str(
            &fs::read_to_string(profile.join("Default").join("Preferences")).unwrap(),
        )
        .unwrap();
        assert_eq!(prefs["profile"]["exit_type"], "Normal");
        assert_eq!(prefs["profile"]["exited_cleanly"], true);

        // 2. Subsequent launch after Chromium saved a session file: passes --restore-last-session and omits --new-window / positional URLs
        let sessions_dir = profile.join("Default").join("Sessions");
        fs::create_dir_all(&sessions_dir).unwrap();
        fs::write(sessions_dir.join("Session_13442297775246124"), b"SNSS\x01\x00\x00\x00").unwrap();

        let spec_reopen = build_launch_spec(
            &kernel,
            &profile,
            "env-sess",
            &fp,
            None,
            None,
            None,
            "https://example.com",
            &["https://example.org".to_string()],
            true,
            false,
            &[],
            false,
        )
        .unwrap();
        assert!(spec_reopen.args.iter().any(|a| a == "--restore-last-session"));
        assert!(!spec_reopen.args.iter().any(|a| a == "--new-window"));
        assert!(!spec_reopen.args.iter().any(|a| a == "https://example.com"));
        assert!(!spec_reopen.args.iter().any(|a| a == "https://example.org"));

        // 3. Explicit force_open_urls (e.g. warmup/RPA) still opens the requested URLs
        let spec_warmup = build_launch_spec(
            &kernel,
            &profile,
            "env-sess",
            &fp,
            None,
            None,
            None,
            "https://example.com",
            &[],
            true,
            false,
            &[],
            true,
        )
        .unwrap();
        assert!(!spec_warmup.args.iter().any(|a| a == "--restore-last-session"));
        assert!(spec_warmup.args.iter().any(|a| a == "https://example.com"));

        let _ = fs::remove_dir_all(profile);
    }

    #[test]
    fn custom_launch_args_allowlist_blocks_dangerous_flags() {
        let parsed = parse_safe_custom_args(
            "--force-dark-mode --mute-audio --window-size=1280,800 --proxy-bypass-list=* --remote-allow-origins=* --ignore-certificate-errors --allow-file-access-from-files --disable-gpu-sandbox --log-net-log=C:\\x.json --js-flags=--expose-gc",
        );
        assert_eq!(
            parsed,
            vec!["--force-dark-mode", "--mute-audio", "--window-size=1280,800"]
        );
    }

    #[test]
    fn chromium_proxy_enables_loopback_port_scan_protection() {
        let profile = std::env::temp_dir().join(format!("jp-loopback-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&profile).unwrap();
        let kernel = KernelInfo {
            id: "test-fp".into(),
            name: "Fingerprint Chromium 148".into(),
            kind: KernelKind::FingerprintChromium,
            version: "148.0.7778.215".into(),
            executable: "C:\\chrome.exe".into(),
            is_antidetect: true,
            source: "test".into(),
        };
        let fp = json!({ "portScanProtection": true, "seed": 12345 });
        let spec = build_launch_spec(
            &kernel,
            &profile,
            "env-lb",
            &fp,
            None,
            Some(18888),
            Some("*.corp.example"),
            "https://example.com",
            &[],
            true,
            false,
            &[],
            false,
        )
        .unwrap();
        assert!(spec
            .args
            .iter()
            .any(|a| a == "--proxy-bypass-list=<-loopback>;*.corp.example"));
        let _ = fs::remove_dir_all(&profile);
    }
}
