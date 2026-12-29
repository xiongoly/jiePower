//! Cookie import/export (JSON & Netscape formats) and safe profile cache cleanup.

use serde_json::{json, Value};
use std::fs;
use std::path::Path;

fn cookies_store_path(profile_dir: &Path) -> std::path::PathBuf {
    profile_dir.join("jiepower_cookies.json")
}

fn cookie_dek_for_profile(profile_dir: &Path) -> Option<[u8; 32]> {
    // Profile directories live at `<app_data_dir>/profiles/<env_id>`
    let data_dir = profile_dir.parent().and_then(|p| p.parent())?;
    crate::secret_store::master_key_for_dir(data_dir)
}

fn read_cookies_file_decrypted(profile_dir: &Path) -> Option<Vec<Value>> {
    let raw = fs::read_to_string(cookies_store_path(profile_dir)).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Some(Vec::new());
    }
    let dek = cookie_dek_for_profile(profile_dir);
    let plain = crate::secret_store::unprotect_secret_fast(trimmed, dek.as_ref());
    serde_json::from_str::<Vec<Value>>(&plain).ok()
}

/// Parse either JSON cookie array (EditThisCookie / Playwright / BitBrowser format)
/// or Netscape HTTP Cookie File tab-separated lines.
pub fn parse_cookies_input(raw: &str) -> Result<Vec<Value>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if trimmed.starts_with('[') {
        let parsed: Value =
            serde_json::from_str(trimmed).map_err(|e| format!("Invalid Cookie JSON: {e}"))?;
        let arr = parsed
            .as_array()
            .ok_or("Cookie JSON must be an array")?;
        return Ok(arr.clone());
    }

    // Netscape format: domain \t flag \t path \t secure \t expiration \t name \t value
    let mut cookies = Vec::new();
    for line in trimmed.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = l.split('\t').collect();
        if cols.len() < 7 {
            continue;
        }
        let expires = cols[4].trim().parse::<f64>().unwrap_or(0.0);
        cookies.push(json!({
            "domain": cols[0].trim(),
            "httpOnly": false,
            "path": cols[2].trim(),
            "secure": cols[3].trim().eq_ignore_ascii_case("TRUE"),
            "expirationDate": expires,
            "name": cols[5].trim(),
            "value": cols[6].trim()
        }));
    }
    if cookies.is_empty() {
        return Err("No valid JSON or Netscape cookies found".into());
    }
    Ok(cookies)
}

pub fn import_cookies(profile_dir: &Path, raw: &str) -> Result<Value, String> {
    let cookies = parse_cookies_input(raw)?;
    fs::create_dir_all(profile_dir).map_err(|e| e.to_string())?;
    let path = cookies_store_path(profile_dir);
    let json_text = serde_json::to_string(&cookies).map_err(|e| e.to_string())?;
    let dek = cookie_dek_for_profile(profile_dir);
    let protected = crate::secret_store::protect_secret_fast(&json_text, dek.as_ref());
    fs::write(&path, protected.as_bytes()).map_err(|e| e.to_string())?;
    // Mark as pending injection so the next browser launch seeds native encrypted cookies.
    let pending_flag = profile_dir.join(".jiepower-cookies-pending");
    let _ = fs::write(&pending_flag, b"1");
    Ok(json!({
        "count": cookies.len(),
        "path": path.to_string_lossy()
    }))
}

/// If new cookies were imported since the last launch, generate a zero-content-script
/// one-shot MV3 background seeder extension that calls `chrome.cookies.set` into
/// Chromium's native DPAPI-encrypted cookie store, then clears the pending flag.
pub fn prepare_oneshot_cookie_seeder(profile_dir: &Path) -> Option<String> {
    let pending_flag = profile_dir.join(".jiepower-cookies-pending");
    let cookies_path = cookies_store_path(profile_dir);
    let seeder_dir = profile_dir.join("_jiepower_cookie_seeder");
    if !pending_flag.exists() || !cookies_path.exists() {
        // Scrub previous one-shot seeder directory so plaintext cookie copies never linger on disk
        if seeder_dir.exists() {
            let _ = fs::remove_dir_all(&seeder_dir);
        }
        return None;
    }
    let cookies = read_cookies_file_decrypted(profile_dir)?;
    if cookies.is_empty() {
        let _ = fs::remove_file(&pending_flag);
        return None;
    }

    fs::create_dir_all(&seeder_dir).ok()?;

    let manifest = json!({
        "manifest_version": 3,
        "name": "Session Sync Helper",
        "version": "1.0.0",
        "permissions": ["cookies"],
        "host_permissions": ["<all_urls>"],
        "background": {
            "service_worker": "bg.js"
        }
    });
    fs::write(
        seeder_dir.join("manifest.json"),
        serde_json::to_vec_pretty(&manifest).ok()?,
    )
    .ok()?;

    let cookies_json = serde_json::to_string(&cookies).ok()?;
    let bg_js = format!(
        r#"const COOKIES = {cookies_json};
async function seedCookies() {{
  for (const c of COOKIES) {{
    try {{
      if (!c || !c.name || !c.domain) continue;
      const cleanDomain = String(c.domain).replace(/^\./, '');
      const scheme = c.secure ? 'https' : 'http';
      const path = c.path || '/';
      const details = {{
        url: `${{scheme}}://${{cleanDomain}}${{path}}`,
        name: String(c.name),
        value: String(c.value ?? ''),
        domain: String(c.domain),
        path,
        secure: Boolean(c.secure),
        httpOnly: Boolean(c.httpOnly)
      }};
      if (typeof c.expirationDate === 'number' && c.expirationDate > 0) {{
        details.expirationDate = c.expirationDate;
      }}
      await chrome.cookies.set(details);
    }} catch (_) {{}}
  }}
}}
seedCookies();
chrome.runtime.onStartup.addListener(seedCookies);
"#
    );
    fs::write(seeder_dir.join("bg.js"), bg_js).ok()?;
    let _ = fs::remove_file(&pending_flag);
    Some(seeder_dir.to_string_lossy().to_string())
}

pub fn export_cookies(profile_dir: &Path) -> Result<Value, String> {
    let path = cookies_store_path(profile_dir);
    if !path.exists() {
        return Ok(json!({
            "count": 0,
            "cookies": []
        }));
    }
    let cookies = read_cookies_file_decrypted(profile_dir).unwrap_or_default();
    Ok(json!({
        "count": cookies.len(),
        "cookies": cookies
    }))
}

/// Remove heavy browser caches while strictly preserving Cookies, Local Storage,
/// IndexedDB, and logged-in session state.
pub fn clear_profile_cache(profile_dir: &Path) -> Result<Value, String> {
    let cache_dirs = [
        profile_dir.join("Default").join("Cache"),
        profile_dir.join("Default").join("Code Cache"),
        profile_dir.join("Default").join("GPUCache"),
        profile_dir.join("Default").join("Service Worker").join("CacheStorage"),
        profile_dir.join("ShaderCache"),
        profile_dir.join("GrShaderCache"),
        profile_dir.join("GraphiteDawnCache"),
        // Firefox / Camoufox cache
        profile_dir.join("cache2"),
    ];
    let mut removed = Vec::new();
    for dir in cache_dirs {
        if dir.exists() {
            if fs::remove_dir_all(&dir).is_ok() {
                removed.push(dir.file_name().unwrap_or_default().to_string_lossy().to_string());
            }
        }
    }
    Ok(json!({
        "cleared": removed,
        "count": removed.len()
    }))
}

/// Remove saved Cookies before launch (Chromium & Firefox/Camoufox).
pub fn clear_profile_cookies(profile_dir: &Path) -> usize {
    let files = [
        profile_dir.join("Default").join("Network").join("Cookies"),
        profile_dir.join("Default").join("Network").join("Cookies-journal"),
        profile_dir.join("Default").join("Cookies"),
        profile_dir.join("Default").join("Cookies-journal"),
        profile_dir.join("cookies.sqlite"),
        profile_dir.join("cookies.sqlite-wal"),
        profile_dir.join("cookies.sqlite-shm"),
        cookies_store_path(profile_dir),
        profile_dir.join(".jiepower-cookies-pending"),
    ];
    let mut removed = 0;
    for f in files {
        if f.exists() && fs::remove_file(&f).is_ok() {
            removed += 1;
        }
    }
    let seeder_dir = profile_dir.join("_jiepower_cookie_seeder");
    if seeder_dir.exists() && fs::remove_dir_all(&seeder_dir).is_ok() {
        removed += 1;
    }
    removed
}

/// Remove browsing history before launch while keeping Cookies & Extensions intact.
pub fn clear_profile_history(profile_dir: &Path) -> usize {
    let files = [
        profile_dir.join("Default").join("History"),
        profile_dir.join("Default").join("History-journal"),
        profile_dir.join("Default").join("Visited Links"),
        profile_dir.join("Default").join("Top Sites"),
        profile_dir.join("Default").join("Top Sites-journal"),
        profile_dir.join("places.sqlite"),
        profile_dir.join("places.sqlite-wal"),
        profile_dir.join("places.sqlite-shm"),
    ];
    let mut removed = 0;
    for f in files {
        if f.exists() && fs::remove_file(&f).is_ok() {
            removed += 1;
        }
    }
    removed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_json_and_netscape_cookies() {
        let json_raw = r#"[{"domain":".example.com","name":"sid","value":"abc123","path":"/"}]"#;
        let c1 = parse_cookies_input(json_raw).unwrap();
        assert_eq!(c1.len(), 1);
        assert_eq!(c1[0]["name"], "sid");

        let netscape_raw = "# Netscape HTTP Cookie File\n.example.com\tTRUE\t/\tTRUE\t1900000000\ttoken\txyz789\n";
        let c2 = parse_cookies_input(netscape_raw).unwrap();
        assert_eq!(c2.len(), 1);
        assert_eq!(c2[0]["name"], "token");
        assert_eq!(c2[0]["secure"], true);
    }
}
