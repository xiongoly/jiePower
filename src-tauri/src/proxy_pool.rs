//! Standalone Proxy Pool manager for reusable HTTP/HTTPS/SOCKS5 proxies.
//!
//! Supports batch import (`host:port`, `host:port:user:pass`, `socks5://user:pass@host:port`,
//! `http://user:pass@host:port`), persistence in `<app_data_dir>/data/proxy_pool.json`,
//! and one-click assignment to browser environments.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use uuid::Uuid;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PoolProxy {
    pub id: String,
    pub name: String,
    #[serde(rename = "type")]
    pub proxy_type: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    pub country: String,
    #[serde(default)]
    pub country_code: String,
    pub city: String,
    pub exit_ip: String,
    pub timezone: String,
    #[serde(default)]
    pub language: String,
    #[serde(default)]
    pub org: String,
    #[serde(default)]
    pub ip_type: String,
    pub latency_ms: Option<u64>,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub last_error: String,
    pub checked_at: String,
    pub created_at: String,
}

fn pool_path(app_data_dir: &Path) -> PathBuf {
    app_data_dir.join("data").join("proxy_pool.json")
}

pub fn load_pool(app_data_dir: &Path) -> Vec<PoolProxy> {
    let path = pool_path(app_data_dir);
    let Ok(bytes) = fs::read(path) else {
        return Vec::new();
    };
    let dek = crate::secret_store::master_key_for_dir(&app_data_dir.join("data"));
    let mut items = serde_json::from_slice::<Vec<PoolProxy>>(&bytes).unwrap_or_default();
    for item in &mut items {
        item.password = crate::secret_store::unprotect_secret_fast(&item.password, dek.as_ref());
    }
    items
}

pub fn save_pool(app_data_dir: &Path, items: &[PoolProxy]) -> Result<(), String> {
    let path = pool_path(app_data_dir);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let dek = crate::secret_store::master_key_for_dir(&app_data_dir.join("data"));
    let protected: Vec<PoolProxy> = items
        .iter()
        .cloned()
        .map(|mut item| {
            item.password = crate::secret_store::protect_secret_fast(&item.password, dek.as_ref());
            item
        })
        .collect();
    let temp = path.with_extension(format!("{}.tmp", Uuid::new_v4().simple()));
    let bytes = serde_json::to_vec_pretty(&protected).map_err(|e| e.to_string())?;
    {
        use std::io::Write;
        let mut file = fs::File::create(&temp).map_err(|e| e.to_string())?;
        file.write_all(&bytes).map_err(|e| e.to_string())?;
        file.sync_all().map_err(|e| e.to_string())?;
    }
    if let Err(e) = fs::rename(&temp, &path) {
        let _ = fs::remove_file(&temp);
        return Err(e.to_string());
    }
    Ok(())
}

/// Validate that a proxy host looks like an IP address, `localhost`, or a valid domain name.
/// Prevents YAML config lines like `port: 7890` or `socks-port: 7891` from being misparsed as hosts.
pub fn is_valid_proxy_host(host: &str) -> bool {
    let trimmed = host.trim().trim_matches(|c| c == '[' || c == ']');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return false;
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    if trimmed.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    if !trimmed.contains('.')
        || trimmed.starts_with('.')
        || trimmed.ends_with('.')
        || trimmed.contains("..")
    {
        return false;
    }
    let labels: Vec<&str> = trimmed.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    for label in &labels {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            return false;
        }
    }
    let tld = labels.last().copied().unwrap_or("");
    tld.len() >= 2 && tld.chars().any(|c| c.is_ascii_alphabetic())
}

/// Parse a single proxy line in common proxy-provider URI or delimited formats:
/// - `socks5://user:pass@host:port`
/// - `http://user:pass@host:port`
/// - `host:port:user:pass`
/// - `host:port`
pub fn parse_proxy_entry(line: &str, default_type: &str, now: &str) -> Option<PoolProxy> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }

    let (proxy_type, rest) = if let Some(r) = trimmed.strip_prefix("socks5://") {
        ("socks5".to_string(), r)
    } else if let Some(r) = trimmed.strip_prefix("https://") {
        ("https".to_string(), r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        ("http".to_string(), r)
    } else {
        (default_type.to_ascii_lowercase(), trimmed)
    };

    let (host, port, username, password) = if let Some((creds, host_port)) = rest.rsplit_once('@') {
        let (u, p) = creds.split_once(':').unwrap_or((creds, ""));
        let (h, port_str) = host_port.rsplit_once(':')?;
        let port = port_str.trim().parse::<u16>().ok()?;
        (h.trim().to_string(), port, u.to_string(), p.to_string())
    } else {
        let parts: Vec<&str> = rest.splitn(4, ':').collect();
        if parts.len() < 2 {
            return None;
        }
        let h = parts[0].trim().to_string();
        let port = parts[1].trim().parse::<u16>().ok()?;
        let u = parts.get(2).copied().unwrap_or("").to_string();
        let p = parts.get(3).copied().unwrap_or("").to_string();
        (h, port, u, p)
    };

    if !is_valid_proxy_host(&host) || port == 0 {
        return None;
    }

    Some(PoolProxy {
        id: Uuid::new_v4().simple().to_string()[..10].to_string(),
        name: format!("{proxy_type}://{host}:{port}"),
        proxy_type,
        host,
        port,
        username,
        password,
        country: String::new(),
        country_code: String::new(),
        city: String::new(),
        exit_ip: String::new(),
        timezone: String::new(),
        language: String::new(),
        org: String::new(),
        ip_type: String::new(),
        latency_ms: None,
        status: "untested".to_string(),
        last_error: String::new(),
        checked_at: String::new(),
        created_at: now.to_string(),
    })
}

pub fn import_lines(
    app_data_dir: &Path,
    raw_text: &str,
    default_type: &str,
    now: &str,
) -> Result<Value, String> {
    let mut pool = load_pool(app_data_dir);
    let mut added = 0usize;
    let mut skipped = 0usize;

    for line in raw_text.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if let Some(entry) = parse_proxy_entry(t, default_type, now) {
            let duplicate = pool.iter().any(|p| {
                p.proxy_type == entry.proxy_type
                    && p.host.eq_ignore_ascii_case(&entry.host)
                    && p.port == entry.port
                    && p.username == entry.username
            });
            if duplicate {
                skipped += 1;
            } else {
                pool.push(entry);
                added += 1;
            }
        } else {
            skipped += 1;
        }
    }

    save_pool(app_data_dir, &pool)?;
    Ok(json!({
        "added": added,
        "skipped": skipped,
        "total": pool.len(),
        "items": pool
    }))
}

pub fn delete_proxy(app_data_dir: &Path, id: &str) -> Result<Vec<PoolProxy>, String> {
    let mut pool = load_pool(app_data_dir);
    pool.retain(|p| p.id != id);
    save_pool(app_data_dir, &pool)?;
    Ok(pool)
}

pub fn delete_proxies(app_data_dir: &Path, ids: &[String]) -> Result<Vec<PoolProxy>, String> {
    let mut pool = load_pool(app_data_dir);
    pool.retain(|p| !ids.iter().any(|target| target == &p.id));
    save_pool(app_data_dir, &pool)?;
    Ok(pool)
}

pub fn update_proxy(
    app_data_dir: &Path,
    id: &str,
    proxy_type: String,
    host: String,
    port: u16,
    username: String,
    password: String,
) -> Result<PoolProxy, String> {
    let clean_host = host.trim().to_string();
    if !is_valid_proxy_host(&clean_host) || port == 0 {
        return Err("代理主机或端口格式无效".into());
    }
    let clean_type = match proxy_type.trim().to_ascii_lowercase().as_str() {
        "http" => "http".to_string(),
        "https" => "https".to_string(),
        _ => "socks5".to_string(),
    };
    let mut pool = load_pool(app_data_dir);
    let item = pool
        .iter_mut()
        .find(|p| p.id == id)
        .ok_or("未找到该代理记录")?;
    let endpoint_changed = item.proxy_type != clean_type
        || !item.host.eq_ignore_ascii_case(&clean_host)
        || item.port != port
        || item.username != username
        || item.password != password;
    item.proxy_type = clean_type.clone();
    item.host = clean_host.clone();
    item.port = port;
    item.username = username;
    item.password = password;
    item.name = format!("{clean_type}://{clean_host}:{port}");
    if endpoint_changed {
        item.exit_ip.clear();
        item.country.clear();
        item.country_code.clear();
        item.city.clear();
        item.timezone.clear();
        item.language.clear();
        item.org.clear();
        item.ip_type.clear();
        item.latency_ms = None;
        item.status = "untested".to_string();
        item.last_error.clear();
        item.checked_at.clear();
    }
    let updated = item.clone();
    save_pool(app_data_dir, &pool)?;
    Ok(updated)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_multiple_proxy_formats() {
        let p1 = parse_proxy_entry("socks5://alice:sec:ret@1.2.3.4:1080", "http", "now").unwrap();
        assert_eq!(p1.proxy_type, "socks5");
        assert_eq!(p1.host, "1.2.3.4");
        assert_eq!(p1.port, 1080);
        assert_eq!(p1.username, "alice");
        assert_eq!(p1.password, "sec:ret");

        let p2 = parse_proxy_entry("5.6.7.8:8080:bob:pw", "http", "now").unwrap();
        assert_eq!(p2.proxy_type, "http");
        assert_eq!(p2.host, "5.6.7.8");
        assert_eq!(p2.port, 8080);
        assert_eq!(p2.username, "bob");
        assert_eq!(p2.password, "pw");

        let p3 = parse_proxy_entry("socks5://user:pass@us.proxy.example.com:1080", "http", "now").unwrap();
        assert_eq!(p3.host, "us.proxy.example.com");
        assert_eq!(p3.port, 1080);

        let p4 = parse_proxy_entry("localhost:7890", "http", "now").unwrap();
        assert_eq!(p4.host, "localhost");
        assert_eq!(p4.port, 7890);

        // Must reject YAML key-value lines such as Clash config headers
        assert!(parse_proxy_entry("port: 7890", "socks5", "now").is_none());
        assert!(parse_proxy_entry("socks-port: 7891", "socks5", "now").is_none());
        assert!(parse_proxy_entry("mixed-port: 7890", "socks5", "now").is_none());
        assert!(parse_proxy_entry("interval: 300", "socks5", "now").is_none());
    }
}
