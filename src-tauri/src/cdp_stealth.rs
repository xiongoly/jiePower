//! Persistent Native Blink C++ CDP Stealth Keeper (zero external WebSocket crate).
//!
//! Maintains a lightweight, localhost-only RFC-6455 Browser-level WebSocket session for
//! the lifetime of a Chromium instance and uses `Target.setAutoAttach(flatten=true)` to
//! keep native Blink C++ overrides (`Emulation.setGeolocationOverride`,
//! `Emulation.setTimezoneOverride`, `Emulation.setLocaleOverride`,
//! `Emulation.setDeviceMetricsOverride`, `Emulation.setTouchEmulationEnabled`,
//! `Network.setUserAgentOverride`) alive across ALL existing tabs, newly opened tabs
//! (`Ctrl+T` / `target="_blank"`), and cross-origin iframes.
//!
//! Deliberately NEVER enables `Runtime.enable` (avoiding CDP `Runtime.consoleAPICalled`
//! serialization detection) and performs zero JavaScript prototype tampering.

use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

static KEEPERS: OnceLock<Mutex<HashMap<String, Arc<AtomicBool>>>> = OnceLock::new();

fn keepers() -> &'static Mutex<HashMap<String, Arc<AtomicBool>>> {
    KEEPERS.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn stop_stealth_keeper(environment_id: &str) {
    if let Ok(mut map) = keepers().lock() {
        if let Some(flag) = map.remove(environment_id) {
            flag.store(false, Ordering::SeqCst);
        }
    }
}

pub fn stop_all_keepers() {
    if let Ok(mut map) = keepers().lock() {
        for (_, flag) in map.drain() {
            flag.store(false, Ordering::SeqCst);
        }
    }
}

fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x67452301;
    let mut h1: u32 = 0xEFCDAB89;
    let mut h2: u32 = 0x98BADCFE;
    let mut h3: u32 = 0x10325476;
    let mut h4: u32 = 0xC3D2E1F0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

fn b64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 { TABLE[((n >> 6) & 0x3F) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[(n & 0x3F) as usize] as char } else { '=' });
    }
    out
}

fn ws_accept_key(client_key: &str) -> String {
    let mut combined = String::with_capacity(client_key.len() + 36);
    combined.push_str(client_key);
    combined.push_str("258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    b64_encode(&sha1_digest(combined.as_bytes()))
}

fn parse_local_ws_url(ws_url: &str) -> Option<(u16, String)> {
    let rest = ws_url.strip_prefix("ws://")?;
    let (host_port, path_part) = rest.split_once('/')?;
    let (host, port_str) = host_port.split_once(':')?;
    if host != "127.0.0.1" && host != "localhost" {
        return None;
    }
    let port = port_str.parse::<u16>().ok()?;
    Some((port, format!("/{path_part}")))
}

fn send_ws_frame(stream: &mut TcpStream, opcode: u8, payload: &[u8], seed: u32) -> Result<(), String> {
    let mut header = Vec::with_capacity(14 + payload.len());
    header.push(0x80 | (opcode & 0x0f));
    let len = payload.len();
    if len < 126 {
        header.push(0x80 | (len as u8));
    } else if len <= 65535 {
        header.push(0x80 | 126);
        header.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        header.push(0x80 | 127);
        header.extend_from_slice(&(len as u64).to_be_bytes());
    }
    let mask_key = [
        0x37u8.wrapping_add(seed as u8),
        0xfa,
        0x21,
        0x3du8.wrapping_mul((seed.wrapping_add(1)) as u8),
    ];
    header.extend_from_slice(&mask_key);
    for (i, &b) in payload.iter().enumerate() {
        header.push(b ^ mask_key[i % 4]);
    }
    stream.write_all(&header).map_err(|e| e.to_string())
}

fn send_cdp_json(stream: &mut TcpStream, next_id: &mut u32, mut msg: Value) -> Result<(), String> {
    let id = *next_id;
    *next_id = next_id.wrapping_add(1).max(1);
    if let Some(obj) = msg.as_object_mut() {
        obj.insert("id".to_string(), json!(id));
    }
    let body = serde_json::to_vec(&msg).map_err(|e| e.to_string())?;
    send_ws_frame(stream, 0x01, &body, id)
}

#[derive(Debug, PartialEq)]
enum FrameRead {
    Frame { fin: bool, opcode: u8, payload: Vec<u8> },
    Timeout,
    Closed,
}

fn read_exact_or_timeout(stream: &mut TcpStream, buf: &mut [u8], running: &AtomicBool) -> Result<bool, String> {
    let mut filled = 0;
    while filled < buf.len() {
        if !running.load(Ordering::SeqCst) {
            return Ok(false);
        }
        match stream.read(&mut buf[filled..]) {
            Ok(0) => return Ok(false),
            Ok(n) => filled += n,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                if filled == 0 {
                    return Err("TIMEOUT".into());
                }
            }
            Err(_) => return Ok(false),
        }
    }
    Ok(true)
}

fn read_ws_frame(stream: &mut TcpStream, running: &AtomicBool) -> FrameRead {
    let mut hdr = [0u8; 2];
    match read_exact_or_timeout(stream, &mut hdr, running) {
        Ok(true) => {}
        Ok(false) => return FrameRead::Closed,
        Err(_) => return FrameRead::Timeout,
    }
    let fin = (hdr[0] & 0x80) != 0;
    let opcode = hdr[0] & 0x0f;
    let masked = (hdr[1] & 0x80) != 0;
    let len_code = hdr[1] & 0x7f;

    let payload_len: usize = if len_code < 126 {
        len_code as usize
    } else if len_code == 126 {
        let mut ext = [0u8; 2];
        if !matches!(read_exact_or_timeout(stream, &mut ext, running), Ok(true)) {
            return FrameRead::Closed;
        }
        u16::from_be_bytes(ext) as usize
    } else {
        let mut ext = [0u8; 8];
        if !matches!(read_exact_or_timeout(stream, &mut ext, running), Ok(true)) {
            return FrameRead::Closed;
        }
        let n = u64::from_be_bytes(ext);
        if n > 8 * 1024 * 1024 {
            return FrameRead::Closed;
        }
        n as usize
    };

    let mut mask = [0u8; 4];
    if masked && !matches!(read_exact_or_timeout(stream, &mut mask, running), Ok(true)) {
        return FrameRead::Closed;
    }
    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 && !matches!(read_exact_or_timeout(stream, &mut payload, running), Ok(true)) {
        return FrameRead::Closed;
    }
    if masked {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i % 4];
        }
    }
    FrameRead::Frame { fin, opcode, payload }
}

/// Build native Blink CDP commands for a page/iframe target from environment fingerprint + GeoIP.
pub fn build_page_cdp_commands(fingerprint: &Value, geo: Option<&Value>) -> Vec<Value> {
    let mut cmds = Vec::new();

    // 1. Geolocation override (native Blink C++ Emulation domain)
    let geo_mode = fingerprint
        .get("geolocationMode")
        .and_then(Value::as_str)
        .unwrap_or("auto");
    let lat = if geo_mode == "custom" {
        fingerprint.get("geolocationLat").and_then(Value::as_f64)
    } else {
        geo.and_then(|g| g.get("latitude"))
            .and_then(Value::as_f64)
            .or_else(|| fingerprint.get("geolocationLat").and_then(Value::as_f64))
    };
    let lng = if geo_mode == "custom" {
        fingerprint.get("geolocationLng").and_then(Value::as_f64)
    } else {
        geo.and_then(|g| g.get("longitude"))
            .and_then(Value::as_f64)
            .or_else(|| fingerprint.get("geolocationLng").and_then(Value::as_f64))
    };
    let accuracy = fingerprint
        .get("geolocationAccuracy")
        .and_then(Value::as_f64)
        .unwrap_or(35.0)
        .clamp(5.0, 5000.0);

    if geo_mode != "block" {
        if let (Some(latitude), Some(longitude)) = (lat, lng) {
            cmds.push(json!({
                "method": "Emulation.setGeolocationOverride",
                "params": {
                    "latitude": latitude,
                    "longitude": longitude,
                    "accuracy": accuracy
                }
            }));
        }
    }

    // 2. Keep language/timezone native via `--lang` and `--timezone` (avoid CDP setLocaleOverride
    // which only mutates the page thread and breaks Main-vs-Worker locale consistency).
    let language = geo
        .and_then(|g| g.get("language"))
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .or_else(|| fingerprint.get("language").and_then(Value::as_str))
        .unwrap_or("");

    // 3. Mobile Device Emulation (Android / iOS)
    let os_type = fingerprint
        .get("osType")
        .and_then(Value::as_str)
        .unwrap_or("pc")
        .to_ascii_lowercase();
    let is_mobile = os_type == "android" || os_type == "ios";
    if is_mobile {
        let width = fingerprint
            .get("viewport")
            .and_then(|v| v.get("width"))
            .and_then(Value::as_u64)
            .unwrap_or(390)
            .clamp(320, 1200);
        let height = fingerprint
            .get("viewport")
            .and_then(|v| v.get("height"))
            .and_then(Value::as_u64)
            .unwrap_or(844)
            .clamp(480, 2400);
        let dpr = fingerprint
            .get("deviceScaleFactor")
            .and_then(Value::as_f64)
            .unwrap_or(3.0)
            .clamp(1.0, 4.0);
        let touch_points = fingerprint
            .get("maxTouchPoints")
            .and_then(Value::as_u64)
            .unwrap_or(5)
            .clamp(1, 10);

        cmds.push(json!({
            "method": "Emulation.setDeviceMetricsOverride",
            "params": {
                "width": width,
                "height": height,
                "deviceScaleFactor": dpr,
                "mobile": true,
                "screenWidth": width,
                "screenHeight": height,
                "screenOrientation": { "type": "portraitPrimary", "angle": 0 }
            }
        }));
        cmds.push(json!({
            "method": "Emulation.setTouchEmulationEnabled",
            "params": {
                "enabled": true,
                "maxTouchPoints": touch_points
            }
        }));
    }

    // 4. Native User-Agent + Sec-CH-UA Metadata Override (only when custom UA or mobile mode is set)
    let custom_ua = fingerprint
        .get("userAgent")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    if is_mobile || !custom_ua.is_empty() {
        let ua = if !custom_ua.is_empty() {
            custom_ua.to_string()
        } else if os_type == "ios" {
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_3 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.3 Mobile/15E148 Safari/604.1".to_string()
        } else {
            let model = fingerprint
                .get("mobileModel")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("Pixel 8 Pro");
            format!(
                "Mozilla/5.0 (Linux; Android 15; {model}) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.0.0 Mobile Safari/537.36"
            )
        };
        let platform_str = if os_type == "android" {
            "Android"
        } else if os_type == "ios" {
            "iOS"
        } else {
            let os = fingerprint.get("os").and_then(Value::as_str).unwrap_or("windows");
            if os.eq_ignore_ascii_case("macos") {
                "macOS"
            } else {
                "Windows"
            }
        };
        let nav_platform = if os_type == "android" {
            "Linux armv8l"
        } else if os_type == "ios" {
            "iPhone"
        } else {
            fingerprint
                .get("platform")
                .and_then(Value::as_str)
                .unwrap_or("Win32")
        };
        let platform_ver = fingerprint
            .get("platformVersion")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or(if os_type == "android" {
                "15.0.0"
            } else if os_type == "ios" {
                "18.3.0"
            } else {
                "15.0.0"
            });
        let model = if is_mobile {
            fingerprint
                .get("mobileModel")
                .and_then(Value::as_str)
                .unwrap_or(if os_type == "ios" { "iPhone" } else { "Pixel 8 Pro" })
        } else {
            ""
        };
        // CDP Network.setUserAgentOverride.acceptLanguage takes plain comma-separated tags (NO ";q=0.9")
        let accept_lang = if !language.is_empty() {
            let short = language.split('-').next().unwrap_or("en");
            let mut parts = vec![language.to_string()];
            if !short.eq_ignore_ascii_case(language) {
                parts.push(short.to_string());
            }
            if !short.eq_ignore_ascii_case("en") {
                parts.push("en-US".to_string());
                parts.push("en".to_string());
            }
            parts.join(",")
        } else {
            "en-US,en".to_string()
        };

        // Parse Chrome major version from custom UA when present; fall back to 148
        let major_ver: u32 = ua
            .split("Chrome/")
            .nth(1)
            .and_then(|s| s.split('.').next())
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(148);
        let full_ver = fingerprint
            .get("brandVersion")
            .and_then(Value::as_str)
            .filter(|s| s.split('.').count() == 4)
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| format!("{major_ver}.0.7778.215"));
        // Authentic Chromium GREASE brand/version (matches Chrome 148 `Not/A)Brand` v99)
        let grease_brands = ["Not/A)Brand", "Not_A Brand", "Not;A=Brand", "Not(A:Brand"];
        let grease_brand = grease_brands[(major_ver as usize) % grease_brands.len()];
        let grease_ver = if major_ver % 3 == 1 { "99" } else { "24" };

        let gpu_lower = fingerprint
            .get("webglRenderer")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        let arch = if is_mobile || (platform_str == "macOS" && gpu_lower.contains("apple")) {
            "arm"
        } else {
            "x86"
        };

        let mut ua_params = json!({
            "userAgent": ua,
            "acceptLanguage": accept_lang,
            "platform": nav_platform
        });
        // Real iOS Safari does NOT expose Chromium Client Hints (`navigator.userAgentData` / `Sec-CH-UA`)
        if os_type != "ios" {
            ua_params["userAgentMetadata"] = json!({
                "brands": [
                    { "brand": "Chromium", "version": major_ver.to_string() },
                    { "brand": "Google Chrome", "version": major_ver.to_string() },
                    { "brand": grease_brand, "version": grease_ver }
                ],
                "fullVersionList": [
                    { "brand": "Chromium", "version": full_ver },
                    { "brand": "Google Chrome", "version": full_ver },
                    { "brand": grease_brand, "version": format!("{grease_ver}.0.0.0") }
                ],
                "fullVersion": full_ver,
                "platform": platform_str,
                "platformVersion": platform_ver,
                "architecture": arch,
                "model": model,
                "mobile": is_mobile,
                "bitness": "64",
                "wow64": false
            });
        }

        cmds.push(json!({
            "method": "Network.setUserAgentOverride",
            "params": ua_params
        }));
    }

    cmds
}

fn attach_session_commands(session_id: &str, page_cmds: &[Value]) -> Vec<Value> {
    page_cmds
        .iter()
        .map(|cmd| {
            let mut m = cmd.clone();
            if let Some(obj) = m.as_object_mut() {
                obj.insert("sessionId".to_string(), json!(session_id));
            }
            m
        })
        .collect()
}

fn run_browser_keeper(
    browser_ws_url: &str,
    page_cmds: Vec<Value>,
    grant_geo: bool,
    running: Arc<AtomicBool>,
) {
    let Some((port, path)) = parse_local_ws_url(browser_ws_url) else {
        return;
    };
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(1200)) else {
        return;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(1200)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(800)));

    let key = b64_encode(uuid::Uuid::new_v4().as_bytes());
    let expected_accept = ws_accept_key(&key);
    let handshake = format!(
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    if stream.write_all(handshake.as_bytes()).is_err() {
        return;
    }

    // Read HTTP 101 response header up to \r\n\r\n
    let mut header_bytes = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    while header_bytes.len() < 4096 {
        match stream.read(&mut byte) {
            Ok(1) => {
                header_bytes.push(byte[0]);
                if header_bytes.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            _ => return,
        }
    }
    let resp_str = String::from_utf8_lossy(&header_bytes);
    if !resp_str.contains("101") || !resp_str.contains(&expected_accept) {
        return;
    }

    let _ = stream.set_read_timeout(Some(Duration::from_millis(350)));
    let mut next_id = 1u32;

    if grant_geo {
        let _ = send_cdp_json(
            &mut stream,
            &mut next_id,
            json!({
                "method": "Browser.grantPermissions",
                "params": { "permissions": ["geolocation"] }
            }),
        );
    }

    // Attach ONLY to top-level page targets (never inject CDP sessions into third-party cross-origin iframes).
    if send_cdp_json(
        &mut stream,
        &mut next_id,
        json!({
            "method": "Target.setAutoAttach",
            "params": {
                "autoAttach": true,
                "waitForDebuggerOnStart": false,
                "flatten": true,
                "filter": [
                    { "type": "page", "exclude": false },
                    { "type": "iframe", "exclude": true }
                ]
            }
        }),
    )
    .is_err()
    {
        return;
    }

    let mut frag_buf: Vec<u8> = Vec::new();
    while running.load(Ordering::SeqCst) {
        match read_ws_frame(&mut stream, &running) {
            FrameRead::Timeout => continue,
            FrameRead::Closed => break,
            FrameRead::Frame { fin, opcode, payload } => match opcode {
                0x08 => break, // Close frame (browser exiting)
                0x09 => {
                    let _ = send_ws_frame(&mut stream, 0x0A, &payload, next_id);
                }
                0x01 | 0x00 => {
                    if opcode == 0x01 {
                        frag_buf.clear();
                    }
                    frag_buf.extend_from_slice(&payload);
                    if !fin {
                        continue;
                    }
                    if let Ok(event) = serde_json::from_slice::<Value>(&frag_buf) {
                        if event.get("method").and_then(Value::as_str) == Some("Target.attachedToTarget") {
                            let target_type = event
                                .get("params")
                                .and_then(|p| p.get("targetInfo"))
                                .and_then(|t| t.get("type"))
                                .and_then(Value::as_str)
                                .unwrap_or("");
                            if target_type == "page" {
                                if let Some(sid) = event
                                    .get("params")
                                    .and_then(|p| p.get("sessionId"))
                                    .and_then(Value::as_str)
                                {
                                    for scoped in attach_session_commands(sid, &page_cmds) {
                                        if send_cdp_json(&mut stream, &mut next_id, scoped).is_err() {
                                            return;
                                        }
                                    }
                                }
                            }
                        }
                    }
                    frag_buf.clear();
                }
                _ => {}
            },
        }
    }
}

/// Start a persistent Browser-level CDP Stealth Keeper thread for `environment_id`.
/// Automatically keeps Geolocation, Timezone, Locale, Mobile Emulation, and Sec-CH-UA
/// alive on both initial and newly opened tabs until the browser closes.
pub fn start_stealth_keeper(
    environment_id: &str,
    browser_ws_url: &str,
    fingerprint: Value,
    geo: Option<Value>,
) {
    stop_stealth_keeper(environment_id);
    let page_cmds = build_page_cdp_commands(&fingerprint, geo.as_ref());
    if page_cmds.is_empty() {
        return;
    }
    let grant_geo = fingerprint
        .get("geolocationMode")
        .and_then(Value::as_str)
        .unwrap_or("auto")
        != "block";
    let running = Arc::new(AtomicBool::new(true));
    if let Ok(mut map) = keepers().lock() {
        map.insert(environment_id.to_string(), Arc::clone(&running));
    }
    let env_id = environment_id.to_string();
    let ws = browser_ws_url.to_string();
    let running_for_cleanup = Arc::clone(&running);
    std::thread::spawn(move || {
        run_browser_keeper(&ws, page_cmds, grant_geo, running);
        if let Ok(mut map) = keepers().lock() {
            if let Some(current) = map.get(&env_id) {
                if Arc::ptr_eq(current, &running_for_cleanup) {
                    map.remove(&env_id);
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn websocket_accept_key_matches_rfc6455_vector() {
        assert_eq!(
            ws_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn builds_geo_and_mobile_cdp_commands_and_scopes_to_session() {
        let fp = json!({
            "osType": "android",
            "mobileModel": "Pixel 8 Pro",
            "viewport": { "width": 412, "height": 915 },
            "deviceScaleFactor": 3.0,
            "maxTouchPoints": 5,
            "geolocationMode": "auto",
            "geolocationAccuracy": 25
        });
        let geo = json!({
            "latitude": 37.7749,
            "longitude": -122.4194,
            "timezone": "America/Los_Angeles",
            "language": "en-US"
        });
        let cmds = build_page_cdp_commands(&fp, Some(&geo));
        let methods: Vec<&str> = cmds
            .iter()
            .filter_map(|c| c.get("method").and_then(Value::as_str))
            .collect();
        assert!(methods.contains(&"Emulation.setGeolocationOverride"));
        assert!(methods.contains(&"Emulation.setDeviceMetricsOverride"));
        assert!(methods.contains(&"Emulation.setTouchEmulationEnabled"));
        assert!(methods.contains(&"Network.setUserAgentOverride"));
        assert!(!methods.contains(&"Emulation.setLocaleOverride"));
        assert!(!methods.contains(&"Runtime.enable"));

        let scoped = attach_session_commands("SID-42", &cmds);
        assert_eq!(scoped.len(), cmds.len());
        assert!(scoped.iter().all(|c| c["sessionId"] == "SID-42"));
    }

    #[test]
    fn rejects_non_local_ws_urls() {
        assert!(parse_local_ws_url("ws://127.0.0.1:9222/devtools/browser/abc").is_some());
        assert!(parse_local_ws_url("ws://evil.com:9222/devtools/browser/abc").is_none());
    }
}
