//! Local loopback proxy bridge for authenticated HTTP/HTTPS/SOCKS5 upstreams.
//!
//! Each launched environment with proxy enabled gets an ephemeral `127.0.0.1:<port>`
//! HTTP proxy listener. The browser connects without credentials (eliminating proxy
//! auth extensions and startup leaks), while Rust handles upstream authentication,
//! remote DNS resolution (via SOCKS5 domain ATYP or HTTP CONNECT), pure TCP TLS
//! passthrough (preserving native BoringSSL JA3/JA4), and loopback port-scan blocking.

use serde_json::Value;
use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

const MAX_BRIDGE_CONNS: usize = 256;

fn tls_client_config() -> Arc<rustls::ClientConfig> {
    static CFG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    Arc::clone(CFG.get_or_init(|| {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        Arc::new(
            rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .expect("valid rustls protocol versions")
                .with_root_certificates(roots)
                .with_no_client_auth(),
        )
    }))
}

fn constant_time_eq_str(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[derive(Clone, Debug)]
pub struct EntryProxy {
    pub kind: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
}

impl EntryProxy {
    pub fn from_settings(settings: &Value) -> Option<Self> {
        if settings
            .get("defaultProxyEntryEnabled")
            .and_then(Value::as_bool)
            != Some(true)
        {
            return None;
        }
        let host = settings
            .get("defaultProxyEntryHost")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let port = settings
            .get("defaultProxyEntryPort")
            .and_then(Value::as_u64)
            .unwrap_or_default() as u16;
        if host.is_empty() || port == 0 {
            return None;
        }
        let kind = settings
            .get("defaultProxyEntryType")
            .and_then(Value::as_str)
            .unwrap_or("http")
            .trim()
            .to_ascii_lowercase();
        let username = settings
            .get("defaultProxyEntryUsername")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let password = settings
            .get("defaultProxyEntryPassword")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        Some(Self {
            kind,
            host,
            port,
            username,
            password,
        })
    }
}

#[derive(Clone, Debug)]
pub struct UpstreamProxy {
    pub kind: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    pub block_loopback: bool,
    pub entry: Option<EntryProxy>,
    pub allowed_helper_port: Option<u16>,
    pub helper_nonce: Option<String>,
}

impl UpstreamProxy {
    pub fn with_helper_bypass(mut self, port: u16, nonce: &str) -> Self {
        if port > 0 && !nonce.is_empty() {
            self.allowed_helper_port = Some(port);
            self.helper_nonce = Some(nonce.to_string());
        }
        self
    }

    pub fn from_json_with_entry(
        proxy: &Value,
        block_loopback: bool,
        entry: Option<EntryProxy>,
    ) -> Option<Self> {
        if proxy.get("enabled").and_then(Value::as_bool) != Some(true) {
            return None;
        }
        let host = proxy
            .get("host")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let port = proxy
            .get("port")
            .and_then(Value::as_u64)
            .unwrap_or_default() as u16;
        if host.is_empty() || port == 0 {
            return None;
        }
        let kind = proxy
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("http")
            .trim()
            .to_ascii_lowercase();
        let username = proxy
            .get("username")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let password = proxy
            .get("password")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        Some(Self {
            kind,
            host,
            port,
            username,
            password,
            block_loopback,
            entry,
            allowed_helper_port: None,
            helper_nonce: None,
        })
    }
}

struct BridgeHandle {
    local_port: u16,
    running: Arc<AtomicBool>,
    last_error: Arc<Mutex<Option<String>>>,
}

fn registry() -> &'static Mutex<HashMap<String, BridgeHandle>> {
    static REGISTRY: OnceLock<Mutex<HashMap<String, BridgeHandle>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn take_last_error(environment_id: &str) -> Option<String> {
    let slot = registry()
        .lock()
        .ok()
        .and_then(|map| map.get(environment_id).map(|h| Arc::clone(&h.last_error)))?;
    let res = slot.lock().ok().and_then(|mut guard| guard.take());
    res
}

pub fn start_bridge(environment_id: &str, upstream: UpstreamProxy) -> Result<u16, String> {
    stop_bridge(environment_id);

    let listener = TcpListener::bind(("127.0.0.1", 0))
        .map_err(|e| format!("Failed to bind local proxy bridge: {e}"))?;
    let local_port = listener
        .local_addr()
        .map_err(|e| e.to_string())?
        .port();
    let running = Arc::new(AtomicBool::new(true));
    let running_flag = Arc::clone(&running);
    let last_error: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let last_error_ref = Arc::clone(&last_error);

    let active_conns = Arc::new(AtomicUsize::new(0));
    thread::spawn(move || {
        for incoming in listener.incoming() {
            if !running_flag.load(Ordering::SeqCst) {
                break;
            }
            match incoming {
                Ok(mut client) => {
                    if active_conns.fetch_add(1, Ordering::SeqCst) >= MAX_BRIDGE_CONNS {
                        active_conns.fetch_sub(1, Ordering::SeqCst);
                        let _ = client.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                        continue;
                    }
                    let upstream_cfg = upstream.clone();
                    let err_slot = Arc::clone(&last_error_ref);
                    let counter = Arc::clone(&active_conns);
                    thread::spawn(move || {
                        struct ConnGuard(Arc<AtomicUsize>);
                        impl Drop for ConnGuard {
                            fn drop(&mut self) {
                                self.0.fetch_sub(1, Ordering::SeqCst);
                            }
                        }
                        let _guard = ConnGuard(counter);
                        if let Err(err) = handle_client(client, &upstream_cfg, &err_slot) {
                            if let Ok(mut guard) = err_slot.lock() {
                                if guard.is_none() {
                                    *guard = Some(err);
                                }
                            }
                        }
                    });
                }
                Err(_) => {
                    if !running_flag.load(Ordering::SeqCst) {
                        break;
                    }
                    thread::sleep(Duration::from_millis(10));
                }
            }
        }
    });

    if let Ok(mut map) = registry().lock() {
        map.insert(
            environment_id.to_string(),
            BridgeHandle {
                local_port,
                running,
                last_error,
            },
        );
    }
    Ok(local_port)
}

pub fn stop_bridge(environment_id: &str) {
    let handle = registry()
        .lock()
        .ok()
        .and_then(|mut map| map.remove(environment_id));
    if let Some(handle) = handle {
        handle.running.store(false, Ordering::SeqCst);
        // Wake up blocking accept()
        let _ = TcpStream::connect_timeout(
            &std::net::SocketAddr::from(([127, 0, 0, 1], handle.local_port)),
            Duration::from_millis(200),
        );
    }
}

pub fn stop_all_bridges() {
    let handles: Vec<BridgeHandle> = registry()
        .lock()
        .ok()
        .map(|mut map| map.drain().map(|(_, h)| h).collect())
        .unwrap_or_default();
    for handle in handles {
        handle.running.store(false, Ordering::SeqCst);
        let _ = TcpStream::connect_timeout(
            &std::net::SocketAddr::from(([127, 0, 0, 1], handle.local_port)),
            Duration::from_millis(120),
        );
    }
}

fn parse_nonstandard_ipv4_octet(part: &str) -> Option<u32> {
    if let Some(hex) = part.strip_prefix("0x") {
        u32::from_str_radix(hex, 16).ok()
    } else if part.len() > 1 && part.starts_with('0') && part.chars().all(|c| ('0'..='7').contains(&c)) {
        u32::from_str_radix(part, 8).ok()
    } else {
        part.parse::<u32>().ok()
    }
}

fn is_blocked_ipv4(v4: std::net::Ipv4Addr) -> bool {
    let o = v4.octets();
    let is_cgnat = o[0] == 100 && (o[1] & 0xc0) == 64; // 100.64.0.0/10
    v4.is_loopback()
        || v4.is_unspecified()
        || v4.is_link_local()
        || v4.is_private()
        || is_cgnat
}

fn is_blocked_loopback_target(host: &str) -> bool {
    let lower = host
        .trim()
        .trim_matches(|c| c == '[' || c == ']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if lower.is_empty() || lower == "localhost" || lower.ends_with(".localhost") {
        return true;
    }
    // Block pure decimal / hex / octal single-integer IPv4 encodings (e.g. 2130706433, 0x7f000001)
    if lower.starts_with("0x") || lower.chars().all(|c| c.is_ascii_digit()) {
        return true;
    }
    if let Ok(ip) = lower.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v4) => is_blocked_ipv4(v4),
            std::net::IpAddr::V6(v6) => {
                let seg0 = v6.segments()[0];
                let is_v6_link_local = (seg0 & 0xffc0) == 0xfe80;
                let is_v6_ula = (seg0 & 0xfe00) == 0xfc00;
                if v6.is_loopback() || v6.is_unspecified() || is_v6_link_local || is_v6_ula {
                    true
                } else if let Some(mapped) = v6.to_ipv4_mapped().or_else(|| v6.to_ipv4()) {
                    is_blocked_ipv4(mapped)
                } else {
                    false
                }
            }
        };
    }
    // Block octal/hex dotted-quad and shortened 2/3-part IPv4 forms (e.g. 0177.0.0.1, 0x7f.1, 127.1)
    let parts: Vec<&str> = lower.split('.').collect();
    if (2..=4).contains(&parts.len()) && parts.iter().all(|p| parse_nonstandard_ipv4_octet(p).is_some()) {
        let nums: Vec<u32> = parts.iter().filter_map(|p| parse_nonstandard_ipv4_octet(p)).collect();
        let ip_u32: Option<u32> = match nums.as_slice() {
            [a, b] if *a <= 255 && *b <= 0x00ff_ffff => Some((*a << 24) | *b),
            [a, b, c] if *a <= 255 && *b <= 255 && *c <= 0xffff => Some((*a << 24) | (*b << 16) | *c),
            [a, b, c, d] if *a <= 255 && *b <= 255 && *c <= 255 && *d <= 255 => {
                Some((*a << 24) | (*b << 16) | (*c << 8) | *d)
            }
            _ => None,
        };
        if let Some(bits) = ip_u32 {
            if is_blocked_ipv4(std::net::Ipv4Addr::from(bits)) {
                return true;
            }
        }
    }
    lower.starts_with("127.") || lower.starts_with("0.")
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn read_http_header_reader<R: Read>(stream: &mut R) -> Result<Vec<u8>, String> {
    let mut buf = Vec::with_capacity(1024);
    let mut byte = [0u8; 1];
    while buf.len() < 65536 {
        let n = stream
            .read(&mut byte)
            .map_err(|e| format!("read_http_header: {e}"))?;
        if n == 0 {
            break;
        }
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") {
            return Ok(buf);
        }
    }
    Err("Incomplete HTTP header".into())
}

fn read_http_header(stream: &mut TcpStream) -> Result<Vec<u8>, String> {
    read_http_header_reader(stream)
}

fn parse_host_port(authority: &str, default_port: u16) -> Result<(String, u16), String> {
    let trimmed = authority.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((host, after)) = rest.split_once(']') {
            let port = after
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .unwrap_or(default_port);
            return Ok((host.to_string(), port));
        }
    }
    if let Some((host, port_str)) = trimmed.rsplit_once(':') {
        if let Ok(port) = port_str.parse::<u16>() {
            return Ok((host.to_string(), port));
        }
    }
    Ok((trimmed.to_string(), default_port))
}

fn connect_tcp_with_timeout(host: &str, port: u16, timeout: Duration) -> Result<TcpStream, String> {
    use std::net::ToSocketAddrs;
    let mut last_err = String::new();
    let addrs = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("DNS resolve failed ({host}:{port}): {e}"))?;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(s) => return Ok(s),
            Err(e) => last_err = e.to_string(),
        }
    }
    Err(if last_err.is_empty() {
        format!("No addresses resolved for {host}:{port}")
    } else {
        format!("Upstream connect failed ({host}:{port}): {last_err}")
    })
}

/// Establish a raw TCP stream to `dest_host:dest_port`, optionally chaining
/// through a configured default Entry Proxy (HTTP CONNECT or SOCKS5).
fn dial_via_entry_with_timeout(
    entry: Option<&EntryProxy>,
    dest_host: &str,
    dest_port: u16,
    timeout: Duration,
) -> Result<TcpStream, String> {
    let Some(ep) = entry else {
        return connect_tcp_with_timeout(dest_host, dest_port, timeout);
    };
    if ep.kind == "https" {
        return Err("Entry HTTPS-over-TLS proxy relay is not supported; use local HTTP or SOCKS5 entry".into());
    }
    let hop = UpstreamProxy {
        kind: ep.kind.clone(),
        host: ep.host.clone(),
        port: ep.port,
        username: ep.username.clone(),
        password: ep.password.clone(),
        block_loopback: false,
        entry: None,
        allowed_helper_port: None,
        helper_nonce: None,
    };
    if hop.kind == "socks5" {
        connect_upstream_socks5_with_timeout(&hop, dest_host, dest_port, timeout)
            .map_err(|e| format!("Entry SOCKS5 proxy ({}:{}) failed: {e}", ep.host, ep.port))
    } else {
        connect_upstream_http_tunnel_with_timeout(&hop, dest_host, dest_port, timeout)
            .map_err(|e| format!("Entry HTTP proxy ({}:{}) failed: {e}", ep.host, ep.port))
    }
}

fn dial_via_entry(
    entry: Option<&EntryProxy>,
    dest_host: &str,
    dest_port: u16,
) -> Result<TcpStream, String> {
    dial_via_entry_with_timeout(entry, dest_host, dest_port, Duration::from_secs(8))
}

type TlsProxyStream = rustls::StreamOwned<rustls::ClientConnection, TcpStream>;

fn dial_upstream_tls_with_timeout(
    upstream: &UpstreamProxy,
    timeout: Duration,
) -> Result<TlsProxyStream, String> {
    let tcp = dial_via_entry_with_timeout(upstream.entry.as_ref(), &upstream.host, upstream.port, timeout)?;
    let _ = tcp.set_nodelay(true);
    let _ = tcp.set_read_timeout(Some(timeout));
    let _ = tcp.set_write_timeout(Some(timeout));
    let server_name = rustls::pki_types::ServerName::try_from(upstream.host.clone())
        .map_err(|_| format!("Invalid HTTPS proxy server name: {}", upstream.host))?;
    let conn = rustls::ClientConnection::new(tls_client_config(), server_name)
        .map_err(|e| format!("TLS client init failed: {e}"))?;
    let mut tls = rustls::StreamOwned::new(conn, tcp);
    // Complete TLS handshake immediately before sending any proxy credentials
    tls.conn
        .complete_io(&mut tls.sock)
        .map_err(|e| format!("HTTPS proxy TLS handshake failed: {e}"))?;
    Ok(tls)
}

fn connect_upstream_https_tunnel_with_timeout(
    upstream: &UpstreamProxy,
    target_host: &str,
    target_port: u16,
    timeout: Duration,
) -> Result<TlsProxyStream, String> {
    let mut tls = dial_upstream_tls_with_timeout(upstream, timeout)?;
    let auth_header = if !upstream.username.is_empty() || !upstream.password.is_empty() {
        let token = base64_encode(format!("{}:{}", upstream.username, upstream.password).as_bytes());
        format!("Proxy-Authorization: Basic {token}\r\n")
    } else {
        String::new()
    };
    let formatted_host = if target_host.contains(':') && !target_host.starts_with('[') {
        format!("[{target_host}]")
    } else {
        target_host.to_string()
    };
    let connect_req = format!(
        "CONNECT {formatted_host}:{target_port} HTTP/1.1\r\nHost: {formatted_host}:{target_port}\r\n{auth_header}Proxy-Connection: keep-alive\r\n\r\n"
    );
    tls.write_all(connect_req.as_bytes())
        .map_err(|e| format!("HTTPS proxy CONNECT write failed: {e}"))?;
    tls.flush().map_err(|e| e.to_string())?;

    let resp = read_http_header_reader(&mut tls)?;
    let status_line = String::from_utf8_lossy(&resp)
        .lines()
        .next()
        .unwrap_or("")
        .to_string();
    let status_code = status_line.split_whitespace().nth(1).unwrap_or("");
    if status_code != "200" {
        return Err(format!("Upstream HTTPS CONNECT rejected: {status_line}"));
    }
    let _ = tls.sock.set_read_timeout(None);
    let _ = tls.sock.set_write_timeout(None);
    Ok(tls)
}

fn pipe_bidirectional_tls(mut client: TcpStream, mut remote: TlsProxyStream) {
    let _ = client.set_nonblocking(true);
    let _ = remote.sock.set_nonblocking(true);
    let mut c2r = Vec::<u8>::with_capacity(16384);
    let mut r2c = Vec::<u8>::with_capacity(16384);
    let mut tmp = [0u8; 16384];
    let mut client_eof = false;
    let mut remote_eof = false;
    let mut last_activity = Instant::now();
    let idle_limit = Duration::from_secs(120);

    while (!client_eof || !c2r.is_empty()) && (!remote_eof || !r2c.is_empty()) {
        if last_activity.elapsed() >= idle_limit {
            break;
        }
        let mut progressed = false;

        if !client_eof && c2r.len() < 32768 {
            match client.read(&mut tmp) {
                Ok(0) => {
                    client_eof = true;
                    progressed = true;
                }
                Ok(n) => {
                    c2r.extend_from_slice(&tmp[..n]);
                    progressed = true;
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(_) => break,
            }
        }
        if !c2r.is_empty() {
            match remote.write(&c2r) {
                Ok(0) => break,
                Ok(n) => {
                    c2r.drain(..n);
                    let _ = remote.flush();
                    progressed = true;
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(_) => break,
            }
        } else if client_eof {
            remote.conn.send_close_notify();
            let _ = remote.flush();
        }

        if !remote_eof && r2c.len() < 32768 {
            match remote.read(&mut tmp) {
                Ok(0) => {
                    remote_eof = true;
                    progressed = true;
                }
                Ok(n) => {
                    r2c.extend_from_slice(&tmp[..n]);
                    progressed = true;
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(_) => break,
            }
        }
        if !r2c.is_empty() {
            match client.write(&r2c) {
                Ok(0) => break,
                Ok(n) => {
                    r2c.drain(..n);
                    progressed = true;
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(_) => break,
            }
        } else if remote_eof {
            let _ = client.shutdown(Shutdown::Write);
        }

        if progressed {
            last_activity = Instant::now();
        } else {
            thread::sleep(Duration::from_millis(2));
        }
    }
    let _ = client.shutdown(Shutdown::Both);
    let _ = remote.sock.shutdown(Shutdown::Both);
}

/// Ultra-fast proxy liveness + credential handshake verification (typically 80–350ms).
/// Opens a real tunnel through Entry -> Target Proxy (SOCKS5 Auth, HTTPS TLS CONNECT, or HTTP CONNECT)
/// to a domain host (`www.gstatic.com:443`, using ATYP=0x03 so residential proxies that
/// forbid raw IP literals succeed cleanly) without waiting on third-party GeoIP HTTP APIs.
pub fn fast_verify_upstream(upstream: &UpstreamProxy, timeout: Duration) -> Result<u64, String> {
    let started = std::time::Instant::now();
    if upstream.kind == "socks5" {
        let stream = connect_upstream_socks5_with_timeout(upstream, "www.gstatic.com", 443, timeout)?;
        let _ = stream.shutdown(Shutdown::Both);
    } else if upstream.kind == "https" {
        let mut tls = connect_upstream_https_tunnel_with_timeout(upstream, "www.gstatic.com", 443, timeout)?;
        tls.conn.send_close_notify();
        let _ = tls.sock.shutdown(Shutdown::Both);
    } else {
        let stream = connect_upstream_http_tunnel_with_timeout(upstream, "www.gstatic.com", 443, timeout)?;
        let _ = stream.shutdown(Shutdown::Both);
    }
    Ok(started.elapsed().as_millis() as u64)
}

/// Translate low-level SOCKS5 / HTTP / TCP / Entry proxy errors into clear, plain Chinese
/// that everyday users can immediately understand and act on.
pub fn humanize_proxy_error(raw: &str) -> String {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();

    if trimmed.starts_with("Entry ") {
        if lower.contains("10061") || lower.contains("refused") || lower.contains("积极拒绝") {
            return "本机前置中转代理未启动（如 Clash / v2rayN），请先开启代理软件，或在「系统设置」关闭前置中转".into();
        }
        return "前置中转入口连接失败，请在「系统设置 → 默认代理入口」检查中转节点是否在线".into();
    }
    if lower.contains("authentication failed")
        || lower.contains("authentication negotiation rejected")
        || lower.contains(" 407")
        || lower.contains("proxy authentication required")
    {
        return "代理账号或密码错误（认证未通过），请在「编辑窗口 → 代理设置」重新核对账密".into();
    }
    if lower.contains("socks5 connect rejected with code 1") {
        return "该代理节点暂时无法连接外网（可能已过期、流量用尽或线路故障），建议更换可用代理或稍后重试".into();
    }
    if lower.contains("socks5 connect rejected with code 2") {
        return "代理服务器规则拦截了本次访问（目标地址被代理商限制），请更换代理线路".into();
    }
    if lower.contains("socks5 connect rejected with code 3")
        || lower.contains("socks5 connect rejected with code 4")
    {
        return "代理节点外网线路中断或域名解析失败，请更换可用代理节点".into();
    }
    if lower.contains("socks5 connect rejected with code 5") {
        return "目标节点拒绝连接，请检查代理主机与端口是否填写正确".into();
    }
    if lower.contains("socks5 connect rejected with code 6") {
        return "代理节点响应超时（延迟过高或已失效），请更换更稳定的代理".into();
    }
    if lower.contains("socks5 connect rejected with code") {
        return "代理服务器拒绝了连接请求（节点异常或已失效），请检查代理状态或更换节点".into();
    }
    if lower.contains("socks5 greeting read failed")
        || lower.contains("socks5 connect read failed")
        || lower.contains("unexpectedeof")
        || lower.contains("10054")
        || lower.contains("connectionreset")
    {
        return "代理服务器主动断开了连接（可能是协议选错，如 HTTP 代理误选了 SOCKS5，或节点已失效）".into();
    }
    if lower.contains("upstream http connect rejected") {
        if lower.contains(" 403") {
            return "代理服务器拒绝访问（IP 白名单未加白或账号无权限），请检查代理商后台设置".into();
        }
        if lower.contains(" 502") || lower.contains(" 503") || lower.contains(" 504") {
            return "代理上游线路当前不可用（节点拥堵或已失效），请稍后重试或更换代理".into();
        }
        return "HTTP 代理握手被拒绝，请核对代理协议、端口及账号密码".into();
    }
    if lower.contains("dns resolve failed") || lower.contains("no addresses resolved") {
        return "代理域名无法解析，请检查代理主机地址是否拼写正确及本机网络是否正常".into();
    }
    if lower.contains("upstream connect failed")
        || lower.contains("10061")
        || lower.contains("refused")
        || lower.contains("积极拒绝")
    {
        return "无法连接到代理服务器（主机/端口不可达，或国内网络需先在「系统设置」开启前置代理中转）".into();
    }
    if lower.contains("timed out") || lower.contains("timeout") || lower.contains("超时") {
        return "代理连接超时（节点无响应或国内直连受阻，建议检查代理可用性或开启前置中转）".into();
    }
    trimmed.to_string()
}

fn connect_upstream_socks5(
    upstream: &UpstreamProxy,
    target_host: &str,
    target_port: u16,
) -> Result<TcpStream, String> {
    connect_upstream_socks5_with_timeout(upstream, target_host, target_port, Duration::from_secs(10))
}

fn connect_upstream_socks5_with_timeout(
    upstream: &UpstreamProxy,
    target_host: &str,
    target_port: u16,
    timeout: Duration,
) -> Result<TcpStream, String> {
    match connect_upstream_socks5_once(upstream, target_host, target_port, timeout) {
        Ok(stream) => Ok(stream),
        Err(first_err) => {
            let transient = first_err.contains("10054")
                || first_err.contains("ConnectionReset")
                || first_err.contains("connection reset")
                || first_err.contains("failed to fill whole buffer")
                || first_err.contains("UnexpectedEof");
            if transient {
                thread::sleep(Duration::from_millis(120));
                connect_upstream_socks5_once(upstream, target_host, target_port, timeout)
                    .map_err(|second_err| second_err)
            } else {
                Err(first_err)
            }
        }
    }
}

fn connect_upstream_socks5_once(
    upstream: &UpstreamProxy,
    target_host: &str,
    target_port: u16,
    timeout: Duration,
) -> Result<TcpStream, String> {
    let mut stream = dial_via_entry_with_timeout(upstream.entry.as_ref(), &upstream.host, upstream.port, timeout)?;
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let has_auth = !upstream.username.is_empty() || !upstream.password.is_empty();
    // Offer ONLY 0x02 when credentials are provided so residential proxies with sticky-session
    // usernames cannot downgrade to unauthenticated 0x00.
    let greeting: Vec<u8> = if has_auth {
        vec![0x05, 0x01, 0x02]
    } else {
        vec![0x05, 0x01, 0x00]
    };
    stream
        .write_all(&greeting)
        .map_err(|e| format!("SOCKS5 greeting write failed: {e}"))?;

    let mut method = [0u8; 2];
    stream
        .read_exact(&mut method)
        .map_err(|e| format!("SOCKS5 greeting read failed: {e}"))?;
    if method[0] != 0x05 || method[1] == 0xFF {
        return Err("SOCKS5 authentication negotiation rejected".into());
    }

    if method[1] == 0x02 {
        let u = upstream.username.as_bytes();
        let p = upstream.password.as_bytes();
        if u.len() > 255 || p.len() > 255 {
            return Err("SOCKS5 credentials exceed 255 bytes".into());
        }
        let mut auth = Vec::with_capacity(3 + u.len() + p.len());
        auth.push(0x01);
        auth.push(u.len() as u8);
        auth.extend_from_slice(u);
        auth.push(p.len() as u8);
        auth.extend_from_slice(p);
        stream
            .write_all(&auth)
            .map_err(|e| format!("SOCKS5 auth write failed: {e}"))?;
        let mut auth_resp = [0u8; 2];
        stream.read_exact(&mut auth_resp).map_err(|e| e.to_string())?;
        if auth_resp[0] != 0x01 || auth_resp[1] != 0x00 {
            return Err("SOCKS5 username/password authentication failed".into());
        }
    }

    // Use ATYP=0x01/0x04 for IP literals and ATYP=0x03 (remote DNS) for domain names.
    let clean_target = target_host.trim().trim_matches(|c| c == '[' || c == ']');
    let mut req = Vec::with_capacity(7 + clean_target.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00]);
    if let Ok(ip) = clean_target.parse::<std::net::IpAddr>() {
        match ip {
            std::net::IpAddr::V4(v4) => {
                req.push(0x01);
                req.extend_from_slice(&v4.octets());
            }
            std::net::IpAddr::V6(v6) => {
                req.push(0x04);
                req.extend_from_slice(&v6.octets());
            }
        }
    } else {
        let host_bytes = clean_target.as_bytes();
        if host_bytes.len() > 255 {
            return Err("Target hostname too long".into());
        }
        req.push(0x03);
        req.push(host_bytes.len() as u8);
        req.extend_from_slice(host_bytes);
    }
    req.extend_from_slice(&target_port.to_be_bytes());
    stream
        .write_all(&req)
        .map_err(|e| format!("SOCKS5 connect write failed: {e}"))?;

    let mut head = [0u8; 4];
    stream
        .read_exact(&mut head)
        .map_err(|e| format!("SOCKS5 connect read failed: {e}"))?;
    if head[0] != 0x05 || head[1] != 0x00 {
        return Err(format!("SOCKS5 connect rejected with code {}", head[1]));
    }
    match head[3] {
        0x01 => {
            let mut skip = [0u8; 6];
            stream
                .read_exact(&mut skip)
                .map_err(|e| format!("SOCKS5 reply IPv4 read failed: {e}"))?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream
                .read_exact(&mut len)
                .map_err(|e| format!("SOCKS5 reply domain len read failed: {e}"))?;
            let mut skip = vec![0u8; len[0] as usize + 2];
            stream
                .read_exact(&mut skip)
                .map_err(|e| format!("SOCKS5 reply domain read failed: {e}"))?;
        }
        0x04 => {
            let mut skip = [0u8; 18];
            stream
                .read_exact(&mut skip)
                .map_err(|e| format!("SOCKS5 reply IPv6 read failed: {e}"))?;
        }
        _ => return Err("Unsupported SOCKS5 reply ATYP".into()),
    }

    let _ = stream.set_read_timeout(None);
    let _ = stream.set_write_timeout(None);
    Ok(stream)
}

fn connect_upstream_http_tunnel(
    upstream: &UpstreamProxy,
    target_host: &str,
    target_port: u16,
) -> Result<TcpStream, String> {
    connect_upstream_http_tunnel_with_timeout(upstream, target_host, target_port, Duration::from_secs(10))
}

fn connect_upstream_http_tunnel_with_timeout(
    upstream: &UpstreamProxy,
    target_host: &str,
    target_port: u16,
    timeout: Duration,
) -> Result<TcpStream, String> {
    let mut stream = dial_via_entry_with_timeout(upstream.entry.as_ref(), &upstream.host, upstream.port, timeout)?;
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let auth_header = if !upstream.username.is_empty() || !upstream.password.is_empty() {
        let token = base64_encode(format!("{}:{}", upstream.username, upstream.password).as_bytes());
        format!("Proxy-Authorization: Basic {token}\r\n")
    } else {
        String::new()
    };

    let formatted_host = if target_host.contains(':') && !target_host.starts_with('[') {
        format!("[{target_host}]")
    } else {
        target_host.to_string()
    };
    let connect_req = format!(
        "CONNECT {formatted_host}:{target_port} HTTP/1.1\r\nHost: {formatted_host}:{target_port}\r\n{auth_header}Proxy-Connection: keep-alive\r\n\r\n"
    );
    stream
        .write_all(connect_req.as_bytes())
        .map_err(|e| e.to_string())?;

    let resp = read_http_header(&mut stream)?;
    let status_line = String::from_utf8_lossy(&resp)
        .lines()
        .next()
        .unwrap_or("")
        .to_string();
    let status_code = status_line.split_whitespace().nth(1).unwrap_or("");
    if status_code != "200" {
        return Err(format!("Upstream HTTP CONNECT rejected: {status_line}"));
    }

    let _ = stream.set_read_timeout(None);
    let _ = stream.set_write_timeout(None);
    Ok(stream)
}

fn pipe_bidirectional(mut client: TcpStream, mut remote: TcpStream) {
    // Bounded idle timeout prevents half-open rotating proxy sockets from leaking OS threads forever
    let idle = Some(Duration::from_secs(120));
    let _ = client.set_read_timeout(idle);
    let _ = client.set_write_timeout(idle);
    let _ = remote.set_read_timeout(idle);
    let _ = remote.set_write_timeout(idle);

    let Ok(mut client_reader) = client.try_clone() else {
        return;
    };
    let Ok(mut remote_writer) = remote.try_clone() else {
        return;
    };

    let t1 = thread::spawn(move || {
        let _ = std::io::copy(&mut client_reader, &mut remote_writer);
        let _ = remote_writer.shutdown(Shutdown::Write);
    });
    let _ = std::io::copy(&mut remote, &mut client);
    let _ = client.shutdown(Shutdown::Write);
    let _ = t1.join();
}

fn record_bridge_error(err_slot: &Arc<Mutex<Option<String>>>, err: &str) {
    if let Ok(mut guard) = err_slot.lock() {
        *guard = Some(err.to_string());
    }
}

fn handle_client(
    mut client: TcpStream,
    upstream: &UpstreamProxy,
    err_slot: &Arc<Mutex<Option<String>>>,
) -> Result<(), String> {
    let _ = client.set_nodelay(true);
    let _ = client.set_read_timeout(Some(Duration::from_secs(15)));
    let header_bytes = read_http_header(&mut client).map_err(|e| format!("client {e}"))?;
    let _ = client.set_read_timeout(None);

    let header_text = String::from_utf8_lossy(&header_bytes);
    let first_line = header_text.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("HTTP/1.1");

    if method.eq_ignore_ascii_case("CONNECT") {
        let (target_host, target_port) = parse_host_port(target, 443)?;
        if upstream.block_loopback && is_blocked_loopback_target(&target_host) {
            let _ = client.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            return Ok(());
        }
        if upstream.kind == "https" {
            match connect_upstream_https_tunnel_with_timeout(
                upstream,
                &target_host,
                target_port,
                Duration::from_secs(10),
            ) {
                Ok(tls_stream) => {
                    client
                        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        .map_err(|e| format!("client 200 write failed: {e}"))?;
                    pipe_bidirectional_tls(client, tls_stream);
                    return Ok(());
                }
                Err(err) => {
                    record_bridge_error(err_slot, &err);
                    let body = "Proxy bridge upstream HTTPS TLS connection failed";
                    let resp = format!(
                        "HTTP/1.1 502 Bad Gateway\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = client.write_all(resp.as_bytes());
                    return Err(err);
                }
            }
        }
        let remote = if upstream.kind == "socks5" {
            connect_upstream_socks5(upstream, &target_host, target_port)
        } else {
            connect_upstream_http_tunnel(upstream, &target_host, target_port)
        };
        match remote {
            Ok(remote_stream) => {
                client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .map_err(|e| format!("client 200 write failed: {e}"))?;
                pipe_bidirectional(client, remote_stream);
                Ok(())
            }
            Err(err) => {
                record_bridge_error(err_slot, &err);
                let body = "Proxy bridge upstream connection failed";
                let resp = format!(
                    "HTTP/1.1 502 Bad Gateway\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = client.write_all(resp.as_bytes());
                Err(err)
            }
        }
    } else {
        // Plain HTTP proxy request: e.g. GET http://example.com/path HTTP/1.1
        let stripped = target
            .strip_prefix("http://")
            .or_else(|| target.strip_prefix("https://"))
            .unwrap_or(target);
        let (authority, path_part) = match stripped.find('/') {
            Some(idx) => (&stripped[..idx], &stripped[idx..]),
            None => (stripped, "/"),
        };
        let (target_host, target_port) = parse_host_port(authority, 80)?;

        // Allow ONLY authenticated JiePower Helper extension calls (verified by per-session
        // `x-jp-helper-nonce`) to reach the local Open API port even when `<-loopback>` is active.
        let is_authenticated_helper_local = upstream.allowed_helper_port == Some(target_port)
            && matches!(
                target_host.trim().to_ascii_lowercase().as_str(),
                "127.0.0.1" | "localhost" | "::1" | "[::1]"
            )
            && upstream.helper_nonce.as_deref().is_some_and(|expected| {
                header_text.lines().skip(1).any(|line| {
                    line.split_once(':').is_some_and(|(k, v)| {
                        k.trim().eq_ignore_ascii_case("x-jp-helper-nonce")
                            && constant_time_eq_str(v.trim(), expected)
                    })
                })
            });

        if is_authenticated_helper_local {
            let mut remote = match TcpStream::connect_timeout(
                &std::net::SocketAddr::from(([127, 0, 0, 1], target_port)),
                Duration::from_secs(5),
            ) {
                Ok(s) => s,
                Err(err) => {
                    let body = "Local helper service unavailable";
                    let resp = format!(
                        "HTTP/1.1 502 Bad Gateway\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = client.write_all(resp.as_bytes());
                    return Err(format!("Local helper forward failed: {err}"));
                }
            };
            let mut rewritten = format!("{method} {path_part} {version}\r\n");
            for line in header_text.lines().skip(1) {
                if line.is_empty() {
                    break;
                }
                let lower = line.to_ascii_lowercase();
                if lower.starts_with("proxy-connection:")
                    || lower.starts_with("proxy-authorization:")
                    || lower.starts_with("connection:")
                {
                    continue;
                }
                rewritten.push_str(line);
                rewritten.push_str("\r\n");
            }
            rewritten.push_str("Connection: close\r\n\r\n");
            remote
                .write_all(rewritten.as_bytes())
                .map_err(|e| e.to_string())?;
            pipe_bidirectional(client, remote);
            return Ok(());
        }

        if upstream.block_loopback && is_blocked_loopback_target(&target_host) {
            let _ = client.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            return Ok(());
        }

        if upstream.kind == "https" {
            let mut remote = match dial_upstream_tls_with_timeout(upstream, Duration::from_secs(10)) {
                Ok(stream) => stream,
                Err(err) => {
                    record_bridge_error(err_slot, &err);
                    let body = "Proxy bridge upstream HTTPS TLS connection failed";
                    let resp = format!(
                        "HTTP/1.1 502 Bad Gateway\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = client.write_all(resp.as_bytes());
                    return Err(err);
                }
            };
            let mut rewritten = format!("{first_line}\r\n");
            for line in header_text.lines().skip(1) {
                if line.is_empty() {
                    break;
                }
                let lower = line.to_ascii_lowercase();
                if lower.starts_with("proxy-authorization:")
                    || lower.starts_with("proxy-connection:")
                    || lower.starts_with("connection:")
                {
                    continue;
                }
                rewritten.push_str(line);
                rewritten.push_str("\r\n");
            }
            rewritten.push_str("Connection: close\r\n");
            if !upstream.username.is_empty() || !upstream.password.is_empty() {
                let token = base64_encode(
                    format!("{}:{}", upstream.username, upstream.password).as_bytes(),
                );
                rewritten.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
            }
            rewritten.push_str("\r\n");
            remote
                .write_all(rewritten.as_bytes())
                .map_err(|e| e.to_string())?;
            let _ = remote.flush();
            pipe_bidirectional_tls(client, remote);
            return Ok(());
        }

        if upstream.kind == "socks5" {
            let mut remote = match connect_upstream_socks5(upstream, &target_host, target_port) {
                Ok(stream) => stream,
                Err(err) => {
                    record_bridge_error(err_slot, &err);
                    let body = "Proxy bridge upstream connection failed";
                    let resp = format!(
                        "HTTP/1.1 502 Bad Gateway\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = client.write_all(resp.as_bytes());
                    return Err(err);
                }
            };
            let mut rewritten = format!("{method} {path_part} {version}\r\n");
            for line in header_text.lines().skip(1) {
                if line.is_empty() {
                    break;
                }
                let lower = line.to_ascii_lowercase();
                if lower.starts_with("proxy-connection:")
                    || lower.starts_with("proxy-authorization:")
                    || lower.starts_with("connection:")
                {
                    continue;
                }
                rewritten.push_str(line);
                rewritten.push_str("\r\n");
            }
            // Force Connection: close so Keep-Alive reuse cannot bypass per-request target checks
            rewritten.push_str("Connection: close\r\n\r\n");
            remote
                .write_all(rewritten.as_bytes())
                .map_err(|e| e.to_string())?;
            pipe_bidirectional(client, remote);
            Ok(())
        } else {
            let mut remote = match dial_via_entry(upstream.entry.as_ref(), &upstream.host, upstream.port) {
                Ok(stream) => stream,
                Err(err) => {
                    record_bridge_error(err_slot, &err);
                    let body = "Proxy bridge upstream connection failed";
                    let resp = format!(
                        "HTTP/1.1 502 Bad Gateway\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = client.write_all(resp.as_bytes());
                    return Err(err);
                }
            };
            let mut rewritten = format!("{first_line}\r\n");
            for line in header_text.lines().skip(1) {
                if line.is_empty() {
                    break;
                }
                let lower = line.to_ascii_lowercase();
                if lower.starts_with("proxy-authorization:")
                    || lower.starts_with("proxy-connection:")
                    || lower.starts_with("connection:")
                {
                    continue;
                }
                rewritten.push_str(line);
                rewritten.push_str("\r\n");
            }
            rewritten.push_str("Connection: close\r\n");
            if !upstream.username.is_empty() || !upstream.password.is_empty() {
                let token = base64_encode(
                    format!("{}:{}", upstream.username, upstream.password).as_bytes(),
                );
                rewritten.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
            }
            rewritten.push_str("\r\n");
            remote
                .write_all(rewritten.as_bytes())
                .map_err(|e| e.to_string())?;
            pipe_bidirectional(client, remote);
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bridge_forwards_connect_through_authenticated_socks5() {
        // Mock target server
        let target_listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let target_port = target_listener.local_addr().unwrap().port();
        let target_thread = thread::spawn(move || {
            let (mut s, _) = target_listener.accept().unwrap();
            let mut buf = [0u8; 4];
            s.read_exact(&mut buf).unwrap();
            assert_eq!(&buf, b"PING");
            s.write_all(b"PONG").unwrap();
        });

        // Mock authenticated SOCKS5 server
        let socks_listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let socks_port = socks_listener.local_addr().unwrap().port();
        let socks_thread = thread::spawn(move || {
            let (mut s, _) = socks_listener.accept().unwrap();
            let mut greet = [0u8; 3];
            s.read_exact(&mut greet).unwrap();
            assert_eq!(greet, [0x05, 0x01, 0x02]);
            s.write_all(&[0x05, 0x02]).unwrap();

            // Auth: user "alice", pass "secret"
            let mut auth_head = [0u8; 2];
            s.read_exact(&mut auth_head).unwrap();
            let mut user = vec![0u8; auth_head[1] as usize];
            s.read_exact(&mut user).unwrap();
            assert_eq!(user, b"alice");
            let mut plen = [0u8; 1];
            s.read_exact(&mut plen).unwrap();
            let mut pass = vec![0u8; plen[0] as usize];
            s.read_exact(&mut pass).unwrap();
            assert_eq!(pass, b"secret");
            s.write_all(&[0x01, 0x00]).unwrap();

            // Connect request with domain ATYP=0x03
            let mut req_head = [0u8; 5];
            s.read_exact(&mut req_head).unwrap();
            assert_eq!(&req_head[..4], &[0x05, 0x01, 0x00, 0x03]);
            let mut rest = vec![0u8; req_head[4] as usize + 2];
            s.read_exact(&mut rest).unwrap();
            s.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                .unwrap();

            let target = TcpStream::connect(("127.0.0.1", target_port)).unwrap();
            pipe_bidirectional(s, target);
        });

        let upstream = UpstreamProxy {
            kind: "socks5".into(),
            host: "127.0.0.1".into(),
            port: socks_port,
            username: "alice".into(),
            password: "secret".into(),
            block_loopback: false,
            entry: None,
            allowed_helper_port: None,
            helper_nonce: None,
        };
        let bridge_port = start_bridge("test-bridge-env", upstream).unwrap();

        let mut client = TcpStream::connect(("127.0.0.1", bridge_port)).unwrap();
        write!(
            client,
            "CONNECT example.test:{target_port} HTTP/1.1\r\nHost: example.test:{target_port}\r\n\r\n"
        )
        .unwrap();
        let resp = read_http_header(&mut client).unwrap();
        assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 200"));
        client.write_all(b"PING").unwrap();
        let mut reply = [0u8; 4];
        client.read_exact(&mut reply).unwrap();
        assert_eq!(&reply, b"PONG");
        drop(client);

        stop_bridge("test-bridge-env");
        target_thread.join().unwrap();
        socks_thread.join().unwrap();
    }
    #[test]
    fn blocks_loopback_and_ssrf_variants() {
        assert!(is_blocked_loopback_target("127.0.0.1"));
        assert!(is_blocked_loopback_target("localhost"));
        assert!(is_blocked_loopback_target("sub.localhost"));
        assert!(is_blocked_loopback_target("[::1]"));
        assert!(is_blocked_loopback_target("[::ffff:127.0.0.1]"));
        assert!(is_blocked_loopback_target("169.254.169.254"));
        assert!(is_blocked_loopback_target("2130706433"));
        assert!(is_blocked_loopback_target("0x7f000001"));
        assert!(is_blocked_loopback_target("0177.0.0.1"));
        assert!(is_blocked_loopback_target("0x7f.0.0.1"));
        assert!(is_blocked_loopback_target("[fe80::1]"));
        assert!(is_blocked_loopback_target("[::127.0.0.1]"));
        assert!(is_blocked_loopback_target("192.168.1.1"));
        assert!(is_blocked_loopback_target("10.0.0.5"));
        assert!(is_blocked_loopback_target("172.16.0.1"));
        assert!(is_blocked_loopback_target("100.64.0.1"));
        assert!(is_blocked_loopback_target("[fc00::1]"));
        assert!(is_blocked_loopback_target("127.1"));
        assert!(is_blocked_loopback_target("0x7f.1"));
        assert!(!is_blocked_loopback_target("172.32.0.1"));
        assert!(!is_blocked_loopback_target("www.browserscan.net"));
        assert!(!is_blocked_loopback_target("1.1.1.1"));

        assert!(humanize_proxy_error("SOCKS5 connect rejected with code 1").contains("过期"));
        assert!(humanize_proxy_error("SOCKS5 username/password authentication failed").contains("账号或密码错误"));
        assert!(humanize_proxy_error("Entry HTTP proxy (127.0.0.1:7890) failed: 10061").contains("前置中转代理未启动"));
    }
}
