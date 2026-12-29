//! Multi-threaded, BitBrowser-compatible Local Open API server.
//!
//! Binds strictly to `127.0.0.1:<port>` (default 54345) and dispatches each
//! request on its own OS thread so external software (Python, Node.js,
//! Playwright, Patchright, Puppeteer, Selenium, AI Agents) can concurrently
//! create, update, open, arrange, and close multiple isolated fingerprint
//! browser windows—each with its own independent fingerprint and proxy IP.

use super::*;
use std::collections::VecDeque;
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration as StdDuration, Instant};

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 2 * 1024 * 1024; // 2MB (supports large Cookie payloads)
const MAX_API_LOG_ENTRIES: usize = 80;
const MAX_ACTIVE_HTTP_WORKERS: usize = 64;

static ACTIVE_WORKERS: AtomicUsize = AtomicUsize::new(0);
static PENDING_LAUNCH_SLOTS: AtomicUsize = AtomicUsize::new(0);
static HELPER_NONCE: OnceLock<String> = OnceLock::new();

pub fn helper_nonce() -> &'static str {
    HELPER_NONCE
        .get_or_init(|| crate::vault_crypto::random_hex(24))
        .as_str()
}

/// Strip privileged execution/extension fields from HTTP Open API payloads so external
/// or compromised callers cannot inject arbitrary extensions, launch flags, or executables.
pub(crate) fn sanitize_api_env_payload(payload: &mut Value) {
    const BLOCKED_KEYS: &[&str] = &[
        "extensionMode",
        "enabledExtensions",
        "customLaunchArgs",
        "browserExecutable",
        "extensionPaths",
        "extensionItems",
    ];
    if let Some(obj) = payload.as_object_mut() {
        for k in BLOCKED_KEYS {
            obj.remove(*k);
        }
        if let Some(fp) = obj.get_mut("fingerprint").and_then(Value::as_object_mut) {
            for k in BLOCKED_KEYS {
                fp.remove(*k);
            }
        }
    }
}

pub(crate) fn parse_open_api_headers(
    head_bytes: &[u8],
) -> Result<(String, String, HashMap<String, String>), (u16, &'static str)> {
    let head_str = std::str::from_utf8(head_bytes).map_err(|_| (400, "Invalid UTF-8 headers"))?;
    let mut lines = head_str.split("\r\n");
    let first_line = lines.next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_ascii_uppercase();
    let raw_path = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("");
    if method.is_empty()
        || !raw_path.starts_with('/')
        || !matches!(version, "HTTP/1.1" | "HTTP/1.0")
        || parts.next().is_some()
    {
        return Err((400, "Malformed HTTP request line"));
    }
    let path = raw_path.split('?').next().unwrap_or(raw_path).to_string();

    const SINGLE_VALUE_HEADERS: &[&str] = &[
        "host",
        "origin",
        "content-length",
        "authorization",
        "x-api-key",
        "x-jp-helper-nonce",
        "transfer-encoding",
    ];
    let mut headers: HashMap<String, String> = HashMap::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err((400, "Malformed HTTP header"));
        };
        let key = k.trim().to_ascii_lowercase();
        if key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return Err((400, "Invalid HTTP header name"));
        }
        if SINGLE_VALUE_HEADERS.contains(&key.as_str()) && headers.contains_key(&key) {
            return Err((400, "Duplicate security-sensitive HTTP header"));
        }
        headers.insert(key, v.trim().to_string());
    }
    if headers.contains_key("transfer-encoding") {
        return Err((400, "Transfer-Encoding is not supported"));
    }
    if let Some(cl) = headers.get("content-length") {
        if cl.is_empty() || !cl.bytes().all(|b| b.is_ascii_digit()) {
            return Err((400, "Invalid Content-Length header"));
        }
    }
    Ok((method, path, headers))
}

pub(crate) fn exact_https_host_matches(page_url: &str, bound_host: &str) -> bool {
    let Ok(parsed) = tauri::Url::parse(page_url.trim()) else {
        return false;
    };
    if parsed.scheme() != "https" {
        return false;
    }
    let Some(cur) = parsed.host_str() else {
        return false;
    };
    let norm = |h: &str| {
        let lower = h.trim().trim_end_matches('.').to_ascii_lowercase();
        lower.strip_prefix("www.").unwrap_or(&lower).to_string()
    };
    let a = norm(cur);
    let b = norm(bound_host);
    !a.is_empty() && a == b
}

struct PendingSlotGuard;
impl Drop for PendingSlotGuard {
    fn drop(&mut self) {
        PENDING_LAUNCH_SLOTS.fetch_sub(1, Ordering::SeqCst);
    }
}

fn constant_time_eq(a: &str, b: &str) -> bool {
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

fn redact_env_secrets(env: &mut Value) {
    if let Some(obj) = env.as_object_mut() {
        for key in ["accountPassword", "twoFactorSecret", "twoFaSecret"] {
            if obj.get(key).and_then(Value::as_str).is_some_and(|s| !s.is_empty()) {
                obj.insert(key.to_string(), json!("***"));
            }
        }
        if let Some(proxy) = obj.get_mut("proxy").and_then(Value::as_object_mut) {
            if proxy.get("password").and_then(Value::as_str).is_some_and(|s| !s.is_empty()) {
                proxy.insert("password".to_string(), json!("***"));
            }
        }
    }
}

#[derive(Clone, Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenApiRequestLog {
    pub id: String,
    pub timestamp: String,
    pub method: String,
    pub path: String,
    pub status: u16,
    pub duration_ms: u64,
    pub ok: bool,
}

fn api_logs_slot() -> &'static Mutex<VecDeque<OpenApiRequestLog>> {
    static LOGS: OnceLock<Mutex<VecDeque<OpenApiRequestLog>>> = OnceLock::new();
    LOGS.get_or_init(|| Mutex::new(VecDeque::with_capacity(MAX_API_LOG_ENTRIES)))
}

fn record_api_log(method: &str, path: &str, status: u16, duration_ms: u64) {
    if let Ok(mut guard) = api_logs_slot().lock() {
        if guard.len() >= MAX_API_LOG_ENTRIES {
            guard.pop_back();
        }
        guard.push_front(OpenApiRequestLog {
            id: Uuid::new_v4().simple().to_string(),
            timestamp: now(),
            method: method.to_string(),
            path: path.to_string(),
            status,
            duration_ms,
            ok: (200..300).contains(&status),
        });
    }
}

pub fn get_request_logs() -> Vec<OpenApiRequestLog> {
    api_logs_slot()
        .lock()
        .map(|g| g.iter().cloned().collect())
        .unwrap_or_default()
}

pub fn clear_request_logs() {
    if let Ok(mut guard) = api_logs_slot().lock() {
        guard.clear();
    }
}

#[derive(Clone, Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenApiStatus {
    pub running: bool,
    pub port: u16,
    pub max_concurrent: usize,
    pub require_auth: bool,
    pub token: String,
    pub endpoint: String,
    pub last_error: String,
}

#[derive(Clone)]
struct ServerConfig {
    port: u16,
    max_concurrent: usize,
    require_auth: bool,
    token: String,
}

struct RunningServer {
    config: ServerConfig,
    running: Arc<AtomicBool>,
}

fn server_slot() -> &'static Mutex<Option<RunningServer>> {
    static SLOT: OnceLock<Mutex<Option<RunningServer>>> = OnceLock::new();
    SLOT.get_or_init(|| Mutex::new(None))
}

fn last_error_slot() -> &'static Mutex<String> {
    static ERR: OnceLock<Mutex<String>> = OnceLock::new();
    ERR.get_or_init(|| Mutex::new(String::new()))
}

pub fn current_status(settings: &Value) -> OpenApiStatus {
    let slot = server_slot().lock().ok();
    let err = last_error_slot()
        .lock()
        .map(|s| s.clone())
        .unwrap_or_default();
    if let Some(Some(active)) = slot.as_deref() {
        let is_running = active.running.load(Ordering::SeqCst);
        return OpenApiStatus {
            running: is_running,
            port: active.config.port,
            max_concurrent: active.config.max_concurrent,
            require_auth: active.config.require_auth,
            token: active.config.token.clone(),
            endpoint: format!("http://127.0.0.1:{}", active.config.port),
            last_error: err,
        };
    }
    let port = settings
        .get("openApiPort")
        .and_then(Value::as_u64)
        .unwrap_or(54345) as u16;
    let max_concurrent = settings
        .get("openApiMaxConcurrent")
        .and_then(Value::as_u64)
        .unwrap_or(20) as usize;
    let require_auth = settings
        .get("openApiRequireAuth")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let token = settings
        .get("openApiToken")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    OpenApiStatus {
        running: false,
        port,
        max_concurrent,
        require_auth,
        token,
        endpoint: format!("http://127.0.0.1:{port}"),
        last_error: err,
    }
}

pub fn active_port(settings: &Value) -> u16 {
    if let Ok(slot) = server_slot().lock() {
        if let Some(active) = slot.as_ref() {
            if active.running.load(Ordering::SeqCst) {
                return active.config.port;
            }
        }
    }
    settings
        .get("openApiPort")
        .and_then(Value::as_u64)
        .filter(|p| *p >= 1024 && *p <= 65535)
        .unwrap_or(54345) as u16
}

pub fn stop_server() {
    let prev = server_slot().lock().ok().and_then(|mut s| s.take());
    if let Some(active) = prev {
        active.running.store(false, Ordering::SeqCst);
        let _ = TcpStream::connect_timeout(
            &std::net::SocketAddr::from(([127, 0, 0, 1], active.config.port)),
            StdDuration::from_millis(200),
        );
    }
}

pub fn start_server(app: AppHandle, settings: &Value) -> Result<OpenApiStatus, String> {
    stop_server();

    let env_port = std::env::var("JIEPOWER_OPEN_API_PORT")
        .ok()
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|p| *p >= 1024);
    let requested_port = env_port.unwrap_or_else(|| {
        settings
            .get("openApiPort")
            .and_then(Value::as_u64)
            .filter(|p| *p >= 1024 && *p <= 65535)
            .unwrap_or(54345) as u16
    });
    let max_concurrent = settings
        .get("openApiMaxConcurrent")
        .and_then(Value::as_u64)
        .filter(|n| *n >= 1 && *n <= 200)
        .unwrap_or(20) as usize;
    let require_auth = settings
        .get("openApiRequireAuth")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let token = settings
        .get("openApiToken")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    let (listener, port, fallback_note) = match TcpListener::bind(("127.0.0.1", requested_port)) {
        Ok(l) => (l, requested_port, String::new()),
        Err(first_err) if env_port.is_none() => {
            // Auto-fallback to next free loopback port (e.g. when BitBrowser occupies 54345)
            let mut bound: Option<(TcpListener, u16)> = None;
            for candidate in requested_port.saturating_add(1)..=requested_port.saturating_add(20) {
                if let Ok(l) = TcpListener::bind(("127.0.0.1", candidate)) {
                    bound = Some((l, candidate));
                    break;
                }
            }
            match bound {
                Some((l, actual)) => {
                    let note = format!(
                        "端口 {requested_port} 已被占用，已自动切换至 127.0.0.1:{actual}"
                    );
                    (l, actual, note)
                }
                None => {
                    let msg = format!(
                        "Open API 端口 127.0.0.1:{requested_port} 及顺延端口绑定失败: {first_err}"
                    );
                    if let Ok(mut err) = last_error_slot().lock() {
                        *err = msg.clone();
                    }
                    return Err(msg);
                }
            }
        }
        Err(e) => {
            let msg = format!("Open API 端口 127.0.0.1:{requested_port} 绑定失败: {e}");
            if let Ok(mut err) = last_error_slot().lock() {
                *err = msg.clone();
            }
            return Err(msg);
        }
    };
    if let Ok(mut err) = last_error_slot().lock() {
        *err = fallback_note;
    }

    let config = ServerConfig {
        port,
        max_concurrent,
        require_auth,
        token,
    };
    let running = Arc::new(AtomicBool::new(true));
    let running_flag = Arc::clone(&running);
    let cfg_for_loop = config.clone();

    thread::spawn(move || {
        for incoming in listener.incoming() {
            if !running_flag.load(Ordering::SeqCst) {
                break;
            }
            if let Ok(mut stream) = incoming {
                if ACTIVE_WORKERS.load(Ordering::SeqCst) >= MAX_ACTIVE_HTTP_WORKERS {
                    let _ = stream.write_all(&err_resp(429, "Too many concurrent API connections"));
                    continue;
                }
                struct WorkerSlotGuard;
                impl Drop for WorkerSlotGuard {
                    fn drop(&mut self) {
                        ACTIVE_WORKERS.fetch_sub(1, Ordering::SeqCst);
                    }
                }
                ACTIVE_WORKERS.fetch_add(1, Ordering::SeqCst);
                let app_clone = app.clone();
                let cfg_clone = cfg_for_loop.clone();
                // Multi-threaded dispatch with bounded worker ceiling
                thread::spawn(move || {
                    let _guard = WorkerSlotGuard;
                    handle_http_connection(stream, &app_clone, &cfg_clone);
                });
            }
        }
    });

    if let Ok(mut slot) = server_slot().lock() {
        *slot = Some(RunningServer {
            config: config.clone(),
            running,
        });
    }

    Ok(OpenApiStatus {
        running: true,
        port: config.port,
        max_concurrent: config.max_concurrent,
        require_auth: config.require_auth,
        token: config.token,
        endpoint: format!("http://127.0.0.1:{}", config.port),
        last_error: String::new(),
    })
}

fn json_http(status: u16, body: Value) -> Vec<u8> {
    let bytes = serde_json::to_vec(&body).unwrap_or_else(|_| b"{\"success\":false}".to_vec());
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        408 => "Request Timeout",
        429 => "Too Many Requests",
        _ => "Internal Server Error",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json; charset=utf-8\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        bytes.len()
    );
    [head.as_bytes(), &bytes].concat()
}

fn ok_resp(data: Value) -> Vec<u8> {
    json_http(200, json!({"success": true, "msg": "ok", "data": data}))
}

fn err_resp(status: u16, msg: &str) -> Vec<u8> {
    json_http(status, json!({"success": false, "msg": msg, "data": null}))
}

fn handle_http_connection(mut stream: TcpStream, app: &AppHandle, config: &ServerConfig) {
    let _ = stream.set_read_timeout(Some(StdDuration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(StdDuration::from_secs(30)));
    let _ = stream.set_nodelay(true);
    let deadline = Instant::now() + StdDuration::from_secs(10);

    let mut head_buf = Vec::with_capacity(1024);
    let mut byte = [0u8; 1];
    while head_buf.len() < MAX_HEADER_BYTES {
        if Instant::now() >= deadline {
            let _ = stream.write_all(&err_resp(408, "Request header timeout"));
            return;
        }
        match stream.read(&mut byte) {
            Ok(0) => return,
            Ok(_) => {
                head_buf.push(byte[0]);
                if head_buf.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            Err(_) => return,
        }
    }
    if !head_buf.ends_with(b"\r\n\r\n") {
        let _ = stream.write_all(&err_resp(400, "Invalid HTTP headers"));
        return;
    }

    let (method, path_owned, headers) = match parse_open_api_headers(&head_buf) {
        Ok(parsed) => parsed,
        Err((code, msg)) => {
            let _ = stream.write_all(&err_resp(code, msg));
            return;
        }
    };
    let path = path_owned.as_str();

    // Per-session nonce check for JiePower Helper extension internal endpoints
    // (window bounds persistence, global page translation, and on-demand HTTPS autofill)
    let is_verified_helper_req = matches!(
        (method.as_str(), path),
        ("POST", "/browser/bounds")
            | ("GET", "/helper/translate-config")
            | ("POST", "/helper/translate")
            | ("POST", "/helper/autofill-credentials")
    ) && headers
        .get("x-jp-helper-nonce")
        .is_some_and(|v| constant_time_eq(v, helper_nonce()))
        && headers
            .get("origin")
            .map(|o| o.to_ascii_lowercase().starts_with("chrome-extension://"))
            .unwrap_or(true);

    // Block cross-site browser requests (CSRF protection)
    if headers.contains_key("origin") && !is_verified_helper_req {
        let _ = stream.write_all(&err_resp(403, "Cross-origin browser requests are forbidden"));
        return;
    }

    // Strict Host header validation (blocks DNS Rebinding attacks & missing Host)
    let Some(host) = headers.get("host") else {
        let _ = stream.write_all(&err_resp(400, "Missing Host header"));
        return;
    };
    let h = host.trim().to_ascii_lowercase();
    let allowed_hosts = [
        format!("127.0.0.1:{}", config.port),
        format!("localhost:{}", config.port),
        "127.0.0.1".to_string(),
        "localhost".to_string(),
    ];
    if !allowed_hosts.iter().any(|a| a == &h) {
        let _ = stream.write_all(&err_resp(403, "Forbidden Host header"));
        return;
    }

    let is_health_req = matches!((method.as_str(), path), ("GET", "/health") | ("POST", "/health"));

    // Fail-Closed constant-time API Key authentication (non-sensitive liveness /health excluded)
    if config.require_auth && !is_verified_helper_req && !is_health_req {
        if config.token.is_empty() {
            let _ = stream.write_all(&err_resp(401, "Unauthorized: API token not configured"));
            return;
        }
        let auth_ok = headers
            .get("x-api-key")
            .is_some_and(|v| constant_time_eq(v, &config.token))
            || headers
                .get("authorization")
                .and_then(|v| v.strip_prefix("Bearer "))
                .is_some_and(|v| constant_time_eq(v, &config.token));
        if !auth_ok {
            let _ = stream.write_all(&err_resp(401, "Unauthorized: invalid x-api-key or Bearer token"));
            return;
        }
    }

    let content_length = match headers.get("content-length") {
        Some(v) => match v.parse::<usize>() {
            Ok(n) => n,
            Err(_) => {
                let _ = stream.write_all(&err_resp(400, "Invalid Content-Length header"));
                return;
            }
        },
        None => 0,
    };
    if content_length > MAX_BODY_BYTES {
        let _ = stream.write_all(&err_resp(400, "Request body exceeds 2MB limit"));
        return;
    }
    let mut body_bytes = vec![0u8; content_length];
    let mut offset = 0usize;
    while offset < content_length {
        if Instant::now() >= deadline {
            let _ = stream.write_all(&err_resp(408, "Request body timeout"));
            return;
        }
        match stream.read(&mut body_bytes[offset..]) {
            Ok(0) => {
                let _ = stream.write_all(&err_resp(400, "Incomplete request body"));
                return;
            }
            Ok(n) => offset += n,
            Err(_) => {
                let _ = stream.write_all(&err_resp(400, "Incomplete request body"));
                return;
            }
        }
    }
    let body: Value = if body_bytes.is_empty() {
        json!({})
    } else {
        match serde_json::from_slice(&body_bytes) {
            Ok(v) => v,
            Err(e) => {
                let _ = stream.write_all(&err_resp(400, &format!("Invalid JSON body: {e}")));
                return;
            }
        }
    };

    let started = Instant::now();
    let response = dispatch_route(&method, path, &body, app, config);
    let status_code = std::str::from_utf8(&response)
        .ok()
        .and_then(|s| s.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(200);
    record_api_log(&method, path, status_code, started.elapsed().as_millis() as u64);
    let _ = stream.write_all(&response);
}

fn dispatch_route(
    method: &str,
    path: &str,
    body: &Value,
    app: &AppHandle,
    config: &ServerConfig,
) -> Vec<u8> {
    let state = app.state::<RuntimeState>();
    match (method, path) {
        ("GET", "/health") | ("POST", "/health") => {
            let running = native_runtime::verified_records(&state)
                .map(|v| v.len())
                .unwrap_or(0);
            ok_resp(json!({
                "service": "JiePower Local Open API",
                "version": "2.0.0",
                "runningCount": running,
                "maxConcurrent": config.max_concurrent,
                "authRequired": config.require_auth
            }))
        }

        ("POST", "/browser/list") | ("GET", "/browser/list") => {
            let page = body.get("page").and_then(Value::as_u64).unwrap_or(0) as usize;
            let page_size = body
                .get("pageSize")
                .and_then(Value::as_u64)
                .unwrap_or(100)
                .clamp(1, 500) as usize;
            let group_filter = body.get("group").and_then(Value::as_str).unwrap_or("");
            let name_filter = body
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();

            let Ok(store) = read_store(app) else {
                return err_resp(500, "Failed to read store");
            };
            let mut items: Vec<Value> = store
                .get("environments")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            items.retain(|env| {
                if !group_filter.is_empty()
                    && env.get("group").and_then(Value::as_str) != Some(group_filter)
                {
                    return false;
                }
                if !name_filter.is_empty()
                    && !env
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_ascii_lowercase()
                        .contains(&name_filter)
                {
                    return false;
                }
                true
            });
            let total = items.len();
            let start = page.saturating_mul(page_size);
            let mut slice = if start < total {
                items[start..(start + page_size).min(total)].to_vec()
            } else {
                Vec::new()
            };
            for env in &mut slice {
                redact_env_secrets(env);
            }
            ok_resp(json!({"total": total, "list": slice}))
        }

        ("POST", "/browser/create") => {
            let mut input = body.clone();
            sanitize_api_env_payload(&mut input);
            if input.get("fingerprint").is_none() {
                let os_opt = input.get("os").and_then(Value::as_str);
                input["fingerprint"] = persona::generate_persona_fingerprint(os_opt);
            }
            // Allow convenient top-level kernelId / engineType / kernelType aliases
            let explicit_fp_kernel_id = body
                .get("fingerprint")
                .and_then(|f| f.get("kernelId"))
                .and_then(Value::as_str)
                .is_some_and(|s| !s.trim().is_empty());
            let explicit_fp_engine_type = body
                .get("fingerprint")
                .and_then(|f| f.get("engineType"))
                .and_then(Value::as_str)
                .is_some_and(|s| !s.trim().is_empty());
            if let Some(fp) = input.get_mut("fingerprint").and_then(Value::as_object_mut) {
                if !explicit_fp_kernel_id {
                    if let Some(kid) = body.get("kernelId").and_then(Value::as_str).filter(|s| !s.trim().is_empty()) {
                        fp.insert("kernelId".to_string(), json!(kid));
                    }
                }
                if !explicit_fp_engine_type {
                    if let Some(et) = body
                        .get("engineType")
                        .or_else(|| body.get("kernelType"))
                        .and_then(Value::as_str)
                        .filter(|s| !s.trim().is_empty())
                    {
                        fp.insert("engineType".to_string(), json!(et));
                    }
                }
            }
            let cookies_val = input.get("cookies").cloned();
            match save_environment(app.clone(), input) {
                Ok(mut saved) => {
                    if let (Some(id), Some(c)) =
                        (saved.get("id").and_then(Value::as_str), cookies_val)
                    {
                        if let Ok(base) = app_data_dir(app) {
                            let raw = if let Some(s) = c.as_str() {
                                s.to_string()
                            } else {
                                c.to_string()
                            };
                            let _ = cookie_manager::import_cookies(&base.join("profiles").join(id), &raw);
                        }
                    }
                    redact_env_secrets(&mut saved);
                    ok_resp(saved)
                }
                Err(e) => err_resp(400, &e),
            }
        }

        ("POST", "/browser/update") | ("POST", "/browser/update/partial") => {
            let Some(id) = body.get("id").and_then(Value::as_str) else {
                return err_resp(400, "Missing required field: id");
            };
            if !is_safe_data_id(id) {
                return err_resp(400, "Invalid environment id");
            }
            let mut sanitized = body.clone();
            sanitize_api_env_payload(&mut sanitized);
            let cookies_val = sanitized.get("cookies").cloned();
            match save_environment(app.clone(), sanitized) {
                Ok(mut saved) => {
                    if let Some(c) = cookies_val {
                        if let Ok(base) = app_data_dir(app) {
                            let raw = if let Some(s) = c.as_str() {
                                s.to_string()
                            } else {
                                c.to_string()
                            };
                            let _ = cookie_manager::import_cookies(&base.join("profiles").join(id), &raw);
                        }
                    }
                    redact_env_secrets(&mut saved);
                    ok_resp(saved)
                }
                Err(e) => err_resp(400, &e),
            }
        }

        ("POST", "/browser/delete") => {
            let Some(id) = body.get("id").and_then(Value::as_str) else {
                return err_resp(400, "Missing required field: id");
            };
            let remove_profile = body
                .get("removeProfile")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let _ = close_environment_impl(id, &state);
            match batch_delete_environments(
                app.clone(),
                vec![id.to_string()],
                Some(remove_profile),
                state,
            ) {
                Ok(deleted) => ok_resp(json!({"deleted": deleted, "id": id})),
                Err(e) => err_resp(400, &e),
            }
        }

        ("POST", "/browser/open") => {
            let Some(id) = body.get("id").and_then(Value::as_str) else {
                return err_resp(400, "Missing required field: id");
            };
            if !is_safe_data_id(id) {
                return err_resp(400, "Invalid environment id");
            }

            // Enforce concurrency ceiling atomically (including in-flight launches) to prevent TOCTOU race
            let running_list = native_runtime::verified_records(&state).unwrap_or_default();
            let already_open = running_list.iter().any(|r| r.environment_id == id);
            let _slot_guard = if !already_open {
                let prev_pending = PENDING_LAUNCH_SLOTS.fetch_add(1, Ordering::SeqCst);
                if running_list.len() + prev_pending >= config.max_concurrent {
                    PENDING_LAUNCH_SLOTS.fetch_sub(1, Ordering::SeqCst);
                    return err_resp(
                        429,
                        &format!(
                            "CONCURRENCY_LIMIT_REACHED: 当前运行 {} + 启动中 {} 个窗口，已达最大并发上限 {}",
                            running_list.len(),
                            prev_pending,
                            config.max_concurrent
                        ),
                    );
                }
                Some(PendingSlotGuard)
            } else {
                None
            };

            // Support optional per-call proxy / fingerprint / cookies overrides before launch!
            if body.get("proxy").is_some() || body.get("fingerprint").is_some() {
                let mut patch = json!({"id": id});
                if let Some(p) = body.get("proxy") {
                    patch["proxy"] = p.clone();
                }
                if let Some(fp) = body.get("fingerprint") {
                    patch["fingerprint"] = fp.clone();
                }
                sanitize_api_env_payload(&mut patch);
                if let Err(e) = save_environment(app.clone(), patch) {
                    return err_resp(400, &format!("更新窗口动态配置失败: {e}"));
                }
            }
            if let Some(c) = body.get("cookies") {
                if let Ok(base) = app_data_dir(app) {
                    let raw = if let Some(s) = c.as_str() {
                        s.to_string()
                    } else {
                        c.to_string()
                    };
                    let _ = cookie_manager::import_cookies(&base.join("profiles").join(id), &raw);
                }
            }

            // Security default: expose CDP debug port only when caller explicitly requests enableCdp=true or playwright_cdp
            let page_control_mode = if body.get("enableCdp").and_then(Value::as_bool) == Some(true)
                || body.get("pageControlMode").and_then(Value::as_str) == Some("playwright_cdp")
            {
                "playwright_cdp"
            } else {
                "native"
            };
            let mut launch_opts = json!({
                "pageControlMode": page_control_mode,
                "restartIfRunning": body.get("restartIfRunning").and_then(Value::as_bool).unwrap_or(false)
            });
            if let Some(url) = body.get("startUrl").and_then(Value::as_str) {
                launch_opts["startUrl"] = json!(url);
            }

            match launch_environment_impl(app, id, &state, Some(&launch_opts)) {
                Ok(res) => {
                    let http = res
                        .get("cdpEndpoint")
                        .and_then(Value::as_str)
                        .map(|s| s.trim_start_matches("http://").to_string())
                        .unwrap_or_default();
                    let ws = res
                        .get("wsEndpoint")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    ok_resp(json!({
                        "id": id,
                        "pid": res["pid"],
                        "http": http,
                        "ws": ws,
                        "cdpEndpoint": res["cdpEndpoint"],
                        "executable": res["executable"],
                        "alreadyRunning": res["alreadyRunning"]
                    }))
                }
                Err(e) => err_resp(500, &e),
            }
        }

        ("POST", "/browser/close") => {
            let Some(id) = body.get("id").and_then(Value::as_str) else {
                return err_resp(400, "Missing required field: id");
            };
            match close_environment_impl(id, &state) {
                Ok(closed) => ok_resp(json!({"id": id, "closed": closed.is_some()})),
                Err(e) => err_resp(500, &e),
            }
        }

        ("POST", "/browser/close/all") => {
            let active = native_runtime::verified_records(&state).unwrap_or_default();
            let mut closed_count = 0usize;
            for rec in active {
                if close_environment_impl(&rec.environment_id, &state).is_ok() {
                    closed_count += 1;
                }
            }
            ok_resp(json!({"closedCount": closed_count}))
        }

        ("POST", "/browser/pids/alive") => {
            let ids: Vec<String> = body
                .get("ids")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(ToOwned::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            let active = native_runtime::verified_records(&state).unwrap_or_default();
            let mut map = serde_json::Map::new();
            for rec in active {
                if ids.is_empty() || ids.iter().any(|target| target == &rec.environment_id) {
                    map.insert(rec.environment_id, json!(rec.pid));
                }
            }
            ok_resp(Value::Object(map))
        }

        ("GET", "/helper/translate-config") => {
            let store = read_store(app).unwrap_or_else(|_| crate::default_store());
            let fallback = crate::default_settings();
            let settings = store.get("settings").unwrap_or(&fallback);
            let cfg = crate::translator::TranslateSettings::from_settings(settings);
            ok_resp(cfg.to_public_json())
        }

        ("POST", "/helper/translate") => {
            let texts: Vec<String> = body
                .get("texts")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(ToOwned::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            if texts.is_empty() {
                return ok_resp(json!({ "translations": [], "engine": "none" }));
            }
            let store = read_store(app).unwrap_or_else(|_| crate::default_store());
            let fallback = crate::default_settings();
            let settings = store.get("settings").unwrap_or(&fallback);
            let mut cfg = crate::translator::TranslateSettings::from_settings(settings);
            if let Some(tl) = body
                .get("targetLang")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                cfg.target_lang = crate::translator::normalize_lang(tl);
            }
            if let Some(eng) = body
                .get("engine")
                .and_then(Value::as_str)
                .filter(|s| matches!(s.trim(), "google" | "bing" | "custom"))
            {
                cfg.engine = eng.trim().to_string();
            }
            match crate::translator::translate_batch_with_settings(app, &texts, &cfg) {
                Ok((translations, used_engine)) => ok_resp(json!({
                    "translations": translations,
                    "engine": used_engine,
                    "targetLang": cfg.target_lang
                })),
                Err(e) => {
                    crate::append_diagnostic_log(
                        app,
                        "warn",
                        "translate",
                        &format!("Helper translate failed (engine={}, count={}): {}", cfg.engine, texts.len(), e),
                    );
                    err_resp(502, &e)
                }
            }
        }

        ("POST", "/helper/autofill-credentials") => {
            let Some(env_id) = body.get("envId").and_then(Value::as_str) else {
                return err_resp(400, "Missing envId");
            };
            if !is_safe_data_id(env_id) {
                return err_resp(400, "Invalid envId");
            }
            let page_url = body.get("url").and_then(Value::as_str).unwrap_or("");
            let Ok(store) = read_store(app) else {
                return err_resp(500, "Failed to read store");
            };
            let Some(env) = store
                .get("environments")
                .and_then(Value::as_array)
                .and_then(|arr| arr.iter().find(|e| e.get("id").and_then(Value::as_str) == Some(env_id)))
            else {
                return err_resp(404, "Environment not found");
            };
            let enabled = env
                .get("fingerprint")
                .and_then(|f| f.get("enableAutoFill"))
                .and_then(Value::as_bool)
                .unwrap_or(true);
            if !enabled {
                return err_resp(403, "Autofill disabled for environment");
            }
            let bound_host = crate::workspace_tools::extract_host_from_url(
                env.get("platform").and_then(Value::as_str).unwrap_or(""),
            );
            if bound_host.is_empty() || !exact_https_host_matches(page_url, &bound_host) {
                return err_resp(403, "Autofill requires exact HTTPS match for bound platform host");
            }
            ok_resp(json!({
                "username": env.get("accountUsername").and_then(Value::as_str).unwrap_or("").trim(),
                "password": env.get("accountPassword").and_then(Value::as_str).unwrap_or("")
            }))
        }

        ("POST", "/browser/bounds") => {
            let Some(id) = body.get("id").and_then(Value::as_str) else {
                return err_resp(400, "Missing required field: id");
            };
            if !is_safe_data_id(id) {
                return err_resp(400, "Invalid environment id");
            }
            let width = body.get("width").and_then(Value::as_i64).unwrap_or(0);
            let height = body.get("height").and_then(Value::as_i64).unwrap_or(0);
            let left = body.get("left").and_then(Value::as_i64).unwrap_or(0);
            let top = body.get("top").and_then(Value::as_i64).unwrap_or(0);
            if width < 320 || height < 240 || width > 3840 || height > 2160 {
                return err_resp(400, "Invalid window bounds");
            }
            let _guard = match crate::STORE_MUTATION.lock() {
                Ok(g) => g,
                Err(_) => return err_resp(500, "STORE_LOCK_POISONED"),
            };
            if let Ok(mut store) = read_store(app) {
                if let Some(envs) = store.get_mut("environments").and_then(Value::as_array_mut) {
                    if let Some(env) = envs.iter_mut().find(|e| e.get("id").and_then(Value::as_str) == Some(id)) {
                        if let Some(fp) = env.get_mut("fingerprint").and_then(Value::as_object_mut) {
                            fp.insert(
                                "lastWindowBounds".to_string(),
                                json!({ "left": left, "top": top, "width": width, "height": height }),
                            );
                        }
                        let _ = write_store(app, &store);
                        return ok_resp(json!({ "saved": true }));
                    }
                }
            }
            err_resp(404, "Environment not found")
        }

        ("POST", "/windowbounds") => {
            let active = native_runtime::verified_records(&state).unwrap_or_default();
            let pids: Vec<u32> = active.iter().map(|r| r.pid).collect();
            if pids.is_empty() {
                return ok_resp(json!({"arranged": 0}));
            }
            let cols = body.get("col").and_then(Value::as_u64).unwrap_or(0) as u32;
            let width = body.get("width").and_then(Value::as_u64).unwrap_or(0) as u32;
            let height = body.get("height").and_then(Value::as_u64).unwrap_or(0) as u32;
            match arrange_windows_grid(&pids, cols, width, height) {
                Ok(n) => ok_resp(json!({"arranged": n})),
                Err(e) => err_resp(500, &e),
            }
        }

        _ => err_resp(404, &format!("Unknown endpoint: {method} {path}")),
    }
}

/// Arrange browser windows on Windows in a clean grid using native Win32 User32 FFI
/// (zero PowerShell / C# Add-Type spawn -> instant <5ms tiling and zero AV/SmartScreen false positives).
pub(crate) fn arrange_windows_grid(pids: &[u32], cols: u32, _custom_w: u32, _custom_h: u32) -> Result<usize, String> {
    sys_metrics::arrange_windows_native(pids, if cols > 0 { Some(cols) } else { None })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_api_header_parser_blocks_smuggling_and_duplicates() {
        let valid = b"POST /browser/list?foo=1 HTTP/1.1\r\nHost: 127.0.0.1:54345\r\nContent-Length: 2\r\n\r\n";
        let (m, p, h) = parse_open_api_headers(valid).unwrap();
        assert_eq!(m, "POST");
        assert_eq!(p, "/browser/list");
        assert_eq!(h.get("content-length").map(String::as_str), Some("2"));

        let dup_host = b"POST /browser/list HTTP/1.1\r\nHost: 127.0.0.1:54345\r\nHost: evil.com\r\n\r\n";
        assert!(parse_open_api_headers(dup_host).is_err());

        let te = b"POST /browser/list HTTP/1.1\r\nHost: 127.0.0.1:54345\r\nTransfer-Encoding: chunked\r\n\r\n";
        assert!(parse_open_api_headers(te).is_err());

        let bad_cl = b"POST /browser/list HTTP/1.1\r\nHost: 127.0.0.1:54345\r\nContent-Length: 12abc\r\n\r\n";
        assert!(parse_open_api_headers(bad_cl).is_err());
    }

    #[test]
    fn sanitize_api_env_payload_strips_privileged_fields() {
        let mut payload = json!({
            "name": "SafeProfile",
            "extensionMode": "custom",
            "enabledExtensions": ["\\\\attacker\\share\\ext"],
            "browserExecutable": "C:\\evil.exe",
            "fingerprint": {
                "timezone": "America/New_York",
                "customLaunchArgs": "--remote-allow-origins=* --ignore-certificate-errors",
                "extensionMode": "custom",
                "enabledExtensions": ["C:\\bad"]
            }
        });
        sanitize_api_env_payload(&mut payload);
        assert_eq!(payload["name"], "SafeProfile");
        assert!(payload.get("extensionMode").is_none());
        assert!(payload.get("enabledExtensions").is_none());
        assert!(payload.get("browserExecutable").is_none());
        assert_eq!(payload["fingerprint"]["timezone"], "America/New_York");
        assert!(payload["fingerprint"].get("customLaunchArgs").is_none());
        assert!(payload["fingerprint"].get("extensionMode").is_none());
        assert!(payload["fingerprint"].get("enabledExtensions").is_none());
    }

    #[test]
    fn autofill_host_match_requires_https_and_exact_host() {
        assert!(exact_https_host_matches("https://amazon.com/ap/signin", "amazon.com"));
        assert!(exact_https_host_matches("https://www.amazon.com/login", "amazon.com"));
        assert!(exact_https_host_matches("https://amazon.com/login", "www.amazon.com"));
        // Reject plaintext HTTP and subdomain wildcards
        assert!(!exact_https_host_matches("http://amazon.com/ap/signin", "amazon.com"));
        assert!(!exact_https_host_matches("https://evil.amazon.com/login", "amazon.com"));
        assert!(!exact_https_host_matches("https://amazon.com.evil.example/", "amazon.com"));
    }

    #[test]
    fn open_api_defaults_to_auth_required_and_redacts_secrets() {
        let st = current_status(&json!({}));
        assert!(st.require_auth);
        let mut env = json!({
            "name": "A",
            "accountPassword": "p1",
            "twoFaSecret": "JBSWY3DPEHPK3PXP",
            "proxy": { "password": "px1" }
        });
        redact_env_secrets(&mut env);
        assert_eq!(env["accountPassword"], "***");
        assert_eq!(env["twoFaSecret"], "***");
        assert_eq!(env["proxy"]["password"], "***");
    }
}
