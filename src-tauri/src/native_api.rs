//! Opt-in, authenticated loopback adapter over JiePower's native commands.
use super::*;
use std::net::TcpListener;
use std::sync::Arc;
use std::time::{Duration as StdDuration, Instant};

const MAX_HEADER: usize = 16 * 1024;
const MAX_BODY: usize = 64 * 1024;

fn json_response(status: u16, body: Value) -> Vec<u8> {
    let data = serde_json::to_vec(&body).expect("JSON value");
    let reason = match status {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        413 => "Payload Too Large",
        _ => "Internal Server Error",
    };
    let header = format!("HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", data.len());
    [header.as_bytes(), &data].concat()
}

fn error_response(status: u16, error: &str) -> Vec<u8> {
    json_response(status, json!({"ok":false,"error":error}))
}

struct Request {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    length: usize,
}

fn parse_headers(bytes: &[u8]) -> Result<Request, String> {
    let raw = std::str::from_utf8(bytes).map_err(|_| "NATIVE_API_BAD_HEADERS")?;
    let mut lines = raw.split("\r\n");
    let parts: Vec<_> = lines.next().unwrap_or("").split_whitespace().collect();
    if parts.len() != 3 || parts[2] != "HTTP/1.1" || !parts[1].starts_with('/') {
        return Err("NATIVE_API_BAD_REQUEST".into());
    }
    let mut headers = HashMap::new();
    for line in lines.filter(|s| !s.is_empty()) {
        let (name, value) = line.split_once(':').ok_or("NATIVE_API_BAD_HEADERS")?;
        let name = name.to_ascii_lowercase();
        if name.is_empty()
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || headers.insert(name, value.trim().to_string()).is_some()
        {
            return Err("NATIVE_API_BAD_HEADERS".into());
        }
    }
    if headers.contains_key("transfer-encoding") {
        return Err("NATIVE_API_TRANSFER_ENCODING_UNSUPPORTED".into());
    }
    let length = match headers.get("content-length") {
        Some(value) if value.bytes().all(|b| b.is_ascii_digit()) => {
            value.parse().map_err(|_| "NATIVE_API_BAD_LENGTH")?
        }
        Some(_) => return Err("NATIVE_API_BAD_LENGTH".into()),
        None => 0,
    };
    if length > MAX_BODY {
        return Err("NATIVE_API_BODY_TOO_LARGE".into());
    }
    Ok(Request {
        method: parts[0].into(),
        path: parts[1].into(),
        headers,
        length,
    })
}

fn authenticated(request: &Request, token: &str, port: u16) -> bool {
    if request.headers.contains_key("origin") {
        return false;
    }
    if request.headers.get("host") != Some(&format!("127.0.0.1:{port}")) {
        return false;
    }
    let expected = format!("Bearer {token}");
    let actual = request
        .headers
        .get("authorization")
        .map(String::as_bytes)
        .unwrap_or_default();
    actual.len() == expected.len()
        && actual
            .iter()
            .zip(expected.as_bytes())
            .fold(0u8, |diff, (a, b)| diff | (a ^ b))
            == 0
}

fn validate_input(input: &Value) -> Result<(), String> {
    let object = input.as_object().ok_or("NATIVE_API_OBJECT_REQUIRED")?;
    const ALLOWED: &[&str] = &[
        "name",
        "group",
        "tags",
        "notes",
        "homepage",
        "proxy",
        "fingerprint",
    ];
    if object.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
        return Err("NATIVE_API_CREATE_FIELD_INVALID".into());
    }
    for key in ["name", "group", "notes", "homepage"] {
        if object.get(key).is_some_and(|v| !v.is_string()) {
            return Err("NATIVE_API_CREATE_FIELD_INVALID".into());
        }
    }
    if input
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .is_empty()
    {
        return Err("NATIVE_API_NAME_REQUIRED".into());
    }
    if let Some(url) = input.get("homepage").and_then(Value::as_str) {
        validate_url(url)?;
    }
    if input.get("tags").is_some_and(|v| {
        v.as_array()
            .is_none_or(|a| a.iter().any(|v| !v.is_string()))
    }) {
        return Err("NATIVE_API_CREATE_FIELD_INVALID".into());
    }
    for key in ["proxy", "fingerprint"] {
        if input.get(key).is_some_and(|v| !v.is_object()) {
            return Err("NATIVE_API_CREATE_FIELD_INVALID".into());
        }
    }
    if let Some(fp) = input.get("fingerprint").and_then(Value::as_object) {
        for forbidden in [
            "extensionMode",
            "enabledExtensions",
            "customLaunchArgs",
            "browserExecutable",
            "extensionPaths",
            "extensionItems",
        ] {
            if fp.contains_key(forbidden) {
                return Err("NATIVE_API_CREATE_FIELD_INVALID".into());
            }
        }
    }
    if let Some(proxy) = input.get("proxy") {
        if proxy.get("enabled").is_some_and(|v| !v.is_boolean()) {
            return Err("NATIVE_API_PROXY_INVALID".into());
        }
        if proxy.get("enabled").and_then(Value::as_bool) == Some(true) {
            if !matches!(
                proxy.get("type").and_then(Value::as_str),
                Some("http" | "socks5")
            ) || proxy
                .get("host")
                .and_then(Value::as_str)
                .is_none_or(|s| s.is_empty() || s.chars().any(char::is_whitespace))
                || proxy
                    .get("port")
                    .and_then(Value::as_u64)
                    .is_none_or(|p| p == 0 || p > 65535)
            {
                return Err("NATIVE_API_PROXY_INVALID".into());
            }
        }
    }
    Ok(())
}

fn validate_url(url: &str) -> Result<(), String> {
    let url = tauri::Url::parse(url).map_err(|_| "NATIVE_API_URL_INVALID")?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err("NATIVE_API_URL_INVALID".into());
    }
    Ok(())
}

fn canonical_json_hash(val: &Value) -> String {
    fn canonicalize(v: &Value) -> Value {
        match v {
            Value::Object(map) => {
                let mut keys: Vec<&String> = map.keys().collect();
                keys.sort();
                let mut sorted = serde_json::Map::new();
                for k in keys {
                    sorted.insert(k.clone(), canonicalize(&map[k]));
                }
                Value::Object(sorted)
            }
            Value::Array(arr) => Value::Array(arr.iter().map(canonicalize).collect()),
            other => other.clone(),
        }
    }
    let bytes = serde_json::to_vec(&canonicalize(val)).unwrap_or_default();
    crate::vault_crypto::sha256_hex(&bytes)
}

fn redact_native_env(env: &mut Value) {
    if let Some(proxy) = env.get_mut("proxy").and_then(Value::as_object_mut) {
        if proxy
            .get("password")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty())
        {
            proxy.insert("password".to_string(), json!("***"));
        }
    }
}

// Key and environment are committed in the SAME native-store write. No
// secondary cache with a crash gap, and no mutation of an existing profile.
fn create_in_store(store: &mut Value, key: &str, input: &Value) -> Result<(Value, bool), String> {
    if key.is_empty()
        || key.len() > 128
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_:".contains(&b))
    {
        return Err("NATIVE_API_IDEMPOTENCY_KEY_REQUIRED".into());
    }
    validate_input(input)?;
    let input_hash = canonical_json_hash(input);
    if let Some(previous) = store.get("nativeApiRequests").and_then(|v| v.get(key)) {
        let matches_prev = previous
            .get("inputHash")
            .and_then(Value::as_str)
            .is_some_and(|h| h == input_hash)
            || previous.get("input") == Some(input);
        if !matches_prev {
            return Err("NATIVE_API_IDEMPOTENCY_CONFLICT".into());
        }
        let id = previous
            .get("environmentId")
            .and_then(Value::as_str)
            .ok_or("NATIVE_API_STORE_INVALID")?;
        let existing = store
            .get("environments")
            .and_then(Value::as_array)
            .and_then(|a| {
                a.iter()
                    .find(|v| v.get("id").and_then(Value::as_str) == Some(id))
            })
            .ok_or("NATIVE_API_ENVIRONMENT_REMOVED")?;
        return Ok((existing.clone(), true));
    }
    enforce_environment_limit(store)?;
    let environment = ensure_environment_defaults(input);
    if store.get("nativeApiRequests").is_none() {
        store["nativeApiRequests"] = json!({});
    }
    if !store["nativeApiRequests"].is_object() {
        return Err("NATIVE_API_STORE_INVALID".into());
    }
    store
        .get_mut("environments")
        .and_then(Value::as_array_mut)
        .ok_or("NATIVE_API_STORE_INVALID")?
        .push(environment.clone());
    // Persist only SHA-256 hash of input (never plaintext proxy passwords)
    store["nativeApiRequests"][key] =
        json!({"inputHash": input_hash, "environmentId": environment["id"]});
    Ok((environment, false))
}

fn create(app: &AppHandle, key: &str, input: &Value) -> Result<Value, String> {
    let _lock = STORE_MUTATION.lock().map_err(|_| "STORE_LOCK_POISONED")?;
    let mut store = read_store(app)?;
    let (mut environment, replay) = create_in_store(&mut store, key, input)?;
    if !replay {
        write_store(app, &store)?;
    }
    redact_native_env(&mut environment);
    Ok(json!({"ok":true,"environment":environment,"idempotentReplay":replay}))
}

fn observe_runtime(
    app: &AppHandle,
    id: &str,
    state: State<'_, RuntimeState>,
) -> Result<Value, String> {
    if let Some(record) = list_runtime_statuses(state)?
        .into_iter()
        .find(|r| r.environment_id == id)
    {
        let mut value = serde_json::to_value(record).map_err(|e| e.to_string())?;
        value["trackingState"] = json!("tracked");
        return Ok(value);
    }
    let store = read_store(app)?;
    let fallback = default_settings();
    let executable = browser_executable(store.get("settings").unwrap_or(&fallback))
        .ok_or("NATIVE_BROWSER_NOT_FOUND")?;
    let profile = app_data_dir(app)?.join("profiles").join(id);
    if let Some(root) = native_runtime::root_for_profile(&profile, &executable)? {
        // A surviving profile process is visible but is not silently adopted.
        return Ok(
            json!({"environmentId":id,"pid":root.pid,"running":true,"trackingState":"review_required"}),
        );
    }
    Ok(json!({"environmentId":id,"pid":null,"running":false,"trackingState":"stopped"}))
}

fn dispatch(app: &AppHandle, request: &Request, body: &[u8]) -> Result<Value, String> {
    let input: Value = if body.is_empty() {
        json!({})
    } else {
        serde_json::from_slice(body).map_err(|_| "NATIVE_API_INVALID_JSON")?
    };
    if !input.is_object() {
        return Err("NATIVE_API_OBJECT_REQUIRED".into());
    }
    let state = app.state::<RuntimeState>();
    match (request.method.as_str(), request.path.as_str()) {
        ("GET", "/api/health") => {
            return Ok(
                json!({"ok":true,"apiVersion":1,"bridgeVersion":5,"runtimeEngine":"JIEPOWER_NATIVE","runtimeEngineNative":true,"pid":std::process::id(),"capabilities":["create-idempotent-v1","preflight","launch","runtime","close","playwright-cdp-v1"],"automaticRegistrationReady":false}),
            )
        }
        ("GET", "/api/environments") => {
            let mut environments = list_environments(app.clone())?;
            let records = list_runtime_statuses(state)?;
            if let Some(items) = environments.as_array_mut() {
                for item in items {
                    let runtime = records
                        .iter()
                        .find(|r| item["id"].as_str() == Some(r.environment_id.as_str()));
                    // Return minimal metadata, never notes or proxy credentials.
                    *item = json!({"id":item["id"],"name":item["name"],"group":item["group"],"createdAt":item["createdAt"],"running":runtime.map(|_|true),"trackingState":if runtime.is_some(){"tracked"}else{"not_tracked"},"pid":runtime.map(|r|r.pid),"proxyEnabled":item["proxy"]["enabled"]});
                }
            }
            return Ok(json!({"ok":true,"environments":environments}));
        }
        ("POST", "/api/environments") => {
            return create(
                app,
                request
                    .headers
                    .get("idempotency-key")
                    .map(String::as_str)
                    .unwrap_or(""),
                &input,
            )
        }
        ("GET", "/api/runtime") => {
            return Ok(json!({"ok":true,"runtime":list_runtime_statuses(state)?}))
        }
        _ => {}
    }
    let parts: Vec<_> = request.path.split('/').collect();
    if parts.len() != 5 || parts[0] != "" || parts[1] != "api" || parts[2] != "environments" {
        return Err("NATIVE_API_ROUTE_NOT_FOUND".into());
    }
    let id = parts[3];
    if !is_safe_data_id(id) {
        return Err("ENVIRONMENT_ID_INVALID".into());
    }
    if !list_environments(app.clone())?
        .as_array()
        .is_some_and(|a| a.iter().any(|v| v["id"].as_str() == Some(id)))
    {
        return Err("NATIVE_API_ENVIRONMENT_NOT_FOUND".into());
    }
    match (request.method.as_str(), parts[4]) {
        ("POST", "preflight") => {
            Ok(json!({"ok":true,"preflight":preflight_environment(app.clone(),id.into(),state)?}))
        }
        ("GET", "runtime") => Ok(json!({"ok":true,"runtime":observe_runtime(app,id,state)?})),
        ("POST", "close") => {
            if observe_runtime(app, id, state.clone())?["trackingState"] == "review_required" {
                return Err("NATIVE_RUNTIME_REVIEW_REQUIRED".into());
            }
            Ok(json!({"ok":true,"closed":close_environment_impl(id,&state)?}))
        }
        ("POST", "launch") => {
            if let Some(url) = input.get("startUrl") {
                validate_url(url.as_str().ok_or("NATIVE_API_URL_INVALID")?)?;
            }
            let page_control_mode = input
                .get("pageControlMode")
                .and_then(Value::as_str)
                .unwrap_or("native");
            if !matches!(page_control_mode, "native" | "playwright_cdp") {
                return Err("NATIVE_API_PAGE_CONTROL_MODE_INVALID".into());
            }
            let debugging = input.get("enableDebugging").and_then(Value::as_bool) == Some(true);
            let executable_override = input
                .get("browserExecutable")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty());
            if executable_override || (page_control_mode == "native" && debugging) ||
                (page_control_mode == "playwright_cdp" && !debugging)
            {
                return Err("NATIVE_API_LAUNCH_OPTION_UNSUPPORTED".into());
            }
            let preflight = preflight_environment(app.clone(), id.into(), state.clone())?;
            if preflight["canLaunch"] != true {
                return Err("NATIVE_API_PREFLIGHT_FAILED".into());
            }
            Ok(json!({"ok":true,"runtime":launch_environment_impl(app,id,&state,Some(&input))?}))
        }
        _ => Err("NATIVE_API_ROUTE_NOT_FOUND".into()),
    }
}

fn serve(app: &AppHandle, stream: &mut TcpStream, token: &str, port: u16) -> Result<(), String> {
    stream
        .set_read_timeout(Some(StdDuration::from_secs(3)))
        .map_err(|e| e.to_string())?;
    stream
        .set_write_timeout(Some(StdDuration::from_secs(3)))
        .map_err(|e| e.to_string())?;
    let deadline = Instant::now() + StdDuration::from_secs(5);
    let mut headers = Vec::new();
    let mut byte = [0u8; 1];
    while !headers.ends_with(b"\r\n\r\n") {
        if headers.len() >= MAX_HEADER || Instant::now() >= deadline {
            return Err("NATIVE_API_HEADERS_LIMIT".into());
        }
        stream
            .read_exact(&mut byte)
            .map_err(|_| "NATIVE_API_INCOMPLETE_REQUEST")?;
        headers.push(byte[0]);
    }
    let request = parse_headers(&headers)?;
    if !authenticated(&request, token, port) {
        return stream
            .write_all(&error_response(401, "NATIVE_API_AUTH_REQUIRED"))
            .map_err(|e| e.to_string());
    }
    let mut body = vec![0u8; request.length];
    let mut offset = 0;
    while offset < body.len() {
        if Instant::now() >= deadline {
            return Err("NATIVE_API_BODY_TIMEOUT".into());
        }
        let n = stream
            .read(&mut body[offset..])
            .map_err(|_| "NATIVE_API_INCOMPLETE_BODY")?;
        if n == 0 {
            return Err("NATIVE_API_INCOMPLETE_BODY".into());
        }
        offset += n;
    }
    let response = match dispatch(app, &request, &body) {
        Ok(value) => json_response(200, value),
        Err(e) => {
            let status =
                if e.contains("CONFLICT") || e.contains("REMOVED") || e.contains("REVIEW_REQUIRED")
                {
                    409
                } else if e.contains("NOT_FOUND") {
                    404
                } else {
                    400
                };
            // Native IO errors may contain local paths; keep the wire error bounded.
            let code = if e.bytes().all(|b| b.is_ascii_uppercase() || b == b'_') {
                e.as_str()
            } else {
                "NATIVE_API_OPERATION_FAILED"
            };
            error_response(status, code)
        }
    };
    stream.write_all(&response).map_err(|e| e.to_string())
}

fn protect_descriptor(path: &Path) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        let who = Command::new(crate::win_system32_exe("whoami.exe"))
            .creation_flags(0x08000000)
            .output()
            .map_err(|_| "NATIVE_API_ACL_FAILED")?;
        if !who.status.success() {
            return Err("NATIVE_API_ACL_FAILED".into());
        }
        let user = String::from_utf8_lossy(&who.stdout).trim().to_string();
        let result = Command::new(crate::win_system32_exe("icacls.exe"))
            .arg(path)
            .args([
                "/inheritance:r",
                "/grant:r",
                &format!("{user}:(F)"),
                "*S-1-5-18:(F)",
            ])
            .creation_flags(0x08000000)
            .output()
            .map_err(|_| "NATIVE_API_ACL_FAILED")?;
        if !result.status.success() {
            return Err("NATIVE_API_ACL_FAILED".into());
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
    }
    Ok(())
}

pub(crate) fn start(app: AppHandle) -> Result<(), String> {
    let listener = TcpListener::bind(("127.0.0.1", 0)).map_err(|e| e.to_string())?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let token = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let directory = app_data_dir(&app)?.join("data");
    fs::create_dir_all(&directory).map_err(|e| e.to_string())?;
    let path = directory.join("native-api.json");
    let temp = directory.join(format!("native-api-{}.tmp", std::process::id()));
    // Set the ACL before any token bytes reach disk.
    fs::File::create(&temp).map_err(|e| e.to_string())?;
    protect_descriptor(&temp)?;
    fs::write(&temp,serde_json::to_vec(&json!({"apiVersion":1,"host":"127.0.0.1","port":port,"token":token,"pid":std::process::id(),"runtimeEngine":"JIEPOWER_NATIVE","runtimeEngineNative":true,"startedAt":now()})).map_err(|e|e.to_string())?).map_err(|e|e.to_string())?;
    fs::rename(&temp, &path).map_err(|e| e.to_string())?;
    // Bounded connection workers prevent a partial client from blocking all
    // traffic or creating unbounded threads. Each request has an absolute limit.
    let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    std::thread::spawn(move || {
        use std::sync::atomic::Ordering;
        for incoming in listener.incoming() {
            let Ok(mut stream) = incoming else { continue };
            if active.fetch_add(1, Ordering::SeqCst) >= 8 {
                active.fetch_sub(1, Ordering::SeqCst);
                continue;
            }
            let active = active.clone();
            let app = app.clone();
            let token = token.clone();
            std::thread::spawn(move || {
                struct ActiveGuard(Arc<std::sync::atomic::AtomicUsize>);
                impl Drop for ActiveGuard {
                    fn drop(&mut self) {
                        self.0.fetch_sub(1, Ordering::SeqCst);
                    }
                }
                let _guard = ActiveGuard(active);
                if let Err(e) = serve(&app, &mut stream, &token, port) {
                    let _ = stream.write_all(&error_response(400, &e));
                }
            });
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn idempotency_survives_serialization_and_rejects_conflicts() {
        let mut store = default_store();
        let input = json!({"name":"fixture","homepage":"http://127.0.0.1/"});
        let (a, replay) = create_in_store(&mut store, "task:1", &input).unwrap();
        assert!(!replay);
        let mut restored: Value =
            serde_json::from_slice(&serde_json::to_vec(&store).unwrap()).unwrap();
        let (b, replay) = create_in_store(&mut restored, "task:1", &input).unwrap();
        assert!(replay);
        assert_eq!(a["id"], b["id"]);
        assert_eq!(restored["environments"].as_array().unwrap().len(), 1);
        assert_eq!(
            create_in_store(&mut restored, "task:1", &json!({"name":"changed"})).unwrap_err(),
            "NATIVE_API_IDEMPOTENCY_CONFLICT"
        );
        restored["environments"] = json!([]);
        assert_eq!(
            create_in_store(&mut restored, "task:1", &input).unwrap_err(),
            "NATIVE_API_ENVIRONMENT_REMOVED"
        );
    }
    #[test]
    fn create_rejects_caller_ids_and_missing_keys() {
        for input in [
            json!({"name":"f","id":"../"}),
            json!({"name":"f","homepage":"file:///x"}),
            json!([]),
        ] {
            assert!(create_in_store(&mut default_store(), "task", &input).is_err());
        }
        assert!(create_in_store(&mut default_store(), "", &json!({"name":"f"})).is_err());
    }
    #[test]
    fn parser_rejects_ambiguous_lengths_and_large_requests() {
        for extra in [
            "Content-Length: 2\r\nContent-Length: 2\r\n",
            "Transfer-Encoding: chunked\r\n",
            "Content-Length: -1\r\n",
            "Content-Length: 9999999\r\n",
        ] {
            assert!(parse_headers(
                format!("POST /api/environments HTTP/1.1\r\n{extra}\r\n").as_bytes()
            )
            .is_err());
        }
    }
    #[test]
    fn authentication_checks_host_origin_and_scheme() {
        let mut r=parse_headers(b"GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:42\r\nAuthorization: Bearer token\r\n\r\n").unwrap();
        assert!(authenticated(&r, "token", 42));
        assert!(!authenticated(&r, "wrong", 42));
        r.headers.insert("origin".into(), "null".into());
        assert!(!authenticated(&r, "token", 42));
        r.headers.remove("origin");
        r.headers
            .insert("host".into(), "external.example:42".into());
        assert!(!authenticated(&r, "token", 42));
    }
    #[test]
    fn ids_are_single_bounded_components() {
        for id in [".", "..", "../x", "x/y", "x\\y", ""] {
            assert!(!is_safe_data_id(id));
        }
        assert!(!is_safe_data_id(&"x".repeat(129)));
        assert!(is_safe_data_id("env_abc-1"));
    }
}
