//! Multi-engine global page translation backend for JiePower Browser.
//!
//! Supports:
//! - `google`: Free Google Translate endpoint with intelligent batching and Bing fallback.
//! - `bing`: Microsoft Edge Translator API (native JSON array batching, direct-friendly in CN) with Google fallback.
//! - `custom`: User-configured OpenAI-compatible Chat Completions API (key protected via Windows DPAPI).
//!
//! Includes a bounded in-memory translation cache so repeated UI labels across concurrent
//! browser environments resolve in <1ms without redundant network requests.

use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use tauri::AppHandle;

const CACHE_MAX_ENTRIES: usize = 4096;
const MAX_BATCH_ITEMS: usize = 80;
const MAX_ITEM_CHARS: usize = 2000;

struct BingWebCreds {
    ig: String,
    key: String,
    token: String,
    cookie: String,
    fetched_at: Instant,
}

struct CacheState {
    entries: HashMap<(String, String, String), String>,
    bing_creds: Option<BingWebCreds>,
    google_cooldown_until: Option<Instant>,
}

fn cache() -> &'static Mutex<CacheState> {
    static CACHE: OnceLock<Mutex<CacheState>> = OnceLock::new();
    CACHE.get_or_init(|| {
        Mutex::new(CacheState {
            entries: HashMap::new(),
            bing_creds: None,
            google_cooldown_until: None,
        })
    })
}

#[derive(Clone, Debug)]
pub struct TranslateSettings {
    pub enabled: bool,
    pub auto_translate: bool,
    pub target_lang: String,
    pub mode: String,
    pub engine: String,
    pub show_floating: bool,
    pub custom_url: String,
    pub custom_key: String,
    pub custom_model: String,
}

impl TranslateSettings {
    pub fn from_settings(settings: &Value) -> Self {
        let enabled = settings
            .get("pageTranslateEnabled")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let auto_translate = settings
            .get("pageTranslateAuto")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let target_lang = normalize_lang(
            settings
                .get("pageTranslateTargetLang")
                .and_then(Value::as_str)
                .unwrap_or("zh-CN"),
        );
        let mode = match settings
            .get("pageTranslateMode")
            .and_then(Value::as_str)
            .unwrap_or("replace")
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "bilingual" => "bilingual".to_string(),
            _ => "replace".to_string(),
        };
        let engine = match settings
            .get("pageTranslateEngine")
            .and_then(Value::as_str)
            .unwrap_or("bing")
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "google" => "google".to_string(),
            "custom" => "custom".to_string(),
            _ => "bing".to_string(),
        };
        let show_floating = settings
            .get("pageTranslateShowFloating")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let custom_url = settings
            .get("pageTranslateCustomUrl")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let custom_key = settings
            .get("pageTranslateCustomKey")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let custom_model = settings
            .get("pageTranslateCustomModel")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("gpt-4o-mini")
            .to_string();
        Self {
            enabled,
            auto_translate,
            target_lang,
            mode,
            engine,
            show_floating,
            custom_url,
            custom_key,
            custom_model,
        }
    }

    /// Public non-sensitive JSON payload safe to send to browser extensions.
    pub fn to_public_json(&self) -> Value {
        json!({
            "enabled": self.enabled,
            "autoTranslate": self.auto_translate,
            "targetLang": self.target_lang,
            "mode": self.mode,
            "engine": self.engine,
            "showFloating": self.show_floating
        })
    }
}

pub fn normalize_lang(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "zh-CN".to_string();
    }
    match trimmed.to_ascii_lowercase().as_str() {
        "zh" | "zh-cn" | "zh-hans" | "zh_cn" => "zh-CN".to_string(),
        "zh-tw" | "zh-hant" | "zh-hk" | "zh_tw" => "zh-TW".to_string(),
        "en" | "en-us" | "en-gb" => "en".to_string(),
        "ja" | "ja-jp" => "ja".to_string(),
        "ko" | "ko-kr" => "ko".to_string(),
        "de" | "de-de" => "de".to_string(),
        "fr" | "fr-fr" => "fr".to_string(),
        "es" | "es-es" => "es".to_string(),
        "ru" | "ru-ru" => "ru".to_string(),
        "pt" | "pt-br" | "pt-pt" => "pt".to_string(),
        "vi" | "vi-vn" => "vi".to_string(),
        "th" | "th-th" => "th".to_string(),
        _ => trimmed.chars().take(16).collect(),
    }
}

fn bing_lang_code(lang: &str) -> &str {
    match lang {
        "zh-CN" => "zh-Hans",
        "zh-TW" => "zh-Hant",
        other => other,
    }
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 2);
    for b in input.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                out.push_str(&format!("%{:02X}", b));
            }
        }
    }
    out
}

fn build_proxy_candidates(app: &AppHandle) -> Vec<Option<ureq::Proxy>> {
    let mut list: Vec<Option<ureq::Proxy>> = Vec::new();
    // If user explicitly configured a Default Proxy Entry (e.g. local Clash), try it first
    if let Some(ep) = crate::entry_proxy_from_app(app) {
        let val = json!({
            "enabled": true,
            "type": ep.kind,
            "host": ep.host,
            "port": ep.port,
            "username": ep.username,
            "password": ep.password
        });
        if let Ok(Some(p)) = crate::ureq_proxy(Some(&val)) {
            list.push(Some(p));
        }
    }
    // Direct connection
    list.push(None);
    // Auto-detected local proxy fallback if no explicit entry was configured
    if list.len() == 1 {
        if let Some(local) = crate::detect_proxy_impl() {
            if let Ok(Some(p)) = crate::ureq_proxy(Some(&local)) {
                list.push(Some(p));
            }
        }
    }
    list
}

fn build_agent(proxy: Option<ureq::Proxy>, timeout_secs: u64) -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(timeout_secs)))
        .http_status_as_error(false)
        .proxy(proxy)
        .build()
        .into()
}

/// Parse Google `translate_a/single` JSON payload (`[[["translated","orig",...],...],...]`).
pub fn parse_google_response(body: &str) -> Result<String, String> {
    let parsed: Value =
        serde_json::from_str(body).map_err(|e| format!("Google 响应 JSON 无效: {e}"))?;
    let sentences = parsed
        .as_array()
        .and_then(|root| root.first())
        .and_then(Value::as_array)
        .ok_or("Google 响应缺少译文数组")?;
    let mut joined = String::new();
    for seg in sentences {
        if let Some(piece) = seg.as_array().and_then(|a| a.first()).and_then(Value::as_str) {
            joined.push_str(piece);
        }
    }
    Ok(joined)
}

fn google_translate_single(
    text: &str,
    target_lang: &str,
    proxies: &[Option<ureq::Proxy>],
) -> Result<String, String> {
    if let Ok(guard) = cache().lock() {
        if let Some(until) = guard.google_cooldown_until {
            if Instant::now() < until {
                return Err("Google 频率受限冷却中，自动切换备用引擎".into());
            }
        }
    }
    let url = format!(
        "https://translate.googleapis.com/translate_a/single?client=gtx&sl=auto&tl={}&dt=t",
        percent_encode(target_lang)
    );
    let form_body = format!("q={}", percent_encode(text));
    let mut last_err = String::new();
    for proxy in proxies {
        let agent = build_agent(proxy.clone(), 6);
        match agent
            .post(&url)
            .header("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8")
            .header(
                "User-Agent",
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
            )
            .send(form_body.as_str())
        {
            Ok(mut resp) => {
                let status = resp.status().as_u16();
                let body = resp.body_mut().read_to_string().unwrap_or_default();
                if (200..300).contains(&status) {
                    return parse_google_response(&body);
                }
                if status == 429 || status == 403 || body.contains("automated queries") {
                    if let Ok(mut guard) = cache().lock() {
                        guard.google_cooldown_until = Some(Instant::now() + Duration::from_secs(180));
                    }
                    return Err(format!("Google HTTP {status} (触发频率限制，已自动切换备用引擎)"));
                }
                last_err = format!("Google HTTP {status}");
            }
            Err(e) => {
                last_err = format!("Google 请求失败: {e}");
            }
        }
    }
    Err(if last_err.is_empty() {
        "Google 翻译请求失败".to_string()
    } else {
        last_err
    })
}

fn parallel_map_strings<F>(items: &[String], max_workers: usize, f: F) -> Result<Vec<String>, String>
where
    F: Fn(&str) -> Result<String, String> + Sync,
{
    if items.is_empty() {
        return Ok(Vec::new());
    }
    let workers = max_workers.clamp(1, items.len());
    let next_idx = std::sync::atomic::AtomicUsize::new(0);
    let results: Mutex<Vec<Option<Result<String, String>>>> = Mutex::new(vec![None; items.len()]);
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                let idx = next_idx.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if idx >= items.len() {
                    break;
                }
                let res = f(&items[idx]);
                if let Ok(mut guard) = results.lock() {
                    guard[idx] = Some(res);
                }
            });
        }
    });
    let mut out = Vec::with_capacity(items.len());
    let mut slots = results.into_inner().map_err(|_| "TRANSLATE_LOCK_POISONED")?;
    for slot in slots.drain(..) {
        match slot {
            Some(Ok(v)) => out.push(v),
            Some(Err(e)) => return Err(e),
            None => return Err("并发翻译任务未完成".into()),
        }
    }
    Ok(out)
}

fn google_translate_batch(
    texts: &[String],
    target_lang: &str,
    proxies: &[Option<ureq::Proxy>],
) -> Result<Vec<String>, String> {
    if texts.is_empty() {
        return Ok(Vec::new());
    }
    if texts.len() == 1 {
        return Ok(vec![google_translate_single(&texts[0], target_lang, proxies)?]);
    }
    // Chunk into <=3200 char joined payloads separated by a newline
    const SEP: &str = "\n";
    let mut results = vec![String::new(); texts.len()];
    let mut start = 0usize;
    while start < texts.len() {
        let mut end = start;
        let mut chunk_chars = 0usize;
        let mut has_newline = false;
        while end < texts.len() {
            let t = &texts[end];
            if t.contains('\n') || t.contains('\r') {
                if end == start {
                    has_newline = true;
                    end += 1;
                }
                break;
            }
            if end > start && (chunk_chars + t.len() + 1 > 3200 || end - start >= 16) {
                break;
            }
            chunk_chars += t.len() + 1;
            end += 1;
        }
        let slice = &texts[start..end];
        if slice.len() == 1 || has_newline {
            results[start] = google_translate_single(&slice[0], target_lang, proxies)?;
        } else {
            let joined = slice.join(SEP);
            let translated = google_translate_single(&joined, target_lang, proxies)?;
            let lines: Vec<&str> = translated.split('\n').collect();
            if lines.len() == slice.len() {
                for (i, line) in lines.into_iter().enumerate() {
                    results[start + i] = line.trim().to_string();
                }
            } else {
                // Line count drifted -> translate chunk items in parallel (fast, avoids MV3 timeout)
                let fallback = parallel_map_strings(slice, 6, |item| {
                    google_translate_single(item, target_lang, proxies)
                })?;
                for (i, v) in fallback.into_iter().enumerate() {
                    results[start + i] = v;
                }
            }
        }
        start = end;
    }
    Ok(results)
}

fn extract_bing_web_creds(html: &str) -> Option<(String, String, String)> {
    let ig_start = html.find("IG:\"")? + 4;
    let ig_end = html[ig_start..].find('"')?;
    let ig = html[ig_start..ig_start + ig_end].to_string();

    let marker = "params_AbusePreventionHelper";
    let m_idx = html.find(marker)?;
    let rest = &html[m_idx + marker.len()..];
    let lb = rest.find('[')?;
    let rb = rest[lb..].find(']')?;
    let inside = &rest[lb + 1..lb + rb];
    let mut parts = inside.splitn(3, ',');
    let key = parts.next()?.trim().trim_matches('"').to_string();
    let token = parts.next()?.trim().trim_matches('"').to_string();
    if ig.is_empty() || key.is_empty() || token.is_empty() {
        return None;
    }
    Some((ig, key, token))
}

fn fetch_bing_creds(proxies: &[Option<ureq::Proxy>]) -> Result<BingWebCreds, String> {
    if let Ok(guard) = cache().lock() {
        if let Some(ref creds) = guard.bing_creds {
            if creds.fetched_at.elapsed() < Duration::from_secs(540) {
                return Ok(BingWebCreds {
                    ig: creds.ig.clone(),
                    key: creds.key.clone(),
                    token: creds.token.clone(),
                    cookie: creds.cookie.clone(),
                    fetched_at: creds.fetched_at,
                });
            }
        }
    }
    let mut ordered: Vec<Option<ureq::Proxy>> = vec![None];
    for p in proxies {
        if p.is_some() {
            ordered.push(p.clone());
        }
    }
    let mut last_err = String::new();
    for proxy in ordered {
        let agent = build_agent(proxy, 8);
        match agent
            .get("https://www.bing.com/translator")
            .header(
                "User-Agent",
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
            )
            .call()
        {
            Ok(mut resp) => {
                let status = resp.status().as_u16();
                let cookies: Vec<String> = resp
                    .headers()
                    .get_all("set-cookie")
                    .iter()
                    .filter_map(|v| v.to_str().ok())
                    .filter_map(|s| s.split(';').next().map(|kv| kv.trim().to_string()))
                    .collect();
                let cookie_hdr = cookies.join("; ");
                let body = resp.body_mut().read_to_string().unwrap_or_default();
                if (200..300).contains(&status) {
                    if let Some((ig, key, token)) = extract_bing_web_creds(&body) {
                        let creds = BingWebCreds {
                            ig: ig.clone(),
                            key: key.clone(),
                            token: token.clone(),
                            cookie: cookie_hdr.clone(),
                            fetched_at: Instant::now(),
                        };
                        if let Ok(mut guard) = cache().lock() {
                            guard.bing_creds = Some(BingWebCreds {
                                ig,
                                key,
                                token,
                                cookie: cookie_hdr,
                                fetched_at: creds.fetched_at,
                            });
                        }
                        return Ok(creds);
                    }
                    last_err = "Bing 翻译凭证解析失败".to_string();
                } else {
                    last_err = format!("Bing 页面 HTTP {status}");
                }
            }
            Err(e) => last_err = format!("Bing 获取凭证失败: {e}"),
        }
    }
    Err(last_err)
}

/// Parse Microsoft Bing Translator JSON response.
pub fn parse_bing_response(body: &str, expected: usize) -> Result<Vec<String>, String> {
    let parsed: Value =
        serde_json::from_str(body).map_err(|e| format!("Bing 响应 JSON 无效: {e}"))?;
    let arr = parsed.as_array().ok_or("Bing 响应不是数组")?;
    if arr.len() != expected {
        return Err(format!(
            "Bing 响应条数不匹配（预期 {expected}，实际 {}）",
            arr.len()
        ));
    }
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let text = item
            .get("translations")
            .and_then(Value::as_array)
            .and_then(|t| t.first())
            .and_then(|t| t.get("text"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        out.push(text);
    }
    Ok(out)
}

fn bing_translate_single(
    text: &str,
    target_lang: &str,
    creds: &BingWebCreds,
    proxies: &[Option<ureq::Proxy>],
) -> Result<String, String> {
    let url = format!(
        "https://www.bing.com/ttranslatev3?isVertical=1&IG={}&IID=translator.5023",
        percent_encode(&creds.ig)
    );
    let form_body = format!(
        "fromLang=auto-detect&text={}&to={}&token={}&key={}",
        percent_encode(text),
        percent_encode(bing_lang_code(target_lang)),
        percent_encode(&creds.token),
        percent_encode(&creds.key),
    );
    let mut ordered: Vec<Option<ureq::Proxy>> = vec![None];
    for p in proxies {
        if p.is_some() {
            ordered.push(p.clone());
        }
    }
    let mut last_err = String::new();
    for proxy in ordered {
        let agent = build_agent(proxy, 8);
        let mut req = agent
            .post(&url)
            .header("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8")
            .header("Referer", "https://www.bing.com/translator")
            .header(
                "User-Agent",
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
            );
        if !creds.cookie.is_empty() {
            req = req.header("Cookie", &creds.cookie);
        }
        match req.send(form_body.as_str()) {
            Ok(mut resp) => {
                let status = resp.status().as_u16();
                let body = resp.body_mut().read_to_string().unwrap_or_default();
                if (200..300).contains(&status) {
                    if let Ok(mut arr) = parse_bing_response(&body, 1) {
                        if let Some(first) = arr.pop() {
                            return Ok(first);
                        }
                    }
                    // Token expired -> clear cache
                    if let Ok(mut guard) = cache().lock() {
                        guard.bing_creds = None;
                    }
                    last_err = "Bing 响应格式异常或凭证已过期".to_string();
                } else {
                    if status == 401 || status == 403 {
                        if let Ok(mut guard) = cache().lock() {
                            guard.bing_creds = None;
                        }
                    }
                    last_err = format!("Bing HTTP {status}");
                }
            }
            Err(e) => last_err = format!("Bing 请求失败: {e}"),
        }
    }
    Err(last_err)
}

fn bing_translate_batch(
    texts: &[String],
    target_lang: &str,
    proxies: &[Option<ureq::Proxy>],
) -> Result<Vec<String>, String> {
    if texts.is_empty() {
        return Ok(Vec::new());
    }
    let creds = fetch_bing_creds(proxies)?;
    if texts.len() == 1 {
        return Ok(vec![bing_translate_single(&texts[0], target_lang, &creds, proxies)?]);
    }
    let mut results = vec![String::new(); texts.len()];
    let mut start = 0usize;
    while start < texts.len() {
        let mut end = start;
        let mut chunk_chars = 0usize;
        let mut has_newline = false;
        while end < texts.len() {
            let t = &texts[end];
            if t.contains('\n') || t.contains('\r') {
                if end == start {
                    has_newline = true;
                    end += 1;
                }
                break;
            }
            if end > start && (chunk_chars + t.len() + 1 > 900 || end - start >= 18) {
                break;
            }
            chunk_chars += t.len() + 1;
            end += 1;
        }
        let slice = &texts[start..end];
        if slice.len() == 1 || has_newline {
            results[start] = bing_translate_single(&slice[0], target_lang, &creds, proxies)?;
        } else {
            let joined = slice.join("\n");
            let translated = bing_translate_single(&joined, target_lang, &creds, proxies)?;
            let lines: Vec<&str> = translated.split('\n').collect();
            if lines.len() == slice.len() {
                for (i, line) in lines.into_iter().enumerate() {
                    results[start + i] = line.trim().to_string();
                }
            } else {
                let fallback = parallel_map_strings(slice, 6, |item| {
                    bing_translate_single(item, target_lang, &creds, proxies)
                })?;
                for (i, v) in fallback.into_iter().enumerate() {
                    results[start + i] = v;
                }
            }
        }
        start = end;
    }
    Ok(results)
}

/// Parse OpenAI-compatible chat completion content containing a JSON string array.
pub fn parse_openai_array_response(body: &str, expected: usize) -> Result<Vec<String>, String> {
    let parsed: Value =
        serde_json::from_str(body).map_err(|e| format!("自定义 API 响应 JSON 无效: {e}"))?;
    let content = parsed
        .get("choices")
        .and_then(Value::as_array)
        .and_then(|c| c.first())
        .and_then(|c| c.get("message"))
        .and_then(|m| m.get("content"))
        .and_then(Value::as_str)
        .ok_or("自定义 API 响应缺少 choices[0].message.content")?
        .trim();

    let stripped = content
        .strip_prefix("```json")
        .or_else(|| content.strip_prefix("```"))
        .unwrap_or(content)
        .trim()
        .strip_suffix("```")
        .unwrap_or(content)
        .trim();

    if let Ok(arr) = serde_json::from_str::<Vec<String>>(stripped) {
        if arr.len() == expected {
            return Ok(arr);
        }
    }
    if let (Some(l), Some(r)) = (stripped.find('['), stripped.rfind(']')) {
        if r > l {
            if let Ok(arr) = serde_json::from_str::<Vec<String>>(&stripped[l..=r]) {
                if arr.len() == expected {
                    return Ok(arr);
                }
            }
        }
    }
    if expected == 1 && !stripped.is_empty() {
        return Ok(vec![stripped.to_string()]);
    }
    Err("自定义 API 返回的译文数组格式或数量不匹配".into())
}

fn custom_openai_translate_batch(
    texts: &[String],
    target_lang: &str,
    cfg: &TranslateSettings,
    proxies: &[Option<ureq::Proxy>],
) -> Result<Vec<String>, String> {
    if cfg.custom_url.is_empty() {
        return Err("请先在「系统设置」填写自定义翻译 API 地址".into());
    }
    // SSRF & cleartext Bearer-key guard:
    // Allow HTTPS public endpoints, or localhost HTTP (e.g. Ollama/vLLM) ONLY when no external key is sent over cleartext to a remote host.
    let parsed_url = crate::validate_outbound_http_url(&cfg.custom_url, true, !cfg.custom_key.is_empty())?;
    let safe_url = parsed_url.to_string();
    let mut out = Vec::with_capacity(texts.len());
    for chunk in texts.chunks(20) {
        let input_json = serde_json::to_string(chunk).map_err(|e| e.to_string())?;
        let req_body = json!({
            "model": cfg.custom_model,
            "temperature": 0.1,
            "messages": [
                {
                    "role": "system",
                    "content": format!(
                        "You are a fast, accurate web page translator. Translate every string in the input JSON array into {target_lang}. Return ONLY a valid JSON array of strings with the exact same length and order. Do not add markdown fences or explanations."
                    )
                },
                {
                    "role": "user",
                    "content": input_json
                }
            ]
        });
        let req_str = serde_json::to_string(&req_body).map_err(|e| e.to_string())?;
        let mut last_err = String::new();
        let mut ok_chunk: Option<Vec<String>> = None;
        for proxy in proxies {
            let agent: ureq::Agent = ureq::Agent::config_builder()
                .timeout_global(Some(std::time::Duration::from_secs(25)))
                .http_status_as_error(false)
                .max_redirects(0)
                .proxy(proxy.clone())
                .build()
                .into();
            let mut req = agent
                .post(&safe_url)
                .header("Content-Type", "application/json");
            if !cfg.custom_key.is_empty() {
                req = req.header("Authorization", &format!("Bearer {}", cfg.custom_key));
            }
            match req.send(req_str.as_str()) {
                Ok(mut resp) => {
                    let status = resp.status().as_u16();
                    let body = resp.body_mut().read_to_string().unwrap_or_default();
                    if (200..300).contains(&status) {
                        ok_chunk = Some(parse_openai_array_response(&body, chunk.len())?);
                        break;
                    }
                    last_err = format!("自定义 API HTTP {status}: {}", body.chars().take(160).collect::<String>());
                }
                Err(e) => last_err = format!("自定义 API 请求失败: {e}"),
            }
        }
        match ok_chunk {
            Some(items) => out.extend(items),
            None => return Err(last_err),
        }
    }
    Ok(out)
}

/// Translate a batch of text fragments with caching and automatic engine fallback.
/// Returns `(translations, actual_engine_used)`.
pub fn translate_batch_with_settings(
    app: &AppHandle,
    texts: &[String],
    cfg: &TranslateSettings,
) -> Result<(Vec<String>, String), String> {
    if texts.is_empty() {
        return Ok((Vec::new(), cfg.engine.clone()));
    }
    if texts.len() > MAX_BATCH_ITEMS {
        return Err(format!("单次翻译批量不能超过 {MAX_BATCH_ITEMS} 条"));
    }

    let target_lang = normalize_lang(&cfg.target_lang);
    let engine = cfg.engine.as_str();
    let mut results = vec![String::new(); texts.len()];
    let mut missing_indices: Vec<usize> = Vec::new();
    let mut missing_texts: Vec<String> = Vec::new();

    if let Ok(guard) = cache().lock() {
        for (idx, raw) in texts.iter().enumerate() {
            let trimmed: String = raw.trim().chars().take(MAX_ITEM_CHARS).collect();
            if trimmed.is_empty() {
                results[idx] = raw.clone();
                continue;
            }
            let key = (engine.to_string(), target_lang.clone(), trimmed.clone());
            if let Some(hit) = guard.entries.get(&key) {
                results[idx] = hit.clone();
            } else {
                missing_indices.push(idx);
                missing_texts.push(trimmed);
            }
        }
    } else {
        for (idx, raw) in texts.iter().enumerate() {
            missing_indices.push(idx);
            missing_texts.push(raw.trim().chars().take(MAX_ITEM_CHARS).collect());
        }
    }

    if missing_texts.is_empty() {
        return Ok((results, format!("{engine} (cache)")));
    }

    let proxies = build_proxy_candidates(app);
    let (translated_missing, used_engine) = match engine {
        "bing" => match bing_translate_batch(&missing_texts, &target_lang, &proxies) {
            Ok(v) => (v, "bing".to_string()),
            Err(bing_err) => match google_translate_batch(&missing_texts, &target_lang, &proxies) {
                Ok(v) => (v, "google-fallback".to_string()),
                Err(google_err) => {
                    return Err(format!("{bing_err} | {google_err}"));
                }
            },
        },
        "custom" => (
            custom_openai_translate_batch(&missing_texts, &target_lang, cfg, &proxies)?,
            "custom".to_string(),
        ),
        _ => match google_translate_batch(&missing_texts, &target_lang, &proxies) {
            Ok(v) => (v, "google".to_string()),
            Err(google_err) => match bing_translate_batch(&missing_texts, &target_lang, &proxies) {
                Ok(v) => (v, "bing-fallback".to_string()),
                Err(bing_err) => {
                    return Err(format!("{google_err} | {bing_err}"));
                }
            },
        },
    };

    if let Ok(mut guard) = cache().lock() {
        if guard.entries.len() + translated_missing.len() > CACHE_MAX_ENTRIES {
            guard.entries.clear();
        }
        for (pos, idx) in missing_indices.iter().enumerate() {
            let tr = translated_missing
                .get(pos)
                .cloned()
                .unwrap_or_else(|| missing_texts[pos].clone());
            guard.entries.insert(
                (engine.to_string(), target_lang.clone(), missing_texts[pos].clone()),
                tr.clone(),
            );
            results[*idx] = tr;
        }
    } else {
        for (pos, idx) in missing_indices.iter().enumerate() {
            results[*idx] = translated_missing
                .get(pos)
                .cloned()
                .unwrap_or_else(|| missing_texts[pos].clone());
        }
    }

    Ok((results, used_engine))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_google_bing_and_openai_payloads() {
        let google_raw = r#"[[["你好，","Hello, ",null,null,10],["世界！","world!",null,null,10]],null,"en"]"#;
        assert_eq!(parse_google_response(google_raw).unwrap(), "你好，世界！");

        let bing_raw = r#"[{"translations":[{"text":"登录","to":"zh-Hans"}]},{"translations":[{"text":"注册","to":"zh-Hans"}]}]"#;
        let bing_out = parse_bing_response(bing_raw, 2).unwrap();
        assert_eq!(bing_out, vec!["登录".to_string(), "注册".to_string()]);

        let openai_raw = r#"{"choices":[{"message":{"content":"```json\n[\"设置\", \"代理\"]\n```"}}]}"#;
        let openai_out = parse_openai_array_response(openai_raw, 2).unwrap();
        assert_eq!(openai_out, vec!["设置".to_string(), "代理".to_string()]);

        let bing_html = r#"<script>var x={IG:"ABCDEF123456"};var params_AbusePreventionHelper = [1797836725188,"tok_xyz_999",3600000];</script>"#;
        let (ig, key, tok) = extract_bing_web_creds(bing_html).unwrap();
        assert_eq!(ig, "ABCDEF123456");
        assert_eq!(key, "1797836725188");
        assert_eq!(tok, "tok_xyz_999");
    }

    #[test]
    fn normalizes_target_languages_and_hides_custom_key_in_public_json() {
        assert_eq!(normalize_lang("zh_cn"), "zh-CN");
        assert_eq!(normalize_lang("zh-Hant"), "zh-TW");
        assert_eq!(normalize_lang("en-US"), "en");
        let cfg = TranslateSettings::from_settings(&json!({
            "pageTranslateEnabled": true,
            "pageTranslateAuto": true,
            "pageTranslateTargetLang": "ja-JP",
            "pageTranslateMode": "replace",
            "pageTranslateEngine": "custom",
            "pageTranslateCustomKey": "sk-secret-key"
        }));
        let pub_json = cfg.to_public_json();
        assert_eq!(pub_json["targetLang"], "ja");
        assert_eq!(pub_json["mode"], "replace");
        assert!(pub_json.get("customKey").is_none());
        assert!(!pub_json.to_string().contains("sk-secret-key"));
    }
}
