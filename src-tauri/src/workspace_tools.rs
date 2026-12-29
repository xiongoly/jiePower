//! Workspace productivity helpers:
//! - Chromium native Bookmarks bar injector (`<profile>/Default/Bookmarks`)
//! - Custom environment info start page (`<profile>/jiepower_start.html`)
//! - CSV import/export parser for batch environment provisioning
//! - Extension archive/folder installer (`<app_data_dir>/shared_extensions/<id>`)

use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use uuid::Uuid;

/// Write global preset bookmarks into `<profile>/Default/Bookmarks` (Chromium native JSON format).
pub fn sync_chromium_bookmarks(profile_dir: &Path, bookmarks: &[Value]) {
    if bookmarks.is_empty() {
        return;
    }
    let default_dir = profile_dir.join("Default");
    if fs::create_dir_all(&default_dir).is_err() {
        return;
    }
    let children: Vec<Value> = bookmarks
        .iter()
        .enumerate()
        .filter_map(|(i, b)| {
            let name = b.get("name").and_then(Value::as_str).unwrap_or("").trim();
            let url = b.get("url").and_then(Value::as_str).unwrap_or("").trim();
            if name.is_empty() || (!url.starts_with("http://") && !url.starts_with("https://")) {
                return None;
            }
            Some(json!({
                "date_added": "13350000000000000",
                "guid": Uuid::new_v4().to_string(),
                "id": format!("{}", i + 10),
                "name": name,
                "type": "url",
                "url": url
            }))
        })
        .collect();
    if children.is_empty() {
        return;
    }
    let doc = json!({
        "checksum": "",
        "roots": {
            "bookmark_bar": {
                "children": children,
                "date_added": "13350000000000000",
                "date_modified": "13350000000000000",
                "guid": "0bc5d13f-2cba-5d74-951f-3f233fe6c908",
                "id": "1",
                "name": "书签栏",
                "type": "folder"
            },
            "other": {
                "children": [],
                "date_added": "13350000000000000",
                "date_modified": "0",
                "guid": "82b081ec-3dd3-529c-8475-ab6c344590dd",
                "id": "2",
                "name": "其他书签",
                "type": "folder"
            },
            "synced": {
                "children": [],
                "date_added": "13350000000000000",
                "date_modified": "0",
                "guid": "4cf2e351-0e85-532b-bb37-df045d8f8d0f",
                "id": "3",
                "name": "移动设备书签",
                "type": "folder"
            }
        },
        "version": 1
    });
    if let Ok(bytes) = serde_json::to_vec_pretty(&doc) {
        let _ = fs::write(default_dir.join("Bookmarks"), bytes);
    }
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}

fn safe_inline_json(val: &Value) -> String {
    serde_json::to_string(val)
        .unwrap_or_else(|_| "{}".to_string())
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026")
}

/// Extract normalized hostname from a user-provided platform URL (e.g. `https://www.amazon.com/login` -> `www.amazon.com`).
/// Uses `tauri::Url::parse` so userinfo (`https://user:pass@amazon.com`) cannot spoof the extracted host.
pub(crate) fn extract_host_from_url(raw: &str) -> String {
    let s = raw.trim();
    if s.is_empty() {
        return String::new();
    }
    let with_scheme = if s.contains("://") {
        s.to_string()
    } else {
        format!("https://{s}")
    };
    tauri::Url::parse(&with_scheme)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.trim_end_matches('.').to_ascii_lowercase()))
        .unwrap_or_default()
}

/// Generate an interactive local environment info start page (`file:///.../jiepower_start.html`)
/// with live target-timezone clock and quick copy controls.
pub fn write_info_start_page(
    profile_dir: &Path,
    env: &Value,
    fingerprint: &Value,
    geo: Option<&Value>,
    kernel_name: &str,
) -> Option<String> {
    let name_raw = env.get("name").and_then(Value::as_str).unwrap_or("未命名窗口");
    let name = escape_html(name_raw);
    let id = escape_html(env.get("id").and_then(Value::as_str).unwrap_or("-"));
    let group = escape_html(env.get("group").and_then(Value::as_str).unwrap_or("默认分组"));
    let seed = fingerprint.get("seed").and_then(Value::as_u64).unwrap_or(0);
    let os_type = fingerprint.get("osType").and_then(Value::as_str).unwrap_or("pc");
    let os_disp = if os_type.eq_ignore_ascii_case("android") {
        format!(
            "Android ({})",
            fingerprint
                .get("mobileModel")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or("Pixel 8 Pro")
        )
    } else if os_type.eq_ignore_ascii_case("ios") {
        format!(
            "iOS ({})",
            fingerprint
                .get("mobileModel")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or("iPhone 15 Pro")
        )
    } else {
        fingerprint.get("os").and_then(Value::as_str).unwrap_or("windows").to_string()
    };
    let os = escape_html(&os_disp);
    let cores = fingerprint.get("hardwareConcurrency").and_then(Value::as_u64).unwrap_or(8);
    let mem = fingerprint.get("deviceMemory").and_then(Value::as_u64).unwrap_or(8);
    let vw = fingerprint.get("viewport").and_then(|v| v.get("width")).and_then(Value::as_u64).unwrap_or(1920);
    let vh = fingerprint.get("viewport").and_then(|v| v.get("height")).and_then(Value::as_u64).unwrap_or(1080);
    let gpu = escape_html(fingerprint.get("webglRenderer").and_then(Value::as_str).unwrap_or("Native GPU"));
    let tz_raw = geo
        .and_then(|g| g.get("timezone"))
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .or_else(|| fingerprint.get("timezone").and_then(Value::as_str))
        .unwrap_or("UTC");
    let tz = escape_html(tz_raw);
    let ip_raw = geo
        .and_then(|g| g.get("ip"))
        .and_then(Value::as_str)
        .or_else(|| env.get("proxyCheck").and_then(|c| c.get("ip")).and_then(Value::as_str))
        .unwrap_or("本地直连");
    let ip = escape_html(ip_raw);
    let loc = escape_html(
        &format!(
            "{} {}",
            geo.and_then(|g| g.get("country"))
                .and_then(Value::as_str)
                .or_else(|| env.get("proxyCheck").and_then(|c| c.get("country")).and_then(Value::as_str))
                .unwrap_or(""),
            geo.and_then(|g| g.get("city"))
                .and_then(Value::as_str)
                .or_else(|| env.get("proxyCheck").and_then(|c| c.get("city")).and_then(Value::as_str))
                .unwrap_or("")
        )
        .trim()
        .to_string(),
    );
    let kernel_esc = escape_html(kernel_name);

    let platform_raw = env.get("platform").and_then(Value::as_str).unwrap_or("").trim();
    let user_raw = env.get("accountUsername").and_then(Value::as_str).unwrap_or("").trim();
    let pass_raw = env.get("accountPassword").and_then(Value::as_str).unwrap_or("");
    let twofa_raw = env
        .get("twoFaSecret")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .or_else(|| env.get("twoFactorSecret").and_then(Value::as_str))
        .unwrap_or("")
        .trim();

    let safe_platform_href = if platform_raw.starts_with("http://") || platform_raw.starts_with("https://") {
        platform_raw.to_string()
    } else if !platform_raw.is_empty() && !platform_raw.contains(' ') {
        format!("https://{platform_raw}")
    } else {
        String::new()
    };

    // Security: NEVER write plaintext accountPassword or twoFaSecret (TOTP seed) into disk HTML!
    let client_payload = safe_inline_json(&json!({
        "timezone": tz_raw,
        "ip": ip_raw,
        "username": user_raw
    }));

    let account_card = if !platform_raw.is_empty() || !user_raw.is_empty() || !pass_raw.is_empty() || !twofa_raw.is_empty() {
        let platform_row = if !safe_platform_href.is_empty() {
            format!(
                r#"<div class="row"><span class="k">绑定平台</span><span class="v"><a class="inline-link" rel="noreferrer noopener" href="{}">{}</a></span></div>"#,
                escape_html(&safe_platform_href),
                escape_html(platform_raw)
            )
        } else {
            String::new()
        };
        let user_row = if !user_raw.is_empty() {
            format!(
                r#"<div class="row"><span class="k">登录账号</span><span class="v"><span>{}</span> <button class="copy-btn" data-copy="username">复制</button></span></div>"#,
                escape_html(user_raw)
            )
        } else {
            String::new()
        };
        let pass_row = if !pass_raw.is_empty() {
            r#"<div class="row"><span class="k">登录密码</span><span class="v"><span style="color:#64748b;font-weight:500">已受 DPAPI 加密保护（请在绑定 HTTPS 页面右键一键填表）</span></span></div>"#.to_string()
        } else {
            String::new()
        };
        let totp_block = if !twofa_raw.is_empty() {
            r#"<div class="row"><span class="k">2FA 动态验证</span><span class="v"><span style="color:#059669;font-weight:600">已配置（为防磁盘明文泄露，请在客户端主界面一键复制动态码）</span></span></div>"#
                .to_string()
        } else {
            String::new()
        };
        format!(
            r#"<div class="card" style="margin-bottom:14px">
        <h2>账号与 2FA 快捷工作台</h2>
        {platform_row}{user_row}{pass_row}{totp_block}
      </div>"#
        )
    } else {
        String::new()
    };

    let html = format!(
        r#"<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8"/>
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline';"/>
<title>{name} · JiePower 环境工作台</title>
<style>
  *{{box-sizing:border-box;margin:0;padding:0;font-family:'Segoe UI','Microsoft YaHei',sans-serif}}
  body{{background:linear-gradient(135deg,#eef4ff 0%,#f8fafc 60%,#ecfeff 100%);min-height:100vh;padding:28px 20px;color:#0f172a}}
  .wrap{{max-width:900px;margin:0 auto}}
  .hero{{background:#fff;border:1px solid #dbe4f2;border-radius:16px;padding:22px 26px;box-shadow:0 8px 28px rgba(37,99,235,.07);display:flex;align-items:center;justify-content:space-between;gap:16px;margin-bottom:16px;flex-wrap:wrap}}
  .brand{{display:flex;align-items:center;gap:14px}}
  .badge{{width:44px;height:44px;border-radius:12px;background:linear-gradient(135deg,#0ea5e9,#2563eb,#4f46e5);color:#fff;display:grid;place-items:center;font-weight:800;font-size:20px}}
  h1{{font-size:20px;font-weight:700}}
  .sub{{font-size:12px;color:#64748b;margin-top:4px}}
  .hero-right{{display:flex;align-items:center;gap:10px;flex-wrap:wrap}}
  .clock{{padding:6px 12px;border-radius:10px;background:#f1f5f9;color:#1e293b;font-size:12px;font-weight:600;font-variant-numeric:tabular-nums}}
  .pill{{padding:6px 12px;border-radius:999px;background:#ecfdf5;color:#059669;font-size:12px;font-weight:600;border:1px solid #a7f3d0}}
  .grid{{display:grid;grid-template-columns:repeat(2,1fr);gap:14px;margin-bottom:14px}}
  @media(max-width:720px){{.grid{{grid-template-columns:1fr}}}}
  .card{{background:#fff;border:1px solid #e2e8f0;border-radius:14px;padding:18px 20px}}
  .card h2{{font-size:13px;color:#2563eb;margin-bottom:12px;font-weight:700}}
  .row{{display:flex;justify-content:space-between;align-items:center;gap:12px;padding:7px 0;border-bottom:1px dashed #eef2f7;font-size:13px}}
  .row:last-child{{border-bottom:0}}
  .k{{color:#64748b;flex-shrink:0}}
  .v{{font-weight:600;text-align:right;word-break:break-all;display:flex;align-items:center;gap:8px;justify-content:flex-end}}
  .copy-btn{{border:1px solid #cbd5e1;background:#f8fafc;color:#1e293b;border-radius:6px;padding:3px 9px;font-size:11px;font-weight:600;cursor:pointer}}
  .copy-btn:hover{{background:#e2e8f0}}
  .copy-btn.primary{{background:#2563eb;color:#fff;border-color:#2563eb;padding:6px 12px;font-size:12px}}
  .inline-link{{color:#2563eb;text-decoration:none;background:none;padding:0;font-size:13px}}
  .totp-box{{margin-top:12px;padding:14px 16px;border-radius:12px;background:#f8faff;border:1px solid #dbeafe;display:flex;align-items:center;justify-content:space-between;gap:14px}}
  .totp-label{{font-size:11px;color:#64748b;margin-bottom:4px}}
  .totp-code{{font-size:28px;font-weight:800;letter-spacing:3px;color:#1d4ed8;font-variant-numeric:tabular-nums}}
  .totp-right{{text-align:right;min-width:120px}}
  .totp-timer{{font-size:11px;color:#64748b;margin-top:6px}}
  .totp-bar{{height:4px;background:#dbeafe;border-radius:99px;margin-top:4px;overflow:hidden}}
  .totp-fill{{height:100%;background:#2563eb;transition:width .3s linear}}
  .links{{display:flex;gap:10px;flex-wrap:wrap}}
  a.btn{{text-decoration:none;padding:9px 16px;border-radius:10px;background:#2563eb;color:#fff;font-size:13px;font-weight:600}}
  a.btn.sec{{background:#fff;color:#1e293b;border:1px solid #cbd5e1}}
  .tip{{margin-top:10px;font-size:12px;color:#64748b}}
  .toast{{position:fixed;bottom:20px;right:20px;background:#0f172a;color:#fff;padding:8px 14px;border-radius:8px;font-size:12px;opacity:0;transition:opacity .2s;pointer-events:none}}
  .toast.show{{opacity:1}}
</style>
</head>
<body>
  <div class="wrap">
    <div class="hero">
      <div class="brand">
        <div class="badge">J</div>
        <div>
          <h1>{name}</h1>
          <div class="sub">环境 ID：{id} · 分组：{group} · 确定性 Seed：{seed}</div>
        </div>
      </div>
      <div class="hero-right">
        <span class="clock" id="tzClock">--:--:--</span>
        <span class="pill">真 C++ 反检测环境已隔离</span>
      </div>
    </div>
    {account_card}
    <div class="grid">
      <div class="card">
        <h2>网络与地理环境</h2>
        <div class="row"><span class="k">出口 IP</span><span class="v"><span>{ip}</span><button class="copy-btn" data-copy="ip">复制</button></span></div>
        <div class="row"><span class="k">国家 / 城市</span><span class="v">{loc_disp}</span></div>
        <div class="row"><span class="k">对齐时区</span><span class="v">{tz}</span></div>
        <div class="row"><span class="k">反检测内核</span><span class="v">{kernel_esc}</span></div>
      </div>
      <div class="card">
        <h2>硬件与指纹画像</h2>
        <div class="row"><span class="k">设备与系统</span><span class="v">{os}</span></div>
        <div class="row"><span class="k">CPU / 内存</span><span class="v">{cores} 核 / {mem} GB</span></div>
        <div class="row"><span class="k">屏幕分辨率</span><span class="v">{vw} × {vh}</span></div>
        <div class="row"><span class="k">WebGL GPU</span><span class="v">{gpu}</span></div>
      </div>
    </div>
    <div class="card">
      <h2>快捷指纹体检与助手快捷键</h2>
      <div class="links">
        <a class="btn" href="https://www.browserscan.net/zh">BrowserScan 检测</a>
        <a class="btn sec" href="https://pixelscan.net">PixelScan 检测</a>
        <a class="btn sec" href="https://iphey.com">Iphey 检测</a>
        <a class="btn sec" href="https://abrahamjuliot.github.io/creepjs/">CreepJS 检测</a>
      </div>
      <div class="tip">提示：在任意输入框按 <b>Ctrl+Shift+E</b> 或右键选择「JiePower 仿真人工输入」即可逐字模拟输入剪贴板内容。</div>
    </div>
  </div>
  <div class="toast" id="toast">已复制</div>
<script>
(function(){{
  const DATA = {client_payload};
  const toastEl = document.getElementById('toast');
  function showToast(msg){{
    toastEl.textContent = msg;
    toastEl.classList.add('show');
    setTimeout(()=>toastEl.classList.remove('show'), 1600);
  }}
  async function copyText(val, label){{
    if(!val) return;
    try {{ await navigator.clipboard.writeText(val); showToast(label + ' 已复制'); }}
    catch {{
      const ta = document.createElement('textarea');
      ta.value = val; document.body.appendChild(ta); ta.select();
      document.execCommand('copy'); ta.remove();
      showToast(label + ' 已复制');
    }}
  }}
  document.querySelectorAll('[data-copy]').forEach(btn => {{
    btn.addEventListener('click', () => {{
      const k = btn.getAttribute('data-copy');
      copyText(DATA[k] || '', k === 'ip' ? '出口 IP' : k === 'password' ? '密码' : '账号');
    }});
  }});
  function updateClock(){{
    const el = document.getElementById('tzClock');
    if(!el) return;
    try {{
      const now = new Date();
      const fmt = new Intl.DateTimeFormat('zh-CN', {{
        timeZone: DATA.timezone || 'UTC',
        hour12: false, year: 'numeric', month: '2-digit', day: '2-digit',
        hour: '2-digit', minute: '2-digit', second: '2-digit'
      }});
      el.textContent = (DATA.timezone || 'UTC') + ' · ' + fmt.format(now);
    }} catch {{
      el.textContent = new Date().toLocaleString();
    }}
  }}
  updateClock();
  setInterval(updateClock, 1000);

  // RFC-6238 WebCrypto TOTP (zero external deps)
  function base32ToBytes(secret){{
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    const clean = (secret || '').toUpperCase().replace(/[^A-Z2-7]/g, '');
    let bits = 0, value = 0; const out = [];
    for (const ch of clean) {{
      const idx = alphabet.indexOf(ch);
      if (idx < 0) continue;
      value = (value << 5) | idx; bits += 5;
      if (bits >= 8) {{ out.push((value >>> (bits - 8)) & 0xff); bits -= 8; }}
    }}
    return new Uint8Array(out);
  }}
  let lastCode = '';
  async function refreshTotp(){{
    const codeEl = document.getElementById('totpCode');
    if(!codeEl || !DATA.twoFaSecret || !window.crypto || !crypto.subtle) return;
    const nowSec = Math.floor(Date.now() / 1000);
    const rem = 30 - (nowSec % 30);
    const secEl = document.getElementById('totpSec');
    const fillEl = document.getElementById('totpFill');
    if(secEl) secEl.textContent = String(rem);
    if(fillEl) fillEl.style.width = ((rem / 30) * 100).toFixed(1) + '%';
    const counter = Math.floor(nowSec / 30);
    const buf = new ArrayBuffer(8);
    new DataView(buf).setUint32(4, counter, false);
    try {{
      const key = await crypto.subtle.importKey('raw', base32ToBytes(DATA.twoFaSecret), {{ name: 'HMAC', hash: 'SHA-1' }}, false, ['sign']);
      const sig = new Uint8Array(await crypto.subtle.sign('HMAC', key, buf));
      const offset = sig[sig.length - 1] & 0x0f;
      const bin = ((sig[offset] & 0x7f) << 24) | ((sig[offset+1] & 0xff) << 16) | ((sig[offset+2] & 0xff) << 8) | (sig[offset+3] & 0xff);
      lastCode = String(bin % 1000000).padStart(6, '0');
      codeEl.textContent = lastCode.slice(0, 3) + ' ' + lastCode.slice(3);
    }} catch {{
      codeEl.textContent = '密钥无效';
    }}
  }}
  if (DATA.twoFaSecret) {{
    refreshTotp();
    setInterval(refreshTotp, 1000);
    const copyBtn = document.getElementById('copyTotpBtn');
    if(copyBtn) copyBtn.addEventListener('click', () => copyText(lastCode, '2FA 验证码'));
  }}
}})();
</script>
</body>
</html>"#,
        loc_disp = if loc.is_empty() { "-" } else { &loc }
    );

    let file = profile_dir.join("jiepower_start.html");
    fs::write(&file, html).ok()?;
    let norm = file.to_string_lossy().replace('\\', "/");
    Some(format!("file:///{norm}"))
}

/// Generate a pure Manifest V3 `JiePower Helper` extension inside `<profile>/jiepower_helper/`.
/// Features:
/// - Human-cadence typing paste (`Ctrl+Shift+E` & editable context menu)
/// - Exact-domain Shadow DOM 1-click autofill for bound platform credentials
/// - Global page & selection translation (bilingual / replace, auto-translate, floating Shadow DOM widget)
/// - Media autoplay suppression & oversized image guard
/// - Automatic window bounds persistence via authenticated `x-jp-helper-nonce`
pub fn prepare_jiepower_helper_extension(
    profile_dir: &Path,
    env: &Value,
    fingerprint: &Value,
    open_api_port: u16,
    helper_nonce: &str,
    env_seq: usize,
    translate_cfg: Option<&Value>,
) -> Option<String> {
    if fingerprint
        .get("enableHelperExtension")
        .and_then(Value::as_bool)
        == Some(false)
    {
        return None;
    }

    let ext_dir = profile_dir.join("jiepower_helper");
    fs::create_dir_all(&ext_dir).ok()?;

    let env_id = env.get("id").and_then(Value::as_str).unwrap_or("");
    let remember_bounds = fingerprint
        .get("rememberWindowBounds")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let disable_autoplay = fingerprint
        .get("disableAutoplay")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let abort_image_kb = fingerprint
        .get("abortImageMaxSizeKb")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let enable_autofill = fingerprint
        .get("enableAutoFill")
        .and_then(Value::as_bool)
        .unwrap_or(true);

    let platform_host = extract_host_from_url(
        env.get("platform").and_then(Value::as_str).unwrap_or(""),
    );
    let username = env
        .get("accountUsername")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let password = env
        .get("accountPassword")
        .and_then(Value::as_str)
        .unwrap_or("");

    // Security: NEVER write plaintext accountPassword into config.json on disk.
    // The helper fetches credentials on demand over authenticated localhost IPC (x-jp-helper-nonce)
    // only when the active tab is an exact HTTPS match for `platform_host`.
    let autofill_obj = if enable_autofill
        && !platform_host.is_empty()
        && (!username.is_empty() || !password.is_empty())
    {
        json!({
            "host": platform_host,
            "hasCredentials": true
        })
    } else {
        Value::Null
    };

    let default_translate = json!({
        "enabled": true,
        "autoTranslate": true,
        "targetLang": "zh-CN",
        "mode": "replace",
        "engine": "bing",
        "showFloating": true
    });
    let translate_obj = translate_cfg.cloned().unwrap_or(default_translate);

    let env_name = env.get("name").and_then(Value::as_str).unwrap_or("窗口");
    let seq_badge = if env_seq > 0 { format!("#{env_seq}") } else { String::new() };
    let config_json = json!({
        "envId": env_id,
        "envSeq": env_seq,
        "envName": env_name,
        "openApiPort": open_api_port,
        "helperNonce": helper_nonce,
        "rememberBounds": remember_bounds,
        "disableAutoplay": disable_autoplay,
        "abortImageMaxSizeKb": abort_image_kb,
        "autoFill": autofill_obj,
        "translate": translate_obj
    });

    let manifest = json!({
        "manifest_version": 3,
        "name": "JiePower 窗口助手",
        "version": "2.1.0",
        "description": "全局网页双语/整页翻译、仿真人工输入、窗口序号徽章、窗口坐标记忆与平台一键填表",
        "action": {
            "default_title": if seq_badge.is_empty() {
                format!("JiePower · {env_name}（点击打开翻译与助手面板）")
            } else {
                format!("JiePower {seq_badge} · {env_name}（点击打开翻译与助手面板）")
            },
            "default_popup": "popup.html"
        },
        "permissions": ["contextMenus", "activeTab"],
        "host_permissions": [
            format!("http://127.0.0.1:{open_api_port}/*"),
            "https://translate.googleapis.com/*"
        ],
        "background": {
            "service_worker": "background.js"
        },
        "content_scripts": [
            {
                "matches": ["http://*/*", "https://*/*"],
                "js": ["content_script.js"],
                "run_at": "document_end",
                "all_frames": false
            }
        ],
        "commands": {
            "autopaste": {
                "suggested_key": {
                    "default": "Ctrl+Shift+E"
                },
                "description": "JiePower 仿真人工逐字输入剪贴板内容"
            },
            "toggle-translate": {
                "suggested_key": {
                    "default": "Ctrl+Shift+Y"
                },
                "description": "JiePower 翻译当前页面 / 还原原文"
            }
        }
    });

    let background_js = r#"let cfg = null;
async function loadCfg() {
  if (cfg) return cfg;
  try {
    const res = await fetch(chrome.runtime.getURL('config.json'));
    cfg = await res.json();
  } catch {
    cfg = {};
  }
  return cfg;
}

async function fetchLiveTranslateConfig(baseCfg) {
  const fallback = baseCfg.translate || {
    enabled: true,
    autoTranslate: false,
    targetLang: 'zh-CN',
    mode: 'bilingual',
    engine: 'google',
    showFloating: true
  };
  if (!baseCfg.openApiPort || !baseCfg.helperNonce) return fallback;
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 900);
  try {
    const res = await fetch(`http://127.0.0.1:${baseCfg.openApiPort}/helper/translate-config`, {
      method: 'GET',
      headers: { 'x-jp-helper-nonce': baseCfg.helperNonce },
      signal: ctrl.signal
    });
    if (res.ok) {
      const json = await res.json();
      if (json && json.data && typeof json.data === 'object') {
        return Object.assign({}, fallback, json.data);
      }
    }
  } catch {} finally {
    clearTimeout(timer);
  }
  return fallback;
}

async function directGoogleTranslateOne(text, targetLang) {
  const url = `https://translate.googleapis.com/translate_a/single?client=gtx&sl=auto&tl=${encodeURIComponent(targetLang)}&dt=t`;
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 8000);
  try {
    const res = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8' },
      body: 'q=' + encodeURIComponent(text),
      signal: ctrl.signal
    });
    if (!res.ok) throw new Error(`Google HTTP ${res.status}`);
    const data = await res.json();
    if (!Array.isArray(data) || !Array.isArray(data[0])) throw new Error('Invalid Google payload');
    return data[0].map((seg) => (Array.isArray(seg) && typeof seg[0] === 'string' ? seg[0] : '')).join('');
  } finally {
    clearTimeout(timer);
  }
}

async function directGoogleTranslateBatch(texts, targetLang) {
  const out = [];
  let i = 0;
  while (i < texts.length) {
    const chunk = [];
    let chars = 0;
    while (i < texts.length && chunk.length < 18) {
      const s = String(texts[i] || '');
      if (s.includes('\n') || s.includes('\r')) {
        if (chunk.length === 0) { chunk.push(s); i++; }
        break;
      }
      if (chunk.length > 0 && chars + s.length + 1 > 2400) break;
      chunk.push(s);
      chars += s.length + 1;
      i++;
    }
    if (chunk.length === 1 || chunk[0].includes('\n')) {
      out.push(await directGoogleTranslateOne(chunk[0], targetLang));
    } else {
      const joined = await directGoogleTranslateOne(chunk.join('\n'), targetLang);
      const parts = joined.split('\n');
      if (parts.length === chunk.length) {
        for (const p of parts) out.push(p.trim());
      } else {
        for (const item of chunk) out.push(await directGoogleTranslateOne(item, targetLang));
      }
    }
  }
  return out;
}

async function translateTexts(texts, targetLang, engine) {
  // Keep MV3 Service Worker alive while translation network requests are in-flight
  const keepAlive = setInterval(() => {
    try { chrome.runtime.getPlatformInfo(() => { void chrome.runtime.lastError; }); } catch {}
  }, 18000);
  try {
    const c = await loadCfg();
    const tl = targetLang || (c.translate && c.translate.targetLang) || 'zh-CN';
    if (c.openApiPort && c.helperNonce) {
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), 10000);
      let localReachable = false;
      try {
        const res = await fetch(`http://127.0.0.1:${c.openApiPort}/helper/translate`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'x-jp-helper-nonce': c.helperNonce
          },
          body: JSON.stringify({ texts, targetLang: tl, engine: engine || undefined }),
          signal: ctrl.signal
        });
        localReachable = true;
        const json = await res.json().catch(() => null);
        if (res.ok && json && json.success && json.data && Array.isArray(json.data.translations)) {
          return { ok: true, translations: json.data.translations, engine: json.data.engine || 'local' };
        }
        if (json && json.msg) {
          return { ok: false, error: json.msg };
        }
        if (!res.ok) {
          return { ok: false, error: `本地翻译服务 HTTP ${res.status}` };
        }
      } catch (e) {
        if (localReachable) {
          return { ok: false, error: String(e && e.message ? e.message : e) };
        }
      } finally {
        clearTimeout(timer);
      }
    }
    try {
      const translations = await directGoogleTranslateBatch(texts, tl);
      return { ok: true, translations, engine: 'google-direct' };
    } catch (err) {
      return { ok: false, error: String(err && err.message ? err.message : err) };
    }
  } finally {
    clearInterval(keepAlive);
  }
}

async function applyWindowSeqBadge() {
  const c = await loadCfg();
  if (chrome.action && c.envSeq) {
    try {
      await chrome.action.setBadgeText({ text: '#' + String(c.envSeq) });
      await chrome.action.setBadgeBackgroundColor({ color: '#2563eb' });
      if (chrome.action.setBadgeTextColor) {
        await chrome.action.setBadgeTextColor({ color: '#ffffff' });
      }
    } catch {}
  }
}

let menusReady = false;
function ensureContextMenus(force) {
  if (menusReady && !force) return;
  menusReady = true;
  try {
    chrome.contextMenus.removeAll(() => {
      const items = [
        { id: 'jp-translate-toggle', title: '🌐 翻译当前页面 / 还原原文 (Ctrl+Shift+Y)', contexts: ['page', 'selection'] },
        { id: 'jp-translate-mode', title: '🔀 切换翻译模式（双语对照 / 整页替换）', contexts: ['page'] },
        { id: 'jp-translate-selection', title: '📝 翻译选中文本', contexts: ['selection'] },
        { id: 'jp-autopaste', title: 'JiePower 仿真人工输入 (Ctrl+Shift+E)', contexts: ['editable'] },
        { id: 'jp-autofill', title: '⚡ JiePower 一键仿真填表（仅绑定域名）', contexts: ['page', 'editable'] }
      ];
      for (const it of items) {
        try { chrome.contextMenus.create(it, () => { void chrome.runtime.lastError; }); } catch {}
      }
    });
  } catch {}
}

applyWindowSeqBadge();
ensureContextMenus(false);
chrome.runtime.onStartup.addListener(() => {
  applyWindowSeqBadge();
  ensureContextMenus(true);
});

chrome.runtime.onInstalled.addListener(() => {
  applyWindowSeqBadge();
  ensureContextMenus(true);
});

function triggerAutopaste(tabId) {
  if (!tabId) return;
  chrome.tabs.sendMessage(tabId, { type: 'JP_AUTOPASTE' }).catch(() => {});
}

function triggerTranslateToggle(tabId) {
  if (!tabId) return;
  chrome.tabs.sendMessage(tabId, { type: 'JP_TRANSLATE_TOGGLE' }).catch(() => {});
}

function triggerTranslateModeSwitch(tabId) {
  if (!tabId) return;
  chrome.tabs.sendMessage(tabId, { type: 'JP_TRANSLATE_SWITCH_MODE' }).catch(() => {});
}

function triggerTranslateSelection(tabId, text) {
  if (!tabId || !text) return;
  chrome.tabs.sendMessage(tabId, { type: 'JP_TRANSLATE_SELECTION', text }).catch(() => {});
}

async function triggerAutofill(tab) {
  if (!tab || !tab.id || !tab.url) return;
  const c = await loadCfg();
  if (!c.autoFill || !c.autoFill.host || !c.openApiPort || !c.helperNonce || !c.envId) return;
  try {
    const parsed = new URL(tab.url);
    if (parsed.protocol !== 'https:') return;
    const curHost = parsed.hostname.toLowerCase().replace(/^www\./, '');
    const targetHost = String(c.autoFill.host).toLowerCase().replace(/^www\./, '');
    if (!curHost || curHost !== targetHost) return;
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 3000);
    try {
      const res = await fetch(`http://127.0.0.1:${c.openApiPort}/helper/autofill-credentials`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-jp-helper-nonce': c.helperNonce
        },
        body: JSON.stringify({ envId: c.envId, url: tab.url }),
        signal: ctrl.signal
      });
      if (!res.ok) return;
      const json = await res.json();
      if (!json || !json.success || !json.data) return;
      chrome.tabs.sendMessage(tab.id, {
        type: 'JP_AUTOFILL_RUN',
        username: json.data.username || '',
        password: json.data.password || ''
      }).catch(() => {});
    } finally {
      clearTimeout(timer);
    }
  } catch {}
}

if (chrome.action && chrome.action.onClicked) {
  chrome.action.onClicked.addListener((tab) => {
    if (tab && tab.id) triggerTranslateToggle(tab.id);
  });
}

chrome.contextMenus.onClicked.addListener((info, tab) => {
  if (!tab || !tab.id) return;
  if (info.menuItemId === 'jp-autopaste') {
    triggerAutopaste(tab.id);
  } else if (info.menuItemId === 'jp-autofill') {
    triggerAutofill(tab);
  } else if (info.menuItemId === 'jp-translate-toggle') {
    triggerTranslateToggle(tab.id);
  } else if (info.menuItemId === 'jp-translate-mode') {
    triggerTranslateModeSwitch(tab.id);
  } else if (info.menuItemId === 'jp-translate-selection' && info.selectionText) {
    triggerTranslateSelection(tab.id, info.selectionText);
  }
});

chrome.commands.onCommand.addListener((command) => {
  chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
    if (!tabs || !tabs[0] || !tabs[0].id) return;
    if (command === 'autopaste') {
      triggerAutopaste(tabs[0].id);
    } else if (command === 'toggle-translate') {
      triggerTranslateToggle(tabs[0].id);
    }
  });
});

// Dedicated long-lived Port handler for page translation (immune to MV3 one-shot sendMessage port closure)
chrome.runtime.onConnect.addListener((port) => {
  if (!port || port.name !== 'jp-tr') return;
  port.onMessage.addListener((msg) => {
    if (!msg || msg.type !== 'JP_TRANSLATE_BATCH') return;
    const reqId = msg.reqId;
    const texts = Array.isArray(msg.texts) ? msg.texts.map((s) => String(s || '')) : [];
    if (texts.length === 0) {
      try { port.postMessage({ reqId, ok: true, translations: [], engine: 'empty' }); } catch {}
      return;
    }
    translateTexts(texts, msg.targetLang, msg.engine)
      .then((res) => {
        try { port.postMessage(Object.assign({ reqId }, res)); } catch {}
      })
      .catch((err) => {
        try { port.postMessage({ reqId, ok: false, error: String(err && err.message ? err.message : err) }); } catch {}
      });
  });
});

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg && msg.type === 'JP_GET_CFG') {
    // Only send non-sensitive page flags to content scripts (never expose helperNonce, openApiPort, or password)
    loadCfg().then(async (c) => {
      const translate = await fetchLiveTranslateConfig(c);
      sendResponse({
        disableAutoplay: Boolean(c.disableAutoplay),
        abortImageMaxSizeKb: Number(c.abortImageMaxSizeKb || 0),
        translate
      });
    });
    return true;
  }
  if (msg && msg.type === 'JP_TRANSLATE_BATCH') {
    const texts = Array.isArray(msg.texts) ? msg.texts.map((s) => String(s || '')) : [];
    if (texts.length === 0) {
      sendResponse({ ok: true, translations: [], engine: 'empty' });
      return false;
    }
    translateTexts(texts, msg.targetLang, msg.engine)
      .then((res) => sendResponse(res))
      .catch((err) => sendResponse({ ok: false, error: String(err && err.message ? err.message : err) }));
    return true;
  }
});

let boundsTimer = null;
if (chrome.windows && chrome.windows.onBoundsChanged) {
  chrome.windows.onBoundsChanged.addListener((win) => {
    if (!win || win.state !== 'normal') return;
    if (boundsTimer) clearTimeout(boundsTimer);
    boundsTimer = setTimeout(async () => {
      const c = await loadCfg();
      if (!c.rememberBounds || !c.envId || !c.openApiPort || !c.helperNonce) return;
      if (!win.width || !win.height || win.width < 320 || win.height < 240) return;
      try {
        await fetch(`http://127.0.0.1:${c.openApiPort}/browser/bounds`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'x-jp-helper-nonce': c.helperNonce
          },
          body: JSON.stringify({
            id: c.envId,
            left: win.left || 0,
            top: win.top || 0,
            width: win.width,
            height: win.height
          })
        });
      } catch {}
    }, 900);
  });
}
"#;

    let content_js = r#"(function () {
  let lastUserGesture = 0;

  function setNativeValue(el, value) {
    const proto = el.tagName === 'TEXTAREA'
      ? window.HTMLTextAreaElement.prototype
      : window.HTMLInputElement.prototype;
    const desc = Object.getOwnPropertyDescriptor(proto, 'value');
    if (desc && desc.set) desc.set.call(el, value);
    else el.value = value;
  }

  async function humanType(el, text) {
    if (!el || !text) return;
    el.focus();
    const isContentEditable = el.isContentEditable;
    for (const ch of text) {
      el.dispatchEvent(new KeyboardEvent('keydown', { key: ch, bubbles: true }));
      if (isContentEditable) {
        document.execCommand('insertText', false, ch);
      } else {
        const start = typeof el.selectionStart === 'number' ? el.selectionStart : (el.value || '').length;
        const end = typeof el.selectionEnd === 'number' ? el.selectionEnd : start;
        const cur = el.value || '';
        const next = cur.slice(0, start) + ch + cur.slice(end);
        setNativeValue(el, next);
        try { el.setSelectionRange(start + ch.length, start + ch.length); } catch {}
        el.dispatchEvent(new InputEvent('input', { data: ch, inputType: 'insertText', bubbles: true }));
      }
      el.dispatchEvent(new KeyboardEvent('keyup', { key: ch, bubbles: true }));
      const delay = 35 + Math.floor(Math.random() * 50);
      await new Promise((r) => setTimeout(r, delay));
    }
    el.dispatchEvent(new Event('change', { bubbles: true }));
  }

  // ==================== Global Page Translation Engine ====================
  const SKIP_TAGS = new Set([
    'SCRIPT', 'STYLE', 'NOSCRIPT', 'CODE', 'PRE', 'TEXTAREA', 'INPUT',
    'SELECT', 'OPTION', 'SVG', 'MATH', 'CANVAS', 'IFRAME', 'AUDIO', 'VIDEO', 'KBD', 'SAMP', 'VAR'
  ]);
  const BLOCK_TAGS = new Set([
    'P', 'DIV', 'LI', 'H1', 'H2', 'H3', 'H4', 'H5', 'H6', 'BLOCKQUOTE', 'ARTICLE',
    'SECTION', 'DD', 'DT', 'FIGCAPTION', 'TD', 'TH', 'SUMMARY', 'HEADER', 'FOOTER'
  ]);
  const LANG_OPTIONS = [
    ['zh-CN', '简体中文'],
    ['zh-TW', '繁體中文'],
    ['en', 'English'],
    ['ja', '日本語'],
    ['ko', '한국어'],
    ['de', 'Deutsch'],
    ['fr', 'Français'],
    ['es', 'Español']
  ];

  const trState = {
    enabled: true,
    autoTranslate: false,
    targetLang: 'zh-CN',
    mode: 'bilingual', // 'bilingual' | 'replace'
    showFloating: true,
    active: false,
    busy: false,
    hiddenWidget: false,
    observer: null,
    mutationTimer: null,
    originalTitle: null,
    replacedNodes: new Map(), // Text -> original string
    insertedBilingual: new Set(), // inserted <font> elements
    translatedNodes: new WeakSet(),
    memCache: new Map(), // `${lang}::${orig}` -> translated
    ui: null
  };

  function isSkippableElement(el) {
    if (!el || el.nodeType !== 1) return true;
    if (el.id === 'jp-tr-widget-host' || el.id === 'jp-tr-popup-host') return true;
    if (SKIP_TAGS.has(el.tagName)) return true;
    if (el.isContentEditable) return true;
    if (el.getAttribute && el.getAttribute('translate') === 'no') return true;
    if (el.classList && (el.classList.contains('notranslate') || el.classList.contains('jp-tr-bi'))) return true;
    return false;
  }

  function isTranslatableText(raw) {
    const s = raw.trim();
    if (s.length < 2) return false;
    if (/^[\d\s.,:%$€£¥+\-*/=<>()[\]{}|\\/_#@!?&^~`'"·•—–]+$/.test(s)) return false;
    if (/^(https?:\/\/|www\.|mailto:)/i.test(s)) return false;
    return true;
  }

  function textMatchesTargetLang(sample, targetLang) {
    if (!sample) return false;
    const tl = String(targetLang || 'zh-CN').toLowerCase();
    const len = sample.length;
    if (len < 12) return false;
    if (tl.startsWith('zh')) {
      const cjk = (sample.match(/[\u4e00-\u9fff]/g) || []).length;
      return cjk / len > 0.28;
    }
    if (tl.startsWith('ja')) {
      const kana = (sample.match(/[\u3040-\u30ff]/g) || []).length;
      return kana / len > 0.12;
    }
    if (tl.startsWith('ko')) {
      const hangul = (sample.match(/[\uac00-\ud7af]/g) || []).length;
      return hangul / len > 0.2;
    }
    if (tl.startsWith('ru')) {
      const cyr = (sample.match(/[\u0400-\u04ff]/g) || []).length;
      return cyr / len > 0.35;
    }
    if (tl.startsWith('en')) {
      const htmlLang = (document.documentElement.lang || '').toLowerCase();
      if (htmlLang.startsWith('en')) return true;
      const nonAscii = (sample.match(/[^\x00-\x7f]/g) || []).length;
      return nonAscii / len < 0.05;
    }
    return false;
  }

  function shouldAutoTranslatePage() {
    const htmlLang = (document.documentElement.lang || '').toLowerCase();
    const tl = trState.targetLang.toLowerCase();
    if (tl.startsWith('zh') && (htmlLang === 'zh' || htmlLang.startsWith('zh-cn') || htmlLang.startsWith('zh-hans'))) {
      return false;
    }
    if (tl === 'zh-tw' && (htmlLang.startsWith('zh-tw') || htmlLang.startsWith('zh-hant') || htmlLang.startsWith('zh-hk'))) {
      return false;
    }
    const bodyText = ((document.body && document.body.innerText) || '').slice(0, 600).replace(/\s+/g, ' ').trim();
    if (bodyText.length < 20) return false;
    return !textMatchesTargetLang(bodyText, trState.targetLang);
  }

  function collectTextNodes(root) {
    const nodes = [];
    if (!root) return nodes;
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, {
      acceptNode(node) {
        if (!node || !node.nodeValue || trState.translatedNodes.has(node)) return NodeFilter.FILTER_REJECT;
        if (!isTranslatableText(node.nodeValue)) return NodeFilter.FILTER_REJECT;
        let cur = node.parentElement;
        while (cur) {
          if (isSkippableElement(cur)) return NodeFilter.FILTER_REJECT;
          cur = cur.parentElement;
        }
        return NodeFilter.FILTER_ACCEPT;
      }
    });
    let n;
    while ((n = walker.nextNode())) {
      nodes.push(n);
      if (nodes.length >= 1200) break;
    }
    return nodes;
  }

  let trPort = null;
  let trReqSeq = 0;
  const trPending = new Map();

  function getTranslatePort() {
    if (trPort) return trPort;
    const port = chrome.runtime.connect({ name: 'jp-tr' });
    port.onMessage.addListener((resp) => {
      if (!resp || resp.reqId === undefined) return;
      const entry = trPending.get(resp.reqId);
      if (entry) {
        trPending.delete(resp.reqId);
        clearTimeout(entry.timer);
        entry.resolve(resp);
      }
    });
    port.onDisconnect.addListener(() => {
      if (trPort === port) trPort = null;
      for (const [id, entry] of trPending.entries()) {
        clearTimeout(entry.timer);
        trPending.delete(id);
        entry.resolve({ ok: false, error: '__PORT_DISCONNECTED__' });
      }
    });
    trPort = port;
    return port;
  }

  function sendMessageTranslate(texts, attempt) {
    const tries = attempt || 0;
    return new Promise((resolve) => {
      let settled = false;
      const timer = setTimeout(() => {
        if (!settled) {
          settled = true;
          resolve({ ok: false, error: '翻译请求超时，请检查网络或切换 Bing/Google 引擎' });
        }
      }, 20000);
      try {
        chrome.runtime.sendMessage(
          { type: 'JP_TRANSLATE_BATCH', texts, targetLang: trState.targetLang },
          (resp) => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            const lastErr = chrome.runtime.lastError;
            if (lastErr || !resp) {
              if (tries < 1) {
                setTimeout(() => sendMessageTranslate(texts, tries + 1).then(resolve), 300);
              } else {
                resolve({ ok: false, error: '扩展翻译通道暂时繁忙，请稍后重试' });
              }
              return;
            }
            resolve(resp);
          }
        );
      } catch (e) {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          resolve({ ok: false, error: String(e && e.message ? e.message : e) });
        }
      }
    });
  }

  function requestBatchTranslate(texts, attempt) {
    const tries = attempt || 0;
    return new Promise((resolve) => {
      try {
        const port = getTranslatePort();
        const reqId = ++trReqSeq;
        const timer = setTimeout(() => {
          if (trPending.has(reqId)) {
            trPending.delete(reqId);
            resolve({ ok: false, error: '翻译请求超时，请检查网络或切换 Bing/Google 引擎' });
          }
        }, 20000);
        trPending.set(reqId, {
          timer,
          resolve: (resp) => {
            if (resp && resp.error === '__PORT_DISCONNECTED__') {
              // Automatically wake MV3 Service Worker via sendMessage fallback instead of failing
              if (tries < 1) {
                sendMessageTranslate(texts, 0).then(resolve);
              } else {
                resolve({ ok: false, error: '扩展翻译通道暂时繁忙，请稍后重试' });
              }
            } else {
              resolve(resp);
            }
          }
        });
        port.postMessage({
          type: 'JP_TRANSLATE_BATCH',
          reqId,
          texts,
          targetLang: trState.targetLang
        });
      } catch (_) {
        trPort = null;
        sendMessageTranslate(texts, 0).then(resolve);
      }
    });
  }

  function ensureBilingualStyle() {
    if (document.getElementById('jp-tr-bi-style')) return;
    const style = document.createElement('style');
    style.id = 'jp-tr-bi-style';
    style.textContent =
      'font.jp-tr-bi{display:inline;color:inherit;opacity:0.88;border-bottom:1px dashed rgba(37,99,235,0.45);}' +
      'font.jp-tr-bi.jp-tr-block{display:block;margin-top:3px;font-size:0.95em;line-height:1.45;}';
    (document.head || document.documentElement).appendChild(style);
  }

  function applyTranslationToNode(node, origRaw, translated) {
    if (!node || !node.parentNode || !translated) return;
    const trimmedOrig = origRaw.trim();
    if (!trimmedOrig || translated.trim() === trimmedOrig) {
      trState.translatedNodes.add(node);
      return;
    }
    const lead = origRaw.match(/^\s*/)[0];
    const trail = origRaw.match(/\s*$/)[0];
    if (trState.mode === 'replace') {
      if (!trState.replacedNodes.has(node)) {
        trState.replacedNodes.set(node, origRaw);
      }
      node.nodeValue = lead + translated + trail;
      trState.translatedNodes.add(node);
    } else {
      ensureBilingualStyle();
      const parent = node.parentElement;
      const isBlock = Boolean(parent && BLOCK_TAGS.has(parent.tagName) && trimmedOrig.length >= 24);
      const bi = document.createElement('font');
      bi.className = isBlock ? 'jp-tr-bi jp-tr-block' : 'jp-tr-bi';
      bi.setAttribute('translate', 'no');
      bi.textContent = isBlock ? translated : ' (' + translated + ')';
      node.parentNode.insertBefore(bi, node.nextSibling);
      trState.insertedBilingual.add(bi);
      trState.translatedNodes.add(node);
    }
  }

  function restorePage() {
    if (trState.observer) {
      trState.observer.disconnect();
      trState.observer = null;
    }
    if (trState.mutationTimer) {
      clearTimeout(trState.mutationTimer);
      trState.mutationTimer = null;
    }
    for (const [node, orig] of trState.replacedNodes.entries()) {
      try {
        if (node && node.parentNode) node.nodeValue = orig;
      } catch {}
    }
    trState.replacedNodes.clear();
    for (const el of trState.insertedBilingual) {
      try { el.remove(); } catch {}
    }
    trState.insertedBilingual.clear();
    trState.translatedNodes = new WeakSet();
    if (trState.originalTitle !== null) {
      document.title = trState.originalTitle;
      trState.originalTitle = null;
    }
    trState.active = false;
    trState.busy = false;
    updateWidgetUI();
  }

  async function translateNodes(nodes) {
    if (!nodes.length) return;
    // Deduplicate strings within this pass
    const groups = new Map(); // trimmed -> Array<{node, origRaw}>
    for (const node of nodes) {
      const origRaw = node.nodeValue || '';
      const key = origRaw.trim();
      if (!key) continue;
      const cacheKey = trState.targetLang + '::' + key;
      if (trState.memCache.has(cacheKey)) {
        applyTranslationToNode(node, origRaw, trState.memCache.get(cacheKey));
        continue;
      }
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key).push({ node, origRaw });
    }
    const uniqueKeys = Array.from(groups.keys());
    const BATCH = 16;
    let translatedCount = 0;
    for (let i = 0; i < uniqueKeys.length; i += BATCH) {
      if (!trState.active) return translatedCount;
      const slice = uniqueKeys.slice(i, i + BATCH);
      const resp = await requestBatchTranslate(slice);
      if (!trState.active) return translatedCount;
      if (!resp || !resp.ok || !Array.isArray(resp.translations)) {
        if (translatedCount === 0 && trState.replacedNodes.size === 0 && trState.insertedBilingual.size === 0) {
          trState.active = false;
        }
        showToast('翻译失败：' + ((resp && resp.error) || '网络异常'));
        break;
      }
      for (let j = 0; j < slice.length; j++) {
        const k = slice[j];
        const tr = resp.translations[j];
        if (!tr) continue;
        trState.memCache.set(trState.targetLang + '::' + k, tr);
        const targets = groups.get(k) || [];
        for (const item of targets) {
          applyTranslationToNode(item.node, item.origRaw, tr);
          translatedCount++;
        }
      }
    }
    return translatedCount;
  }

  function startDynamicObserver() {
    if (trState.observer || !document.body) return;
    const pendingRoots = new Set();
    trState.observer = new MutationObserver((mutations) => {
      if (!trState.active) return;
      for (const m of mutations) {
        for (const added of m.addedNodes) {
          if (added.nodeType === 1 && !isSkippableElement(added)) {
            pendingRoots.add(added);
          } else if (added.nodeType === 3 && added.parentElement && !isSkippableElement(added.parentElement)) {
            pendingRoots.add(added.parentElement);
          }
        }
      }
      if (pendingRoots.size === 0) return;
      if (trState.mutationTimer) clearTimeout(trState.mutationTimer);
      trState.mutationTimer = setTimeout(async () => {
        if (!trState.active) return;
        const batch = [];
        for (const r of pendingRoots) {
          if (document.contains(r)) {
            batch.push(...collectTextNodes(r));
          }
        }
        pendingRoots.clear();
        if (batch.length > 0) {
          await translateNodes(batch);
        }
      }, 450);
    });
    trState.observer.observe(document.body, { childList: true, subtree: true });
  }

  async function translatePage() {
    if (!document.body) return;
    trState.active = true;
    trState.busy = true;
    updateWidgetUI();
    try {
      if (document.title && trState.originalTitle === null && isTranslatableText(document.title)) {
        trState.originalTitle = document.title;
        const titleResp = await requestBatchTranslate([document.title]);
        if (trState.active && titleResp && titleResp.ok && titleResp.translations && titleResp.translations[0]) {
          document.title = titleResp.translations[0];
        }
      }
      const nodes = collectTextNodes(document.body);
      await translateNodes(nodes);
      if (trState.active) {
        startDynamicObserver();
      }
    } finally {
      trState.busy = false;
      updateWidgetUI();
    }
  }

  async function toggleTranslate() {
    if (trState.active) {
      restorePage();
    } else {
      await translatePage();
    }
  }

  async function switchMode(nextMode) {
    const targetMode = nextMode || (trState.mode === 'bilingual' ? 'replace' : 'bilingual');
    if (trState.mode === targetMode && trState.active) return;
    const wasActive = trState.active;
    if (wasActive) restorePage();
    trState.mode = targetMode;
    updateWidgetUI();
    showToast('已切换为：' + (trState.mode === 'bilingual' ? '双语对照' : '整页替换'));
    if (wasActive) await translatePage();
  }

  async function switchTargetLang(nextLang) {
    if (!nextLang || nextLang === trState.targetLang) return;
    const wasActive = trState.active;
    if (wasActive) restorePage();
    trState.targetLang = nextLang;
    updateWidgetUI();
    if (wasActive) await translatePage();
  }

  // ==================== Closed Shadow DOM UI (Floating Ball + Toast + Selection Popup) ====================
  function showToast(text) {
    if (!document.body) return;
    const existing = document.getElementById('jp-tr-toast-host');
    if (existing) existing.remove();
    const host = document.createElement('div');
    host.id = 'jp-tr-toast-host';
    host.setAttribute('translate', 'no');
    const shadow = host.attachShadow({ mode: 'closed' });
    shadow.innerHTML =
      '<style>.t{position:fixed;right:20px;bottom:74px;z-index:2147483647;background:#0f172a;color:#f8fafc;' +
      'padding:8px 14px;border-radius:10px;font:13px/1.4 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;' +
      'box-shadow:0 8px 24px rgba(15,23,42,.28);max-width:320px;}</style><div class="t"></div>';
    shadow.querySelector('.t').textContent = text;
    document.body.appendChild(host);
    setTimeout(() => { try { host.remove(); } catch {} }, 2600);
  }

  async function showSelectionPopup(rawText) {
    const clean = String(rawText || '').trim();
    if (!clean || !document.body) return;
    const prev = document.getElementById('jp-tr-popup-host');
    if (prev) prev.remove();
    const host = document.createElement('div');
    host.id = 'jp-tr-popup-host';
    host.setAttribute('translate', 'no');
    const shadow = host.attachShadow({ mode: 'closed' });
    shadow.innerHTML =
      '<style>' +
      '.card{position:fixed;right:20px;bottom:78px;z-index:2147483647;width:360px;max-width:calc(100vw - 32px);' +
      'background:#ffffff;color:#0f172a;border:1px solid #e2e8f0;border-radius:12px;' +
      'box-shadow:0 16px 36px rgba(15,23,42,.18);font:13px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;overflow:hidden;}' +
      '.hd{display:flex;align-items:center;justify-content:space-between;padding:9px 12px;background:#f8fafc;border-bottom:1px solid #e2e8f0;font-weight:600;}' +
      '.bd{padding:12px;max-height:280px;overflow:auto;}' +
      '.orig{font-size:12px;color:#64748b;margin-bottom:8px;padding-bottom:8px;border-bottom:1px dashed #e2e8f0;white-space:pre-wrap;word-break:break-word;}' +
      '.res{font-size:13.5px;color:#0f172a;white-space:pre-wrap;word-break:break-word;}' +
      '.ft{display:flex;justify-content:flex-end;gap:8px;padding:8px 12px;background:#f8fafc;border-top:1px solid #e2e8f0;}' +
      'button{border:1px solid #cbd5e1;background:#fff;color:#334155;border-radius:6px;padding:4px 10px;font-size:12px;cursor:pointer;}' +
      'button.pri{background:#2563eb;border-color:#2563eb;color:#fff;}' +
      '</style>' +
      '<div class="card">' +
      '<div class="hd"><span>🌐 JiePower 划词翻译</span><button class="cls">关闭</button></div>' +
      '<div class="bd"><div class="orig"></div><div class="res">翻译中...</div></div>' +
      '<div class="ft"><button class="pri cpy">复制译文</button></div>' +
      '</div>';
    shadow.querySelector('.orig').textContent = clean.slice(0, 600);
    const resEl = shadow.querySelector('.res');
    shadow.querySelector('.cls').onclick = () => host.remove();
    let translatedVal = '';
    shadow.querySelector('.cpy').onclick = () => {
      if (translatedVal) {
        navigator.clipboard.writeText(translatedVal).then(() => showToast('已复制译文')).catch(() => {});
      }
    };
    document.body.appendChild(host);
    const resp = await requestBatchTranslate([clean.slice(0, 1800)]);
    if (resp && resp.ok && resp.translations && resp.translations[0]) {
      translatedVal = resp.translations[0];
      resEl.textContent = translatedVal;
    } else {
      resEl.textContent = '翻译失败：' + ((resp && resp.error) || '请检查网络或全局翻译设置');
    }
  }

  function updateWidgetUI() {
    if (!trState.ui) return;
    const { btn, modeBi, modeRep, langSel } = trState.ui;
    if (trState.busy) {
      btn.textContent = '🌐 翻译中...';
      btn.classList.add('active');
    } else if (trState.active) {
      btn.textContent = '✓ 已翻译 · 还原';
      btn.classList.add('active');
    } else {
      btn.textContent = '🌐 翻译';
      btn.classList.remove('active');
    }
    modeBi.classList.toggle('on', trState.mode === 'bilingual');
    modeRep.classList.toggle('on', trState.mode === 'replace');
    langSel.value = trState.targetLang;
  }

  function mountFloatingWidget() {
    if (!trState.enabled || !trState.showFloating || trState.hiddenWidget) return;
    if (window.top !== window.self) return;
    const mountRoot = document.documentElement || document.body;
    if (!mountRoot) return;
    if (document.getElementById('jp-tr-widget-host')) return;

    const host = document.createElement('div');
    host.id = 'jp-tr-widget-host';
    host.setAttribute('translate', 'no');
    const shadow = host.attachShadow({ mode: 'closed' });
    shadow.innerHTML =
      '<style>' +
      '.wrap{position:fixed;right:18px;bottom:26px;z-index:2147483647;display:flex;flex-direction:column;align-items:flex-end;gap:8px;' +
      'font:13px/1.3 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;}' +
      '.pill{display:inline-flex;align-items:center;gap:4px;height:36px;padding:0 14px;border-radius:999px;border:1.5px solid #2563eb;' +
      'background:rgba(255,255,255,.96);color:#1d4ed8;font-weight:600;cursor:pointer;box-shadow:0 6px 20px rgba(37,99,235,.22);backdrop-filter:blur(6px);transition:all .15s;}' +
      '.pill:hover{transform:translateY(-1px);background:#eff6ff;}' +
      '.pill.active{background:#2563eb;color:#fff;border-color:#2563eb;}' +
      '.panel{display:none;background:#fff;border:1px solid #cbd5e1;border-radius:10px;padding:10px;width:215px;box-shadow:0 12px 28px rgba(15,23,42,.18);color:#0f172a;}' +
      '.wrap:hover .panel,.panel:hover{display:block;}' +
      '.row{display:flex;gap:6px;margin-bottom:8px;}' +
      '.mbtn{flex:1;padding:5px 6px;border-radius:6px;border:1px solid #cbd5e1;background:#f8fafc;color:#334155;cursor:pointer;font-size:12px;}' +
      '.mbtn.on{background:#eff6ff;border-color:#2563eb;color:#1d4ed8;font-weight:600;}' +
      'select{width:100%;padding:5px 6px;border-radius:6px;border:1px solid #cbd5e1;background:#fff;color:#0f172a;font-size:12px;margin-bottom:6px;}' +
      '.foot{display:flex;justify-content:space-between;align-items:center;font-size:11px;color:#64748b;}' +
      '.hide{border:none;background:none;color:#64748b;cursor:pointer;font-size:11px;padding:0;text-decoration:underline;}' +
      '</style>' +
      '<div class="wrap">' +
      '  <div class="panel">' +
      '    <div class="row"><button class="mbtn bi">双语对照</button><button class="mbtn rep">整页替换</button></div>' +
      '    <select class="lang"></select>' +
      '    <div class="foot"><span>Alt+T / Ctrl+Shift+Y</span><button class="hide">本页隐藏</button></div>' +
      '  </div>' +
      '  <button class="pill" title="点击翻译当前页面或还原原文">🌐 翻译</button>' +
      '</div>';

    const btn = shadow.querySelector('.pill');
    const modeBi = shadow.querySelector('.bi');
    const modeRep = shadow.querySelector('.rep');
    const langSel = shadow.querySelector('.lang');
    const hideBtn = shadow.querySelector('.hide');

    for (const [code, label] of LANG_OPTIONS) {
      const opt = document.createElement('option');
      opt.value = code;
      opt.textContent = label;
      langSel.appendChild(opt);
    }

    btn.addEventListener('click', () => { toggleTranslate(); });
    modeBi.addEventListener('click', () => { switchMode('bilingual'); });
    modeRep.addEventListener('click', () => { switchMode('replace'); });
    langSel.addEventListener('change', (e) => { switchTargetLang(e.target.value); });
    hideBtn.addEventListener('click', () => {
      trState.hiddenWidget = true;
      host.remove();
    });

    mountRoot.appendChild(host);
    trState.ui = { btn, modeBi, modeRep, langSel };
    updateWidgetUI();
  }

  window.addEventListener('keydown', (e) => {
    if (e.altKey && !e.ctrlKey && !e.metaKey && (e.key === 't' || e.key === 'T')) {
      const ae = document.activeElement;
      if (ae && (ae.tagName === 'INPUT' || ae.tagName === 'TEXTAREA' || ae.isContentEditable)) return;
      if (!trState.enabled) return;
      e.preventDefault();
      toggleTranslate();
    }
  }, true);

  chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (!msg) return;
    if (msg.type === 'JP_AUTOPASTE') {
      const target = document.activeElement;
      if (!target) return;
      navigator.clipboard.readText().then((txt) => {
        if (txt) humanType(target, txt);
      }).catch(() => {});
    } else if (msg.type === 'JP_AUTOFILL_RUN') {
      const pwdInput = document.querySelector('input[type="password"]:not([disabled])');
      if (!pwdInput) return;
      const form = pwdInput.closest('form') || document;
      const userInput = form.querySelector('input[type="email"],input[type="text"],input[type="tel"],input[name*="user" i],input[name*="mail" i],input[name*="account" i]');
      (async () => {
        if (userInput && msg.username) {
          setNativeValue(userInput, '');
          await humanType(userInput, msg.username);
        }
        if (msg.password) {
          setNativeValue(pwdInput, '');
          await humanType(pwdInput, msg.password);
        }
      })();
    } else if (msg.type === 'JP_TRANSLATE_TOGGLE') {
      toggleTranslate();
      if (sendResponse) sendResponse({ ok: true, active: trState.active });
    } else if (msg.type === 'JP_TRANSLATE_SWITCH_MODE') {
      switchMode(msg.mode);
      if (sendResponse) sendResponse({ ok: true, mode: trState.mode });
    } else if (msg.type === 'JP_TRANSLATE_SET_LANG' && msg.targetLang) {
      switchTargetLang(msg.targetLang);
      if (sendResponse) sendResponse({ ok: true, targetLang: trState.targetLang });
    } else if (msg.type === 'JP_TRANSLATE_GET_STATE') {
      if (sendResponse) {
        sendResponse({
          active: trState.active,
          busy: trState.busy,
          mode: trState.mode,
          targetLang: trState.targetLang,
          enabled: trState.enabled
        });
      }
    } else if (msg.type === 'JP_TRANSLATE_SELECTION' && msg.text) {
      showSelectionPopup(msg.text);
    }
  });

  function bootstrapHelper(attempt) {
    chrome.runtime.sendMessage({ type: 'JP_GET_CFG' }, (cfg) => {
      if (chrome.runtime.lastError || !cfg) {
        if (attempt < 2) {
          setTimeout(() => bootstrapHelper(attempt + 1), 600);
        } else {
          // Fallback: mount default floating ball even if SW message raced on startup
          mountFloatingWidget();
        }
        return;
      }

      // 1. Suppress un-interacted media autoplay using WeakSet (zero DOM attribute pollution)
      if (cfg.disableAutoplay) {
        const guardedMedia = new WeakSet();
        for (const ev of ['pointerdown', 'mousedown', 'keydown', 'touchstart']) {
          window.addEventListener(ev, () => { lastUserGesture = performance.now(); }, true);
        }
        const guardMedia = (el) => {
          if (!el || guardedMedia.has(el)) return;
          guardedMedia.add(el);
          el.autoplay = false;
          el.addEventListener('play', () => {
            if (performance.now() - lastUserGesture > 1500) {
              try { el.pause(); } catch {}
            }
          }, true);
        };
        document.querySelectorAll('video,audio').forEach(guardMedia);
        new MutationObserver(() => {
          document.querySelectorAll('video,audio').forEach(guardMedia);
        }).observe(document.documentElement, { childList: true, subtree: true });
      }

      // 2. Oversized image threshold guard (KB)
      if (cfg.abortImageMaxSizeKb && cfg.abortImageMaxSizeKb > 0 && window.PerformanceObserver) {
        const limitBytes = cfg.abortImageMaxSizeKb * 1024;
        try {
          new PerformanceObserver((list) => {
            for (const entry of list.getEntries()) {
              if (entry.initiatorType === 'img' && entry.transferSize > limitBytes) {
                document.querySelectorAll('img').forEach((img) => {
                  if (img.currentSrc === entry.name || img.src === entry.name) {
                    img.removeAttribute('src');
                    img.removeAttribute('srcset');
                  }
                });
              }
            }
          }).observe({ type: 'resource', buffered: true });
        } catch {}
      }

      // 3. Global Page Translation bootstrap
      if (cfg.translate) {
        trState.enabled = cfg.translate.enabled !== false;
        trState.autoTranslate = Boolean(cfg.translate.autoTranslate);
        trState.targetLang = cfg.translate.targetLang || 'zh-CN';
        trState.mode = cfg.translate.mode === 'replace' ? 'replace' : 'bilingual';
        trState.showFloating = cfg.translate.showFloating !== false;
        if (trState.enabled) {
          mountFloatingWidget();
          if (trState.autoTranslate) {
            const tryAuto = (retry) => {
              if (trState.active || !trState.enabled) return;
              const bodyText = ((document.body && document.body.innerText) || '').replace(/\s+/g, ' ').trim();
              if (bodyText.length < 20 && retry < 3) {
                setTimeout(() => tryAuto(retry + 1), 1000);
                return;
              }
              if (shouldAutoTranslatePage()) {
                translatePage();
              }
            };
            setTimeout(() => tryAuto(0), 800);
          }
        }
      }
    });
  }

  bootstrapHelper(0);
})();
"#;

    let popup_html = r#"<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<style>
  body { margin: 0; padding: 14px; width: 260px; font: 13px/1.45 -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; color: #0f172a; background: #ffffff; }
  .hd { display: flex; align-items: center; justify-content: space-between; margin-bottom: 12px; }
  .title { font-weight: 700; font-size: 14px; color: #1d4ed8; }
  .tag { font-size: 11px; padding: 2px 7px; border-radius: 999px; background: #eff6ff; color: #2563eb; font-weight: 600; }
  .pri { width: 100%; height: 36px; border: none; border-radius: 8px; background: #2563eb; color: #fff; font-weight: 600; font-size: 13px; cursor: pointer; margin-bottom: 10px; }
  .pri:hover { background: #1d4ed8; }
  .pri.restore { background: #0f172a; }
  .lbl { font-size: 11.5px; color: #64748b; margin-bottom: 5px; display: block; }
  .row { display: flex; gap: 6px; margin-bottom: 10px; }
  .seg { flex: 1; height: 30px; border: 1px solid #cbd5e1; background: #f8fafc; color: #334155; border-radius: 7px; cursor: pointer; font-size: 12px; }
  .seg.on { background: #eff6ff; border-color: #2563eb; color: #1d4ed8; font-weight: 600; }
  select { width: 100%; height: 32px; border: 1px solid #cbd5e1; border-radius: 7px; padding: 0 8px; margin-bottom: 10px; font-size: 12.5px; }
  .tip { font-size: 11px; color: #64748b; background: #f8fafc; border-radius: 7px; padding: 7px 9px; line-height: 1.5; }
</style>
</head>
<body>
  <div class="hd"><span class="title">🌐 JiePower 全局翻译</span><span class="tag" id="badge">就绪</span></div>
  <button class="pri" id="toggleBtn">翻译当前页面</button>
  <span class="lbl">显示模式</span>
  <div class="row">
    <button class="seg on" id="modeBi">双语对照</button>
    <button class="seg" id="modeRep">整页替换</button>
  </div>
  <span class="lbl">目标语言</span>
  <select id="langSel">
    <option value="zh-CN">简体中文 (zh-CN)</option>
    <option value="zh-TW">繁體中文 (zh-TW)</option>
    <option value="en">English (en)</option>
    <option value="ja">日本語 (ja)</option>
    <option value="ko">한국어 (ko)</option>
    <option value="de">Deutsch (de)</option>
    <option value="fr">Français (fr)</option>
    <option value="es">Español (es)</option>
  </select>
  <div class="tip" id="tip">快捷键：<b>Alt+T</b> 或 <b>Ctrl+Shift+Y</b><br/>选中文本后右键可进行划词翻译。</div>
  <script src="popup.js"></script>
</body>
</html>
"#;

    let popup_js = r#"async function activeTabId() {
  const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
  return tabs && tabs[0] ? tabs[0].id : null;
}

function renderState(st) {
  const btn = document.getElementById('toggleBtn');
  const badge = document.getElementById('badge');
  const bi = document.getElementById('modeBi');
  const rep = document.getElementById('modeRep');
  const lang = document.getElementById('langSel');
  if (!st) {
    badge.textContent = '仅网页可用';
    btn.textContent = '请先打开 http/https 网页';
    btn.disabled = true;
    return;
  }
  btn.disabled = false;
  if (st.busy) {
    btn.textContent = '正在翻译中...（点击取消）';
    btn.classList.add('restore');
    badge.textContent = '翻译中';
  } else if (st.active) {
    btn.textContent = '还原页面原文';
    btn.classList.add('restore');
    badge.textContent = '已翻译';
  } else {
    btn.textContent = '翻译当前页面';
    btn.classList.remove('restore');
    badge.textContent = '未翻译';
  }
  bi.classList.toggle('on', st.mode !== 'replace');
  rep.classList.toggle('on', st.mode === 'replace');
  if (st.targetLang) lang.value = st.targetLang;
}

async function init() {
  const tabId = await activeTabId();
  if (!tabId) { renderState(null); return; }
  chrome.tabs.sendMessage(tabId, { type: 'JP_TRANSLATE_GET_STATE' }, (resp) => {
    if (chrome.runtime.lastError || !resp) {
      renderState(null);
      return;
    }
    renderState(resp);
  });

  document.getElementById('toggleBtn').addEventListener('click', () => {
    chrome.tabs.sendMessage(tabId, { type: 'JP_TRANSLATE_TOGGLE' }, () => {
      window.close();
    });
  });
  document.getElementById('modeBi').addEventListener('click', () => {
    chrome.tabs.sendMessage(tabId, { type: 'JP_TRANSLATE_SWITCH_MODE', mode: 'bilingual' }, () => {
      document.getElementById('modeBi').classList.add('on');
      document.getElementById('modeRep').classList.remove('on');
    });
  });
  document.getElementById('modeRep').addEventListener('click', () => {
    chrome.tabs.sendMessage(tabId, { type: 'JP_TRANSLATE_SWITCH_MODE', mode: 'replace' }, () => {
      document.getElementById('modeRep').classList.add('on');
      document.getElementById('modeBi').classList.remove('on');
    });
  });
  document.getElementById('langSel').addEventListener('change', (e) => {
    chrome.tabs.sendMessage(tabId, { type: 'JP_TRANSLATE_SET_LANG', targetLang: e.target.value });
  });
}

init();
"#;

    fs::write(ext_dir.join("manifest.json"), serde_json::to_vec_pretty(&manifest).ok()?).ok()?;
    fs::write(ext_dir.join("config.json"), serde_json::to_vec_pretty(&config_json).ok()?).ok()?;
    fs::write(ext_dir.join("background.js"), background_js).ok()?;
    fs::write(ext_dir.join("content_script.js"), content_js).ok()?;
    fs::write(ext_dir.join("popup.html"), popup_html).ok()?;
    fs::write(ext_dir.join("popup.js"), popup_js).ok()?;

    Some(ext_dir.to_string_lossy().to_string())
}

/// Full RFC-4180 CSV document parser supporting multi-line quoted fields & escaped quotes.
pub fn parse_csv_records(text: &str) -> Vec<Vec<String>> {
    let mut records: Vec<Vec<String>> = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    cur.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                cur.push(ch);
            }
        } else {
            match ch {
                '"' => in_quotes = true,
                ',' => row.push(std::mem::take(&mut cur)),
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    row.push(std::mem::take(&mut cur));
                    if row.iter().any(|c| !c.trim().is_empty()) {
                        records.push(std::mem::take(&mut row));
                    } else {
                        row.clear();
                    }
                }
                '\n' => {
                    row.push(std::mem::take(&mut cur));
                    if row.iter().any(|c| !c.trim().is_empty()) {
                        records.push(std::mem::take(&mut row));
                    } else {
                        row.clear();
                    }
                }
                _ => cur.push(ch),
            }
        }
    }
    if !cur.is_empty() || !row.is_empty() {
        row.push(cur);
        if row.iter().any(|c| !c.trim().is_empty()) {
            records.push(row);
        }
    }
    records
}

/// CSV cell escaper with Excel/WPS formula-injection neutralization (`=`, `+`, `-`, `@`, `\t`, `\r`).
pub fn csv_escape(s: &str) -> String {
    let safe = match s.chars().next() {
        Some('=' | '+' | '-' | '@' | '\t' | '\r') => format!("'{s}"),
        _ => s.to_string(),
    };
    if safe.contains(',') || safe.contains('"') || safe.contains('\n') || safe.contains('\r') {
        format!("\"{}\"", safe.replace('"', "\"\""))
    } else {
        safe
    }
}

/// Install a browser extension from either an unpacked directory or a `.zip` archive into
/// `<app_data_dir>/shared_extensions/<id>/` and return `(id, manifest_name, resolved_dir)`.
pub fn install_extension_source(
    app_data_dir: &Path,
    source_path: &str,
) -> Result<(String, String, PathBuf), String> {
    let src = PathBuf::from(source_path.trim());
    if !src.exists() {
        return Err("扩展路径不存在".into());
    }
    let ext_id = Uuid::new_v4().simple().to_string()[..10].to_string();
    let target_dir = if src.is_dir() {
        if !src.join("manifest.json").exists() {
            return Err("所选目录缺少 manifest.json（请选择解压后的扩展根目录）".into());
        }
        src
    } else {
        let lower = src.to_string_lossy().to_ascii_lowercase();
        if !lower.ends_with(".zip") {
            return Err("仅支持解压后的扩展目录或 .zip 压缩包".into());
        }
        let dest = app_data_dir.join("shared_extensions").join(&ext_id);
        fs::create_dir_all(&dest).map_err(|e| e.to_string())?;
        if let Err(err) = crate::safe_extract_zip(&src, &dest, 3000, 200 * 1024 * 1024) {
            let _ = fs::remove_dir_all(&dest);
            return Err(format!("解压 .zip 扩展包失败或触发安全拦截: {err}"));
        }
        match find_manifest_dir(&dest) {
            Some(dir) => dir,
            None => {
                let _ = fs::remove_dir_all(&dest);
                return Err("压缩包内未找到 manifest.json".into());
            }
        }
    };

    let manifest_raw = fs::read_to_string(target_dir.join("manifest.json")).unwrap_or_default();
    let manifest: Value = serde_json::from_str(&manifest_raw).unwrap_or_else(|_| json!({}));
    let raw_name = manifest
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let name = if raw_name.is_empty() || raw_name.starts_with("__MSG_") {
        target_dir
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("自定义扩展")
            .to_string()
    } else {
        raw_name
    };
    Ok((ext_id, name, target_dir))
}

fn find_manifest_dir(root: &Path) -> Option<PathBuf> {
    if root.join("manifest.json").exists() {
        return Some(root.to_path_buf());
    }
    if let Ok(entries) = fs::read_dir(root) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() && p.join("manifest.json").exists() {
                return Some(p);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_multiline_and_formula_escape() {
        let raw = "name,notes\r\n\"win-1\",\"line1\nline2, \"\"quoted\"\"\"\r\nwin-2,simple";
        let rows = parse_csv_records(raw);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[1][0], "win-1");
        assert_eq!(rows[1][1], "line1\nline2, \"quoted\"");
        assert_eq!(rows[2][0], "win-2");

        assert_eq!(csv_escape("=CMD|' /C calc'!A0"), "'=CMD|' /C calc'!A0");
        assert_eq!(csv_escape("+123"), "'+123");
        assert_eq!(csv_escape("@SUM(A1)"), "'@SUM(A1)");
        assert_eq!(csv_escape("hello,world"), "\"hello,world\"");
    }

    #[test]
    fn html_escape_covers_single_quote() {
        assert_eq!(
            escape_html("<script>'x'&\"y\"</script>"),
            "&lt;script&gt;&#x27;x&#x27;&amp;&quot;y&quot;&lt;/script&gt;"
        );
    }

    #[test]
    fn helper_extension_and_interactive_start_page_work() {
        let dir = std::env::temp_dir().join(format!("jiepower-wt-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let env = json!({
            "id": "env-test-1",
            "name": "Shop US-01",
            "group": "US",
            "platform": "https://sellercentral.amazon.com/login",
            "accountUsername": "seller@example.com",
            "accountPassword": "secret-password",
            "twoFaSecret": "JBSWY3DPEHPK3PXP"
        });
        let fp = json!({
            "seed": 123456,
            "osType": "android",
            "mobileModel": "Pixel 8 Pro",
            "enableHelperExtension": true,
            "enableAutoFill": true,
            "rememberWindowBounds": true,
            "disableAutoplay": true,
            "abortImageMaxSizeKb": 500
        });
        let tr_cfg = json!({
            "enabled": true,
            "autoTranslate": true,
            "targetLang": "zh-CN",
            "mode": "bilingual",
            "engine": "google",
            "showFloating": true
        });
        let ext_path = prepare_jiepower_helper_extension(&dir, &env, &fp, 54345, "nonce-abc", 7, Some(&tr_cfg)).unwrap();
        let ext_dir = PathBuf::from(&ext_path);
        assert!(ext_dir.join("manifest.json").exists());
        assert!(ext_dir.join("background.js").exists());
        assert!(ext_dir.join("content_script.js").exists());
        let manifest_txt = fs::read_to_string(ext_dir.join("manifest.json")).unwrap();
        assert!(manifest_txt.contains("\"manifest_version\": 3"));
        assert!(manifest_txt.contains("toggle-translate"));
        assert!(!manifest_txt.contains("web_accessible_resources"));
        let cfg_val: Value = serde_json::from_str(&fs::read_to_string(ext_dir.join("config.json")).unwrap()).unwrap();
        assert_eq!(cfg_val["autoFill"]["host"], "sellercentral.amazon.com");
        assert_eq!(cfg_val["helperNonce"], "nonce-abc");
        assert_eq!(cfg_val["translate"]["targetLang"], "zh-CN");
        assert_eq!(cfg_val["translate"]["mode"], "bilingual");
        let content_txt = fs::read_to_string(ext_dir.join("content_script.js")).unwrap();
        assert!(!content_txt.contains("chrome.runtime.onConnect"), "content_script must not register background onConnect");
        assert!(content_txt.contains("sendMessageTranslate"), "content_script must include sendMessage MV3 wakeup fallback");
        let bg_txt = fs::read_to_string(ext_dir.join("background.js")).unwrap();
        assert!(bg_txt.contains("chrome.runtime.onConnect"));
        assert!(bg_txt.contains("getPlatformInfo"));

        let start_url = write_info_start_page(&dir, &env, &fp, None, "Fingerprint Chromium 148").unwrap();
        assert!(start_url.ends_with("/jiepower_start.html"));
        let html = fs::read_to_string(dir.join("jiepower_start.html")).unwrap();
        assert!(html.contains("totpCode"));
        assert!(html.contains("tzClock"));
        assert!(html.contains("Android (Pixel 8 Pro)"));

        let _ = fs::remove_dir_all(&dir);
    }
}
