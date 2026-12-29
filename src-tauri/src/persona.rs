//! Real-device fingerprint persona library and stealth profile config writer.
//!
//! Ensures every environment receives a coherent, real-world hardware/OS/rendering
//! combination anchored by a deterministic seed, and writes `<profile>/jiepower_fp.json`
//! for consumption by JiePower-Chromium's C++ patch layer.

use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use uuid::Uuid;

pub struct DevicePersona {
    pub id: &'static str,
    pub label: &'static str,
    pub os: &'static str,
    pub platform: &'static str,
    pub platform_version: &'static str,
    pub brand: &'static str,
    pub gpu_vendor: &'static str,
    pub gpu_renderer: &'static str,
    pub max_texture_size: u32,
    pub max_renderbuffer_size: u32,
    pub max_vertex_attribs: u32,
    pub max_combined_texture_units: u32,
    pub hardware_concurrency: u32,
    pub device_memory: u32,
    pub width: u32,
    pub height: u32,
    pub device_scale_factor: f64,
}

pub const WINDOWS_STANDARD_FONTS: &[&str] = &[
    "Arial",
    "Arial Black",
    "Bahnschrift",
    "Calibri",
    "Cambria",
    "Cambria Math",
    "Candara",
    "Comic Sans MS",
    "Consolas",
    "Constantia",
    "Corbel",
    "Courier New",
    "Ebrima",
    "Franklin Gothic Medium",
    "Gabriola",
    "Gadugi",
    "Georgia",
    "Impact",
    "Ink Free",
    "Javanese Text",
    "Leelawadee UI",
    "Lucida Console",
    "Lucida Sans Unicode",
    "Malgun Gothic",
    "Microsoft Himalaya",
    "Microsoft JhengHei",
    "Microsoft New Tai Lue",
    "Microsoft PhagsPa",
    "Microsoft Sans Serif",
    "Microsoft Tai Le",
    "Microsoft YaHei",
    "Microsoft Yi Baiti",
    "MingLiU-ExtB",
    "Mongolian Baiti",
    "MS Gothic",
    "MV Boli",
    "Myanmar Text",
    "Nirmala UI",
    "Palatino Linotype",
    "Segoe MDL2 Assets",
    "Segoe Print",
    "Segoe Script",
    "Cascadia Mono",
    "Segoe UI",
    "Segoe UI Emoji",
    "Segoe UI Historic",
    "Segoe UI Symbol",
    "Segoe UI Variable",
    "Sitka Text",
    "Sylfaen",
    "Symbol",
    "Tahoma",
    "Times New Roman",
    "Trebuchet MS",
    "Verdana",
    "Webdings",
    "Wingdings",
    "Yu Gothic",
];

pub const MACOS_STANDARD_FONTS: &[&str] = &[
    "American Typewriter",
    "Andale Mono",
    "Arial",
    "Arial Black",
    "Avenir",
    "Avenir Next",
    "Baskerville",
    "Big Caslon",
    "Charter",
    "Cochin",
    "Comic Sans MS",
    "Copperplate",
    "Courier",
    "Courier New",
    "Didot",
    "Futura",
    "Geneva",
    "Georgia",
    "Gill Sans",
    "Helvetica",
    "Helvetica Neue",
    "Herculanum",
    "Hoefler Text",
    "Impact",
    "Lucida Grande",
    "Luminari",
    "Marker Felt",
    "Menlo",
    "Monaco",
    "Noteworthy",
    "Optima",
    "Palatino",
    "Papyrus",
    "Phosphate",
    "PingFang SC",
    "Rockwell",
    "Savoye LET",
    "SF Pro Display",
    "SF Pro Text",
    "SignPainter",
    "Skia",
    "Snell Roundhand",
    "Tahoma",
    "Times",
    "Times New Roman",
    "Trebuchet MS",
    "Verdana",
    "Zapfino",
];

pub const REAL_DEVICE_PERSONAS: &[DevicePersona] = &[
    DevicePersona {
        id: "win11-rtx4060-1080p",
        label: "Windows 11 · RTX 4060 · 1920x1080",
        os: "windows",
        platform: "Win32",
        platform_version: "15.0.0",
        brand: "Chrome",
        gpu_vendor: "Google Inc. (NVIDIA)",
        gpu_renderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 4060 Direct3D11 vs_5_0 ps_5_0, D3D11)",
        max_texture_size: 16384,
        max_renderbuffer_size: 16384,
        max_vertex_attribs: 16,
        max_combined_texture_units: 32,
        hardware_concurrency: 12,
        device_memory: 8,
        width: 1920,
        height: 1080,
        device_scale_factor: 1.0,
    },
    DevicePersona {
        id: "win11-rtx3060-1440p",
        label: "Windows 11 · RTX 3060 · 2048x1152 (125% QHD)",
        os: "windows",
        platform: "Win32",
        platform_version: "15.0.0",
        brand: "Chrome",
        gpu_vendor: "Google Inc. (NVIDIA)",
        gpu_renderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)",
        max_texture_size: 16384,
        max_renderbuffer_size: 16384,
        max_vertex_attribs: 16,
        max_combined_texture_units: 32,
        hardware_concurrency: 8,
        device_memory: 8,
        width: 2048,
        height: 1152,
        device_scale_factor: 1.25,
    },
    DevicePersona {
        id: "win11-rtx4070-1440p",
        label: "Windows 11 · RTX 4070 · 2560x1440",
        os: "windows",
        platform: "Win32",
        platform_version: "15.0.0",
        brand: "Chrome",
        gpu_vendor: "Google Inc. (NVIDIA)",
        gpu_renderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 4070 Direct3D11 vs_5_0 ps_5_0, D3D11)",
        max_texture_size: 16384,
        max_renderbuffer_size: 16384,
        max_vertex_attribs: 16,
        max_combined_texture_units: 32,
        hardware_concurrency: 16,
        device_memory: 8,
        width: 2560,
        height: 1440,
        device_scale_factor: 1.0,
    },
    DevicePersona {
        id: "win10-gtx1660s-1080p",
        label: "Windows 10 · GTX 1660 SUPER · 1920x1080",
        os: "windows",
        platform: "Win32",
        platform_version: "10.0.0",
        brand: "Chrome",
        gpu_vendor: "Google Inc. (NVIDIA)",
        gpu_renderer: "ANGLE (NVIDIA, NVIDIA GeForce GTX 1660 SUPER Direct3D11 vs_5_0 ps_5_0, D3D11)",
        max_texture_size: 16384,
        max_renderbuffer_size: 16384,
        max_vertex_attribs: 16,
        max_combined_texture_units: 32,
        hardware_concurrency: 6,
        device_memory: 8,
        width: 1920,
        height: 1080,
        device_scale_factor: 1.0,
    },
    DevicePersona {
        id: "win11-irisxe-laptop",
        label: "Windows 11 · Intel Iris Xe · 1536x864",
        os: "windows",
        platform: "Win32",
        platform_version: "15.0.0",
        brand: "Chrome",
        gpu_vendor: "Google Inc. (Intel)",
        gpu_renderer: "ANGLE (Intel, Intel(R) Iris(R) Xe Graphics (0x0000A7A0) Direct3D11 vs_5_0 ps_5_0, D3D11)",
        max_texture_size: 16384,
        max_renderbuffer_size: 16384,
        max_vertex_attribs: 16,
        max_combined_texture_units: 32,
        hardware_concurrency: 8,
        device_memory: 8,
        width: 1536,
        height: 864,
        device_scale_factor: 1.25,
    },
    DevicePersona {
        id: "win10-uhd770-office",
        label: "Windows 10 · Intel UHD 770 · 1920x1080",
        os: "windows",
        platform: "Win32",
        platform_version: "10.0.0",
        brand: "Chrome",
        gpu_vendor: "Google Inc. (Intel)",
        gpu_renderer: "ANGLE (Intel, Intel(R) UHD Graphics 770 (0x00004680) Direct3D11 vs_5_0 ps_5_0, D3D11)",
        max_texture_size: 16384,
        max_renderbuffer_size: 16384,
        max_vertex_attribs: 16,
        max_combined_texture_units: 32,
        hardware_concurrency: 8,
        device_memory: 8,
        width: 1920,
        height: 1080,
        device_scale_factor: 1.0,
    },
    DevicePersona {
        id: "win11-rx6700xt-1080p",
        label: "Windows 11 · AMD RX 6700 XT · 1920x1080",
        os: "windows",
        platform: "Win32",
        platform_version: "15.0.0",
        brand: "Chrome",
        gpu_vendor: "Google Inc. (AMD)",
        gpu_renderer: "ANGLE (AMD, AMD Radeon RX 6700 XT Direct3D11 vs_5_0 ps_5_0, D3D11)",
        max_texture_size: 16384,
        max_renderbuffer_size: 16384,
        max_vertex_attribs: 16,
        max_combined_texture_units: 32,
        hardware_concurrency: 12,
        device_memory: 8,
        width: 1920,
        height: 1080,
        device_scale_factor: 1.0,
    },
    DevicePersona {
        id: "win10-rx6600-1080p",
        label: "Windows 10 · AMD RX 6600 · 1920x1080",
        os: "windows",
        platform: "Win32",
        platform_version: "10.0.0",
        brand: "Chrome",
        gpu_vendor: "Google Inc. (AMD)",
        gpu_renderer: "ANGLE (AMD, AMD Radeon RX 6600 Direct3D11 vs_5_0 ps_5_0, D3D11)",
        max_texture_size: 16384,
        max_renderbuffer_size: 16384,
        max_vertex_attribs: 16,
        max_combined_texture_units: 32,
        hardware_concurrency: 8,
        device_memory: 8,
        width: 1920,
        height: 1080,
        device_scale_factor: 1.0,
    },
    DevicePersona {
        id: "macos-m2-pro",
        label: "macOS 14 · Apple M2 · 1440x900",
        os: "macos",
        platform: "MacIntel",
        platform_version: "14.6.0",
        brand: "Chrome",
        gpu_vendor: "Google Inc. (Apple)",
        gpu_renderer: "ANGLE (Apple, ANGLE Metal Renderer: Apple M2, Unspecified Version)",
        max_texture_size: 16384,
        max_renderbuffer_size: 16384,
        max_vertex_attribs: 16,
        max_combined_texture_units: 32,
        hardware_concurrency: 8,
        device_memory: 8,
        width: 1440,
        height: 900,
        device_scale_factor: 2.0,
    },
    DevicePersona {
        id: "macos-m3-pro",
        label: "macOS 15 · Apple M3 Pro · 1728x1117",
        os: "macos",
        platform: "MacIntel",
        platform_version: "15.2.0",
        brand: "Chrome",
        gpu_vendor: "Google Inc. (Apple)",
        gpu_renderer: "ANGLE (Apple, ANGLE Metal Renderer: Apple M3 Pro, Unspecified Version)",
        max_texture_size: 16384,
        max_renderbuffer_size: 16384,
        max_vertex_attribs: 16,
        max_combined_texture_units: 32,
        hardware_concurrency: 12,
        device_memory: 8,
        width: 1728,
        height: 1117,
        device_scale_factor: 2.0,
    },
];

/// Generate a non-zero 31-bit deterministic fingerprint seed.
pub fn generate_seed() -> u32 {
    let bytes = Uuid::new_v4().into_bytes();
    let raw = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) & 0x7FFF_FFFF;
    if raw < 1000 { raw + 10000 } else { raw }
}

/// Derive a stable seed from an existing environment ID so legacy profiles keep
/// consistent fingerprints across restarts.
pub fn stable_seed_from_id(id: &str) -> u32 {
    let mut hash: u32 = 2166136261;
    for byte in id.as_bytes() {
        hash ^= *byte as u32;
        hash = hash.wrapping_mul(16777619);
    }
    let seed = hash & 0x7FFF_FFFF;
    if seed < 1000 { seed + 10000 } else { seed }
}

pub fn pick_persona(os_filter: Option<&str>, seed: u32) -> &'static DevicePersona {
    let filtered: Vec<&'static DevicePersona> = REAL_DEVICE_PERSONAS
        .iter()
        .filter(|p| match os_filter {
            Some(os) if os.eq_ignore_ascii_case("windows10") || os.eq_ignore_ascii_case("win10") => {
                p.os == "windows" && p.platform_version == "10.0.0"
            }
            Some(os) if os.eq_ignore_ascii_case("windows11") || os.eq_ignore_ascii_case("win11") => {
                p.os == "windows" && p.platform_version == "15.0.0"
            }
            Some(os) if !os.is_empty() && os != "any" => p.os.eq_ignore_ascii_case(os),
            _ => p.os == "windows", // Default to host-consistent Windows personas
        })
        .collect();
    let pool = if filtered.is_empty() {
        REAL_DEVICE_PERSONAS.iter().collect::<Vec<_>>()
    } else {
        filtered
    };
    pool[(seed as usize) % pool.len()]
}

pub fn fonts_for_os(os: &str) -> Vec<String> {
    let source = if os.eq_ignore_ascii_case("macos") {
        MACOS_STANDARD_FONTS
    } else {
        WINDOWS_STANDARD_FONTS
    };
    source.iter().map(|s| (*s).to_string()).collect()
}

pub fn speech_voices_for_language(language: &str, os: &str) -> Vec<Value> {
    let lang_lower = language.to_ascii_lowercase();
    if os.eq_ignore_ascii_case("macos") {
        if lang_lower.starts_with("zh") {
            return vec![
                json!({"name": "Tingting", "lang": "zh-CN", "localService": true, "default": true}),
                json!({"name": "Samantha", "lang": "en-US", "localService": true, "default": false}),
            ];
        }
        return vec![
            json!({"name": "Samantha", "lang": "en-US", "localService": true, "default": true}),
            json!({"name": "Alex", "lang": "en-US", "localService": true, "default": false}),
            json!({"name": "Daniel", "lang": "en-GB", "localService": true, "default": false}),
        ];
    }

    if lang_lower.starts_with("zh") {
        vec![
            json!({"name": "Microsoft Huihui - Chinese (Simplified, PRC)", "lang": "zh-CN", "localService": true, "default": true}),
            json!({"name": "Microsoft Kangkang - Chinese (Simplified, PRC)", "lang": "zh-CN", "localService": true, "default": false}),
            json!({"name": "Microsoft Zira - English (United States)", "lang": "en-US", "localService": true, "default": false}),
        ]
    } else if lang_lower.starts_with("ja") {
        vec![
            json!({"name": "Microsoft Haruka - Japanese (Japan)", "lang": "ja-JP", "localService": true, "default": true}),
            json!({"name": "Microsoft Zira - English (United States)", "lang": "en-US", "localService": true, "default": false}),
        ]
    } else if lang_lower.starts_with("de") {
        vec![
            json!({"name": "Microsoft Hedda - German (Germany)", "lang": "de-DE", "localService": true, "default": true}),
            json!({"name": "Microsoft Zira - English (United States)", "lang": "en-US", "localService": true, "default": false}),
        ]
    } else if lang_lower.starts_with("en-gb") {
        vec![
            json!({"name": "Microsoft Hazel - English (Great Britain)", "lang": "en-GB", "localService": true, "default": true}),
            json!({"name": "Microsoft George - English (Great Britain)", "lang": "en-GB", "localService": true, "default": false}),
        ]
    } else {
        vec![
            json!({"name": "Microsoft David - English (United States)", "lang": "en-US", "localService": true, "default": true}),
            json!({"name": "Microsoft Zira - English (United States)", "lang": "en-US", "localService": true, "default": false}),
            json!({"name": "Microsoft Mark - English (United States)", "lang": "en-US", "localService": true, "default": false}),
        ]
    }
}

pub fn generate_persona_fingerprint(os_filter: Option<&str>) -> Value {
    let seed = generate_seed();
    build_fingerprint_from_persona(pick_persona(os_filter, seed), seed)
}

pub fn deterministic_device_name(seed: u32, os: &str) -> String {
    const CHARS: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut x = seed as u64 ^ 0x9E37_79B9;
    let mut suffix = String::with_capacity(7);
    for _ in 0..7 {
        x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        suffix.push(CHARS[((x >> 32) as usize) % CHARS.len()] as char);
    }
    if os.eq_ignore_ascii_case("macos") {
        format!("MacBook-Pro-{suffix}")
    } else {
        format!("DESKTOP-{suffix}")
    }
}

pub fn deterministic_mac_address(seed: u32) -> String {
    // Common realistic consumer NIC OUIs (Intel, Realtek, Apple, Dell)
    const OUIS: &[[u8; 3]] = &[
        [0xD8, 0xBB, 0xC1],
        [0xA4, 0x5E, 0x60],
        [0x00, 0xE0, 0x4C],
        [0x3C, 0x7C, 0x3F],
        [0xB4, 0x2E, 0x99],
    ];
    let oui = OUIS[(seed as usize) % OUIS.len()];
    let b3 = ((seed >> 16) & 0xFF) as u8;
    let b4 = ((seed >> 8) & 0xFF) as u8;
    let b5 = (seed & 0xFF) as u8;
    format!(
        "{:02X}-{:02X}-{:02X}-{:02X}-{:02X}-{:02X}",
        oui[0], oui[1], oui[2], b3, b4, b5
    )
}

pub fn build_fingerprint_from_persona(persona: &DevicePersona, seed: u32) -> Value {
    json!({
        "seed": seed,
        "personaId": persona.id,
        "engineType": "chromium",
        "kernelId": "",
        "osType": "pc",
        "mobileModel": "",
        "maxTouchPoints": 0,
        "brand": persona.brand,
        "brandVersion": "",
        "os": persona.os,
        "userAgent": "",
        "platform": persona.platform,
        "platformVersion": persona.platform_version,
        "language": "en-US",
        "timezone": "America/New_York",
        "autoGeoSync": true,
        "geolocationMode": "auto",
        "geolocationLat": null,
        "geolocationLng": null,
        "geolocationAccuracy": 35,
        "hardwareConcurrency": persona.hardware_concurrency,
        "deviceMemory": persona.device_memory,
        "viewport": {
            "width": persona.width,
            "height": persona.height
        },
        "deviceScaleFactor": persona.device_scale_factor,
        "webglVendor": persona.gpu_vendor,
        "webglRenderer": persona.gpu_renderer,
        "webglParams": {
            "maxTextureSize": persona.max_texture_size,
            "maxRenderbufferSize": persona.max_renderbuffer_size,
            "maxVertexAttribs": persona.max_vertex_attribs,
            "maxCombinedTextureImageUnits": persona.max_combined_texture_units
        },
        "webGpuMode": "match-webgl",
        "speechVoicesMode": "auto",
        "mediaDevicesMode": "noise",
        "audioInputs": 1,
        "audioOutputs": 1,
        "videoInputs": 1,
        "deviceName": deterministic_device_name(seed, persona.os),
        "macAddress": deterministic_mac_address(seed),
        "canvasNoise": false,
        "canvasMode": "safe",
        "audioNoise": true,
        "clientRectsNoise": true,
        "fontProtection": true,
        "webRtcMode": "replace",
        "portScanProtection": true,
        "portScanWhitelist": "",
        "hardwareAcceleration": true,
        "clearCacheOnLaunch": false,
        "clearCookiesOnLaunch": false,
        "clearHistoryOnLaunch": false,
        "muteAudio": false,
        "disableImages": false,
        "abortImageMaxSizeKb": 0,
        "disableAutoplay": false,
        "disableNotifications": false,
        "openWidth": 1280,
        "openHeight": 800,
        "startMaximized": false,
        "rememberWindowBounds": true,
        "lastWindowBounds": null,
        "disableSslCipherSuites": "",
        "customLaunchArgs": "",
        "enableHelperExtension": true,
        "enableAutoFill": true,
        "doNotTrack": false,
        "disableSpoofing": []
    })
}

/// Ensure legacy environments have coherent v2 stealth fields without mutating user choices.
pub fn backfill_fingerprint_defaults(environment_id: &str, fp: &mut Value) {
    let Some(obj) = fp.as_object_mut() else {
        return;
    };
    let seed = obj
        .get("seed")
        .and_then(Value::as_u64)
        .filter(|s| *s > 0)
        .map(|s| s as u32)
        .unwrap_or_else(|| stable_seed_from_id(environment_id));
    obj.insert("seed".into(), json!(seed));

    let persona = pick_persona(obj.get("os").and_then(Value::as_str), seed);
    obj.entry("personaId").or_insert_with(|| json!(persona.id));
    obj.entry("engineType").or_insert_with(|| json!("chromium"));
    obj.entry("kernelId").or_insert_with(|| json!(""));
    obj.entry("osType").or_insert_with(|| json!("pc"));
    obj.entry("mobileModel").or_insert_with(|| json!(""));
    obj.entry("maxTouchPoints").or_insert_with(|| json!(0));
    obj.entry("brand").or_insert_with(|| json!(persona.brand));
    obj.entry("brandVersion").or_insert_with(|| json!(""));
    obj.entry("os").or_insert_with(|| json!(persona.os));
    obj.entry("platformVersion")
        .or_insert_with(|| json!(persona.platform_version));
    obj.entry("autoGeoSync").or_insert_with(|| json!(true));
    obj.entry("hardwareConcurrency")
        .or_insert_with(|| json!(persona.hardware_concurrency));
    obj.entry("deviceMemory")
        .or_insert_with(|| json!(persona.device_memory));
    obj.entry("deviceScaleFactor")
        .or_insert_with(|| json!(persona.device_scale_factor));
    obj.entry("webglParams").or_insert_with(|| {
        json!({
            "maxTextureSize": persona.max_texture_size,
            "maxRenderbufferSize": persona.max_renderbuffer_size,
            "maxVertexAttribs": persona.max_vertex_attribs,
            "maxCombinedTextureImageUnits": persona.max_combined_texture_units
        })
    });
    obj.entry("canvasMode").or_insert_with(|| json!("safe"));
    obj.entry("clientRectsNoise").or_insert_with(|| json!(true));
    obj.entry("fontProtection").or_insert_with(|| json!(true));
    obj.entry("portScanProtection")
        .or_insert_with(|| json!(true));
    obj.entry("portScanWhitelist").or_insert_with(|| json!(""));
    obj.entry("geolocationMode").or_insert_with(|| json!("auto"));
    obj.entry("geolocationAccuracy").or_insert_with(|| json!(35));
    obj.entry("webGpuMode").or_insert_with(|| json!("match-webgl"));
    obj.entry("speechVoicesMode").or_insert_with(|| json!("auto"));
    obj.entry("mediaDevicesMode").or_insert_with(|| json!("noise"));
    obj.entry("audioInputs").or_insert_with(|| json!(1));
    obj.entry("audioOutputs").or_insert_with(|| json!(1));
    obj.entry("videoInputs").or_insert_with(|| json!(1));
    obj.entry("deviceName")
        .or_insert_with(|| json!(deterministic_device_name(seed, persona.os)));
    obj.entry("macAddress")
        .or_insert_with(|| json!(deterministic_mac_address(seed)));
    obj.entry("hardwareAcceleration")
        .or_insert_with(|| json!(true));
    obj.entry("clearCacheOnLaunch")
        .or_insert_with(|| json!(false));
    obj.entry("clearCookiesOnLaunch")
        .or_insert_with(|| json!(false));
    obj.entry("clearHistoryOnLaunch")
        .or_insert_with(|| json!(false));
    obj.entry("muteAudio").or_insert_with(|| json!(false));
    obj.entry("disableImages").or_insert_with(|| json!(false));
    obj.entry("abortImageMaxSizeKb").or_insert_with(|| json!(0));
    obj.entry("disableAutoplay").or_insert_with(|| json!(false));
    obj.entry("disableNotifications").or_insert_with(|| json!(true));
    obj.entry("openWidth").or_insert_with(|| json!(1280));
    obj.entry("openHeight").or_insert_with(|| json!(800));
    obj.entry("startMaximized").or_insert_with(|| json!(false));
    obj.entry("rememberWindowBounds").or_insert_with(|| json!(true));
    obj.entry("lastWindowBounds").or_insert_with(|| Value::Null);
    obj.entry("disableSslCipherSuites").or_insert_with(|| json!(""));
    obj.entry("customLaunchArgs").or_insert_with(|| json!(""));
    obj.entry("enableHelperExtension").or_insert_with(|| json!(true));
    obj.entry("enableAutoFill").or_insert_with(|| json!(true));
    obj.entry("disableSpoofing").or_insert_with(|| json!([]));
}

pub fn list_persona_presets() -> Vec<Value> {
    REAL_DEVICE_PERSONAS
        .iter()
        .map(|p| {
            json!({
                "id": p.id,
                "label": p.label,
                "os": p.os,
                "platform": p.platform,
                "platformVersion": p.platform_version,
                "brand": p.brand,
                "gpuVendor": p.gpu_vendor,
                "gpuRenderer": p.gpu_renderer,
                "hardwareConcurrency": p.hardware_concurrency,
                "deviceMemory": p.device_memory,
                "viewport": { "width": p.width, "height": p.height },
                "deviceScaleFactor": p.device_scale_factor
            })
        })
        .collect()
}

/// Write `<profile>/jiepower_fp.json` for stealth C++ kernel ingestion
/// (JiePower-Chromium Patch 001), keeping the command line completely clean.
pub fn write_profile_fingerprint_config(
    profile_dir: &Path,
    environment_id: &str,
    fingerprint: &Value,
    geo_override: Option<&Value>,
) -> Result<PathBuf, String> {
    fs::create_dir_all(profile_dir).map_err(|e| e.to_string())?;
    let seed = fingerprint
        .get("seed")
        .and_then(Value::as_u64)
        .map(|v| v as u32)
        .unwrap_or_else(|| stable_seed_from_id(environment_id));
    let os = fingerprint
        .get("os")
        .and_then(Value::as_str)
        .unwrap_or("windows");
    let language = geo_override
        .and_then(|g| g.get("language"))
        .and_then(Value::as_str)
        .or_else(|| fingerprint.get("language").and_then(Value::as_str))
        .filter(|s| !s.is_empty())
        .unwrap_or("en-US");
    let timezone = geo_override
        .and_then(|g| g.get("timezone"))
        .and_then(Value::as_str)
        .or_else(|| fingerprint.get("timezone").and_then(Value::as_str))
        .filter(|s| !s.is_empty())
        .unwrap_or("America/New_York");
    let webrtc_public_ip = geo_override
        .and_then(|g| g.get("ip"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let latitude = geo_override
        .and_then(|g| g.get("latitude"))
        .and_then(Value::as_f64);
    let longitude = geo_override
        .and_then(|g| g.get("longitude"))
        .and_then(Value::as_f64);

    // Deterministic plausible LAN IP for WebRTC host candidate replacement (192.168.x.y)
    let lan_octet_3 = ((seed >> 8) % 250) + 1;
    let lan_octet_4 = (seed % 240) + 10;
    let webrtc_local_ip = format!("192.168.{lan_octet_3}.{lan_octet_4}");

    let languages_val = {
        let base = language.split('-').next().unwrap_or("en");
        if base.eq_ignore_ascii_case(language) {
            json!([language])
        } else {
            json!([language, base])
        }
    };

    let config = json!({
        "schemaVersion": 2,
        "environmentId": environment_id,
        "seed": seed,
        "brand": fingerprint.get("brand").and_then(Value::as_str).unwrap_or("Chrome"),
        "brandVersion": fingerprint.get("brandVersion").and_then(Value::as_str).unwrap_or(""),
        "os": os,
        "osType": fingerprint.get("osType").and_then(Value::as_str).unwrap_or("pc"),
        "platform": fingerprint.get("platform").and_then(Value::as_str).unwrap_or("Win32"),
        "platformVersion": fingerprint.get("platformVersion").and_then(Value::as_str).unwrap_or("15.0.0"),
        "language": language,
        "languages": languages_val,
        "timezone": timezone,
        "hardwareConcurrency": fingerprint.get("hardwareConcurrency").and_then(Value::as_u64).unwrap_or(8),
        "deviceMemory": fingerprint.get("deviceMemory").and_then(Value::as_u64).unwrap_or(8).min(8),
        "storageQuotaKb": ((10u64 + ((seed as u64) % 40)) * 1024 * 1024),
        "viewport": fingerprint.get("viewport").cloned().unwrap_or_else(|| json!({"width": 1920, "height": 1080})),
        "deviceScaleFactor": fingerprint.get("deviceScaleFactor").and_then(Value::as_f64).unwrap_or(1.0),
        "webgl": {
            "vendor": fingerprint.get("webglVendor").and_then(Value::as_str).unwrap_or(""),
            "renderer": fingerprint.get("webglRenderer").and_then(Value::as_str).unwrap_or(""),
            "params": fingerprint.get("webglParams").cloned().unwrap_or_else(|| json!({}))
        },
        "noise": {
            "canvas": fingerprint.get("canvasNoise").and_then(Value::as_bool).unwrap_or(false),
            "canvasMode": if fingerprint.get("canvasMode").and_then(Value::as_str) == Some("safe") {
                "edge-aware"
            } else {
                fingerprint.get("canvasMode").and_then(Value::as_str).unwrap_or("edge-aware")
            },
            "audio": fingerprint.get("audioNoise").and_then(Value::as_bool).unwrap_or(true),
            "clientRects": fingerprint.get("clientRectsNoise").and_then(Value::as_bool).unwrap_or(true)
        },
        "fonts": {
            "enabled": fingerprint.get("fontProtection").and_then(Value::as_bool).unwrap_or(true),
            "whitelist": fonts_for_os(os)
        },
        "webrtc": {
            "mode": fingerprint.get("webRtcMode").and_then(Value::as_str).unwrap_or("replace"),
            "publicIp": webrtc_public_ip,
            "localIp": webrtc_local_ip
        },
        "portScanProtection": {
            "enabled": fingerprint.get("portScanProtection").and_then(Value::as_bool).unwrap_or(true),
            "blockLoopback": true,
            "blockPrivateRanges": true,
            "whitelistPorts": fingerprint.get("portScanWhitelist").and_then(Value::as_str).unwrap_or("")
        },
        "webgpu": {
            "mode": fingerprint.get("webGpuMode").and_then(Value::as_str).unwrap_or("match-webgl")
        },
        "deviceIdentity": {
            "deviceName": fingerprint.get("deviceName").and_then(Value::as_str).unwrap_or(""),
            "macAddress": fingerprint.get("macAddress").and_then(Value::as_str).unwrap_or("")
        },
        "geolocation": {
            "mode": fingerprint.get("geolocationMode").and_then(Value::as_str).unwrap_or("auto"),
            "latitude": if fingerprint.get("geolocationMode").and_then(Value::as_str) == Some("custom") {
                fingerprint.get("geolocationLat").and_then(Value::as_f64)
            } else {
                latitude
            },
            "longitude": if fingerprint.get("geolocationMode").and_then(Value::as_str) == Some("custom") {
                fingerprint.get("geolocationLng").and_then(Value::as_f64)
            } else {
                longitude
            },
            "accuracy": fingerprint.get("geolocationAccuracy").and_then(Value::as_f64).unwrap_or(35.0)
        },
        "mediaDevices": {
            "mode": fingerprint.get("mediaDevicesMode").and_then(Value::as_str).unwrap_or("noise"),
            "seed": seed ^ 0x5A5A_1234,
            "audioInputCount": fingerprint.get("audioInputs").and_then(Value::as_u64).unwrap_or(1),
            "audioOutputCount": fingerprint.get("audioOutputs").and_then(Value::as_u64).unwrap_or(1),
            "videoInputCount": fingerprint.get("videoInputs").and_then(Value::as_u64).unwrap_or(1)
        },
        "speechVoicesMode": fingerprint.get("speechVoicesMode").and_then(Value::as_str).unwrap_or("auto"),
        "speechVoices": speech_voices_for_language(language, os)
    });

    let config_path = profile_dir.join("jiepower_fp.json");
    let bytes = serde_json::to_vec_pretty(&config).map_err(|e| e.to_string())?;
    fs::write(&config_path, bytes).map_err(|e| e.to_string())?;
    Ok(config_path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stable_seed_is_deterministic_per_environment_id() {
        let a = stable_seed_from_id("env-123");
        let b = stable_seed_from_id("env-123");
        let c = stable_seed_from_id("env-456");
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert!(a >= 1000);
    }

    #[test]
    fn generated_persona_is_coherent_and_writes_config() {
        let fp = generate_persona_fingerprint(Some("windows"));
        assert_eq!(fp["os"], "windows");
        assert_eq!(fp["platform"], "Win32");
        assert!(fp["seed"].as_u64().unwrap() >= 1000);

        let dir = std::env::temp_dir().join(format!("jiepower-persona-{}", Uuid::new_v4()));
        let geo = json!({
            "ip": "203.0.113.42",
            "timezone": "America/Los_Angeles",
            "language": "en-US",
            "latitude": 34.0522,
            "longitude": -118.2437
        });
        let path = write_profile_fingerprint_config(&dir, "env-test", &fp, Some(&geo)).unwrap();
        let written: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(written["schemaVersion"], 2);
        assert_eq!(written["webrtc"]["publicIp"], "203.0.113.42");
        assert_eq!(written["timezone"], "America/Los_Angeles");
        assert_eq!(written["portScanProtection"]["enabled"], true);
        let _ = fs::remove_dir_all(dir);
    }
}
