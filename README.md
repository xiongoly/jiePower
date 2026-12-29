<div align="center">

<img src="docs/assets/cover-banner.png" alt="JiePower Browser Hero Cover" width="100%" />

<br />

# JiePower Browser

**Open-Source, Local-First Antidetect Fingerprint Browser for Windows 10 & 11**

<p>
  <strong>English</strong> ·
  <a href="docs/README.zh-CN.md">简体中文</a> ·
  <a href="docs/GETTING_STARTED.md">Beginner Build Guide</a> ·
  <a href="docs/OPEN_API.md">Local Open API</a> ·
  <a href="docs/PROMO_KIT.md">Media &amp; Promo Kit</a>
</p>

[![License: MIT](https://img.shields.io/badge/License-MIT-2563eb.svg)](LICENSE)
[![Platform: Windows 10 / 11 x64](https://img.shields.io/badge/Platform-Windows%2010%20%2F%2011%20x64-0ea5e9.svg)](docs/GETTING_STARTED.md)
[![Stack: Tauri v2 + Rust + React 19](https://img.shields.io/badge/Stack-Tauri%20v2%20%7C%20Rust%20%7C%20React%2019-1d4ed8.svg)](#project-structure)
[![i18n: English / 中文](https://img.shields.io/badge/i18n-English%20%2F%20%E4%B8%AD%E6%96%87-10b981.svg)](#key-features)
[![Tests: 66 Rust Unit & Security Tests](https://img.shields.io/badge/Rust%20Tests-66%20Passing-16a34a.svg)](#quick-start-clone-build--run)

</div>

---

**JiePower Browser** is a free, MIT-licensed, **100% local-first** antidetect fingerprint browser desktop workspace built with **Tauri v2 + Rust + React 19 + Pure Vite 6**. Designed for multi-profile account isolation, cross-region localization QA, privacy engineering, and concurrent Playwright/CDP automation — with **zero mandatory cloud accounts, zero subscription paywalls, and zero telemetry**.

---

## Quick Start: Clone, Build & Run

New to Rust or Tauri? Follow the 3-minute step-by-step setup in **[`docs/GETTING_STARTED.md`](docs/GETTING_STARTED.md)** ([中文版新手指南](docs/GETTING_STARTED.zh-CN.md)).

### Prerequisites (Windows 10 / 11 x64)
- **Node.js 20+ LTS** · **Rust Stable (`rustup`)** · **VS 2022 C++ Build Tools (MSVC)** · **Tauri CLI v2 (`cargo install tauri-cli --version "^2"`)**

### 4 Commands to Build & Package

```powershell
# 1. Clone the repository
git clone https://github.com/FJXiongZY/jiePower.git
cd jiePower

# 2. Check your Windows build environment automatically
npm run doctor

# 3. Install frontend dependencies & launch in dev mode
npm install
npm run tauri:dev

# 4. Or build production Windows installers (NSIS .exe + MSI)
npm run tauri:build
```

After `npm run tauri:build` completes, double-click the generated bilingual installer:

- **Recommended Installer (NSIS)**: `src-tauri\target\release\bundle\nsis\JiePower Browser_2.0.0_x64-setup.exe`
- **Enterprise Installer (MSI)**: `src-tauri\target\release\bundle\msi\JiePower Browser_2.0.0_x64_en-US.msi`
- **Standalone Executable**: `src-tauri\target\release\jiepower-tauri.exe`

---

## Workspace Preview & Core Architecture

<div align="center">
  <img src="docs/assets/ui-workspace-en.png" alt="JiePower Browser Desktop Workspace (English UI)" width="96%" />
  <br />
  <sub>Clean, high-DPI Windows 10/11 desktop workspace with instant <code>EN / 中文</code> switching, hardware fingerprint scores, ISP/datacenter badges, and pre-launch anti-leak gate.</sub>
</div>

<br />

<div align="center">
  <img src="docs/assets/features-overview.png" alt="JiePower Browser 4-Pillar Core Architecture" width="96%" />
</div>

---

## Key Features

- **Windows 10 / 11 Native & Instant Bilingual UI (`EN / 中文`)**
  - Full support for **Windows 10 (1809–22H2)** and **Windows 11 (21H2–24H2+)** with Win32 process-tree verification, Windows registry proxy auto-detection, OS persona generation (`Windows 10` & `Windows 11`), embedded **WebView2 Evergreen bootstrapper**, and a bilingual **English / Simplified Chinese** NSIS installer.
  - One-click `EN / 中文` switcher in the title bar updates the entire desktop UI, modals, pre-launch gate messages, and Windows tray menu instantaneously without restarting.
- **Dual C++ Antidetect Engines & Open Chromium Patch Pipeline**
  - Supports user-downloaded or self-built **JiePower-Chromium 148** (zero `--fingerprint=*` CLI argv exposure, edge-aware Canvas protection, native WebRTC IP replace, native port-scan blocking), **Fingerprint Chromium 148**, and **Camoufox (Firefox 159)**.
  - Eliminates Chrome unsupported-flag yellow infobars, WebGL/WebGPU vendor contradictions, WebRTC/DNS/DoH/IPv6 leaks, and host Windows SAPI voice leaks.
- **Pre-Launch Anti-Leak Gate & Fast Proxy Relay**
  - Optional pre-launch gate validates OS/GPU fingerprint coherence and binds every cached GeoIP result to a hashed `proxyKey` — automatically running a **4-way parallel Hedged GeoIP race** whenever a proxy changes or cache expires so `--timezone`, `--lang`, and `Accept-Language` always match the live exit IP.
  - Supports `HTTP`, `HTTPS` (verified TLS 1.2/1.3 via `rustls` + `webpki-roots`), and `SOCKS5` proxies, 8-way concurrent pool checks, 1-to-1 unused proxy allocation, shared-IP `Shared×N` collision warnings, and local entry proxy relay chaining.
  - Blocks loopback port-scanning (`--proxy-bypass-list=<-loopback>` on Chromium; `network.proxy.allow_hijacking_localhost` on Camoufox).
- **Defense-in-Depth Local Security**
  - **DPAPI + ChaCha20-Poly1305 Envelope Encryption (`enc2:`)**: A 256-bit OS CSPRNG (`getrandom`) master key wrapped by Windows DPAPI protects proxy credentials, account passwords, 2FA seeds, cookies, API tokens, and translation keys at rest with fail-closed key loading.
  - **`.jpvault` v2 Encrypted Backups**: Portable offline backups encrypted with `PBKDF2-HMAC-SHA256` (600,000 iterations) + header-bound `ChaCha20-Poly1305 AEAD`.
  - **Pure-Rust Safe ZIP Extraction**: Kernel and extension ZIP imports run in pure Rust (`zip`) with Zip-Slip containment, symlink rejection, and streaming byte-budget enforcement (zero shell invocation).
  - **Hardened Local Open API (`127.0.0.1:54345`)**: Loopback-only, Host/Origin CSRF checks, default-on 256-bit API key auth, privileged field filtering, opt-in CDP (`enableCdp: true`), 10-second request deadline, and automatic secret redaction in logs and responses.
- **High-Scale Workspace (Built for 500+ Profiles)**
  - In-memory `StoreCache`, single-transaction batch creation & CSV import, staggered batch launches with host RAM circuit-breaker, Win32 `<5ms` window grid tiling, humanized Group Sync, built-in MV3 page translation helper, `Ctrl+K` command palette, and orphan storage cleanup.

---

## Why JiePower Browser?

| Dimension | JiePower Browser (MIT) | Typical Cloud Antidetect SaaS |
| --- | --- | --- |
| **Data Custody** | 100% Local-First (`%APPDATA%` + DPAPI/AEAD) | Mandatory cloud sync of cookies & profiles |
| **Profile Quota & Cost** | Unlimited local profiles · Free & MIT Open Source | Monthly per-seat / per-profile subscriptions |
| **Binary Footprint** | ~15 MB native Rust + Tauri v2 desktop client | ~150–300 MB Electron bundle |
| **Stealth Engines** | Dual C++ engines (Chromium 148 + Camoufox 159) + open patches | Proprietary closed-source forks only |
| **Automation & API** | Built-in Local Open API + Playwright / CDP examples | Often locked behind Pro/Team tiers |

---

## Documentation Hub

| Category | Links |
| --- | --- |
| **Getting Started** | [Beginner Build & Usage Guide (EN)](docs/GETTING_STARTED.md) · [新手拉取打包与上手指南 (中文)](docs/GETTING_STARTED.zh-CN.md) |
| **Automation & API** | [Local Open API Reference](docs/OPEN_API.md) · [OpenAPI 3.0 Spec](docs/openapi.yaml) · [Playwright Python](docs/examples/playwright_concurrent.py) · [Playwright Node.js](docs/examples/playwright_concurrent.mjs) |
| **Migration & Kernels** | [Migration from BitBrowser](docs/MIGRATION_FROM_BITBROWSER.md) · [Chromium 148 C++20 Patch Pipeline](kernel-patches/README.md) |
| **Open-Source Release Kit** | [Media, Social Preview & Launch Copy Kit](docs/PROMO_KIT.md) · [Changelog](CHANGELOG.md) |
| **Governance & Legal** | [MIT License](LICENSE) · [Security Policy](.github/SECURITY.md) · [Privacy Policy](docs/PRIVACY.md) · [Terms](docs/TERMS.md) · [Third-Party Notices](docs/THIRD_PARTY_NOTICES.md) · [Contributing](.github/CONTRIBUTING.md) · [Code of Conduct](.github/CODE_OF_CONDUCT.md) |

---

## Project Structure

```text
jiePower/
├── .github/                # CI, Dependabot, Issue/PR templates, CONTRIBUTING, SECURITY, CODE_OF_CONDUCT
├── docs/
│   ├── assets/             # Hero covers (EN/ZH), GitHub Social Preview, Bento showcase, sanitized UI screenshots
│   ├── examples/           # Concurrent multi-profile Playwright scripts (Python & Node.js)
│   ├── GETTING_STARTED*.md # Zero-to-running beginner setup & build guides (EN / 中文)
│   ├── OPEN_API.md         # Local Open API docs & openapi.yaml spec
│   ├── PROMO_KIT.md        # GitHub About/Topics, Social Preview guide & community launch templates
│   └── README.zh-CN.md     # Simplified Chinese README
├── kernel-patches/         # Chromium 148 C++20 stealth patches & royalty-free default build pipeline
├── scripts/                # doctor.ps1, guided tauri-build.ps1, tauri-dev.ps1, smoke verification
├── src/
│   ├── renderer/           # React 19 + Pure Vite 6 desktop UI & Tauri IPC bridge
│   └── shared/             # Shared TypeScript domain models
└── src-tauri/              # Tauri v2 + Rust backend (DPAPI/AEAD crypto, proxy bridge, Open API, Win32 FFI)
```

---

## Testing & Quality Verification

```powershell
# Verify TypeScript types & production Vite bundle
npm run build

# Run all 66 Rust unit & security tests (crypto, proxy bridge, ZIP safety, Open API, GeoIP key sync)
npm run test:rust
```

---

## Trademark Disclaimer

JiePower Browser is an independent open-source project and is not affiliated with, endorsed by, or sponsored by BitBrowser, Google LLC (Chrome / Chromium), or Mozilla Corporation (Firefox). All third-party trademarks belong to their respective owners.
