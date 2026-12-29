# Getting Started — Beginner Build & Usage Guide

<p align="left">
  <strong>English</strong> | <a href="GETTING_STARTED.zh-CN.md">简体中文</a> · <a href="../README.md">Back to README</a>
</p>

This guide walks you from a fresh **Windows 10 / 11 (x64)** machine to compiling, packaging, installing, and launching your first **100% BrowserScan** antidetect profile in **JiePower Browser** — no prior Rust or Tauri experience required.

---

## 1. One-Time Environment Setup (Windows 10 / 11 x64)

Open **Windows Terminal** or **PowerShell** and install the 4 build prerequisites:

### Option A: Fast Install via `winget` (Recommended)

```powershell
# 1. Git
winget install Git.Git

# 2. Node.js 20+ LTS
winget install OpenJS.NodeJS.LTS

# 3. Rust toolchain (rustc + cargo)
winget install Rustlang.Rustup

# 4. Visual Studio 2022 C++ Build Tools (MSVC linker)
winget install Microsoft.VisualStudio.2022.BuildTools --override "--quiet --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
```

After those finish, **close and reopen PowerShell**, then install the **Tauri v2 CLI**:

```powershell
cargo install tauri-cli --version "^2"
```

### Option B: Manual Installers

| Tool | Download | Notes |
| --- | --- | --- |
| **Node.js 20+ LTS** | https://nodejs.org/ | Keep default PATH option enabled |
| **Rust (rustup)** | https://rustup.rs/ | Choose default `x86_64-pc-windows-msvc` toolchain |
| **VS 2022 Build Tools** | https://visualstudio.microsoft.com/visual-cpp-build-tools/ | Check **"Desktop development with C++"** |
| **WebView2 Runtime** | https://developer.microsoft.com/microsoft-edge/webview2/ | Pre-installed on Windows 11 & most Windows 10 systems |

---

## 2. Clone, Check, Run & Package

```powershell
# 1. Clone the repository
git clone https://github.com/FJXiongZY/jiePower.git
cd jiePower

# 2. Run the built-in environment doctor (verifies Node, Rust, MSVC, Tauri CLI, WebView2)
npm run doctor

# 3. Install frontend dependencies
npm install
```

Once `npm run doctor` reports **`Environment ready!`**, pick how you want to run or package:

### A. Run Instantly in Development Mode

```powershell
npm run tauri:dev
```

This builds the Vite frontend and launches the live JiePower desktop window with hot reload.

### B. Build Production Installers (NSIS `.exe` + `.msi`)

```powershell
npm run tauri:build
```

When packaging finishes (~2–4 minutes on first compile; ~45 seconds on incremental rebuilds), the script prints the exact paths to your ready-to-share installers:

| Output Artifact | Location | Best For |
| --- | --- | --- |
| **NSIS Installer (Recommended)** | `src-tauri\target\release\bundle\nsis\JiePower Browser_2.0.0_x64-setup.exe` | Bilingual EN/中文 setup wizard + automatic WebView2 bootstrapper |
| **MSI Installer** | `src-tauri\target\release\bundle\msi\JiePower Browser_2.0.0_x64_en-US.msi` | Silent enterprise / IT deployment |
| **Standalone Binary** | `src-tauri\target\release\jiepower-tauri.exe` | Quick local testing without running an installer |

Double-click **`JiePower Browser_2.0.0_x64-setup.exe`** to install and launch JiePower Browser!

> **Optional verification before packaging:**
> ```powershell
> npm run build      # Frontend TypeScript check + Vite bundle
> npm run test:rust  # Full Rust unit & security test suite (66 tests)
> ```

---

## 3. First Launch Walkthrough (5 Minutes to 100% Authenticity)

### Step 1 — Install a C++ Antidetect Kernel
1. Open the **Kernels (`内核管理`)** tab in the left sidebar.
2. Click **1-Click Download** for **Fingerprint Chromium 148** (recommended for Chromium workflows) or **Camoufox (Firefox 159)**, or import a local ZIP/folder if you self-built `JiePower-Chromium 148` (see [`kernel-patches/README.md`](../kernel-patches/README.md)).
3. Wait for the SHA-256 verification and pure-Rust ZIP extraction to complete. The top status pill will update to show `C++ kernels: 1+`.

### Step 2 — Import & Verify Proxies
1. Open **Proxies (`代理 IP`)** → click **Batch Import (`批量导入代理`)**.
2. Paste proxies in any common format (one per line):
   ```text
   socks5://user:pass@198.51.100.14:3000
   http://user:pass@203.0.113.42:8080
   192.0.2.88:3000:user:pass
   ```
3. Click **Test All (`一键检测全部`)** to verify egress IP, country, timezone, residential/datacenter ASN type, and latency via the 4-way parallel GeoIP race.
4. *(Optional — Mainland China / restricted networks)*: If your upstream residential proxy cannot be reached directly, open **Settings (`系统设置`) → Default Proxy Entry (`默认代理入口`)**, enable local relay chaining (e.g. `HTTP 127.0.0.1:7890`), and test again.

### Step 3 — Create Isolated Fingerprint Profiles
- **Single Profile**: Click **+ New Profile (`创建窗口`)**, choose Windows 10 or Windows 11 hardware persona, bind a proxy (keep **Auto GeoIP Sync** enabled), and click **Save**.
- **Bulk Provisioning**: Click **Batch Create (`批量创建`)** or **CSV Import**, then select the profiles and click **1-to-1 Unused Proxy (`1对1分未用代理`)** to assign a unique proxy to every profile with zero IP collisions.

### Step 4 — Launch & Verify on BrowserScan
1. Keep **Pre-Check: ON (`启动前必检: 开`)** enabled in the toolbar.
2. Click **Open (`打开`)** on your profile. JiePower verifies hardware coherence and aligns `--timezone`, `--lang`, and `Accept-Language` with the live proxy exit IP before launching.
3. Visit `https://www.browserscan.net` — confirm **100% Authenticity**, matching **IP Time Zone**, **WebRTC = No Leak**, and **Bot Detection = No**.

### Step 5 — Power Features to Explore Next
- **Encrypted Backup (`.jpvault` v2)**: Export all profiles, cookies, and proxies locally with a passphrase (`Settings → Backup`) — encrypted via `PBKDF2-HMAC-SHA256` (600,000 iterations) + `ChaCha20-Poly1305 AEAD`.
- **Window Grid & Group Sync (`群控同步`)**: Tile open windows in `<5ms` via Win32 FFI and mirror mouse/keyboard actions with humanized timing jitter.
- **Playwright / RPA Automation (`RPA / API`)**: Copy your Local Open API token and run concurrent isolated browsers via [`docs/OPEN_API.md`](OPEN_API.md) and [`docs/examples/playwright_concurrent.py`](examples/playwright_concurrent.py).
- **Quick Language Switch**: Click **`EN` / `中文`** in the top-right title bar anytime to toggle the UI and system tray menu immediately.

---

## 4. Troubleshooting FAQ

<details>
<summary><strong>1. <code>link.exe not found</code> or MSVC linker error during build</strong></summary>

Install Visual Studio 2022 Build Tools with the **"Desktop development with C++"** workload (including Windows 10/11 SDK), then restart your terminal and re-run `npm run doctor`.
</details>

<details>
<summary><strong>2. <code>error: no such command: tauri</code></strong></summary>

Install Tauri CLI v2 via Cargo:
```powershell
cargo install tauri-cli --version "^2"
```
Ensure `%USERPROFILE%\.cargo\bin` is in your `PATH`.
</details>

<details>
<summary><strong>3. Slow npm or Cargo downloads</strong></summary>

Configure a nearby mirror or set `HTTP_PROXY` / `HTTPS_PROXY` in PowerShell before running `npm install` or `npm run tauri:build`:
```powershell
$env:HTTP_PROXY = "http://127.0.0.1:7890"
$env:HTTPS_PROXY = "http://127.0.0.1:7890"
```
</details>

<details>
<summary><strong>4. Windows SmartScreen warns "Windows protected your PC" on self-built installer</strong></summary>

Locally compiled `.exe` / `.msi` installers are unsigned unless you configure your own Authenticode certificate. Click **More info → Run anyway** on binaries you compiled yourself.
</details>

<details>
<summary><strong>5. Where are my profile data & local logs stored?</strong></summary>

All data stays 100% on your machine under `%APPDATA%\jiePower Browser\`:
- `data\store.json` & `data\proxy_pool.json` (sensitive fields protected via DPAPI + ChaCha20-Poly1305 `enc2:`)
- `kernels\` (downloaded/imported C++ browser engines)
- `profiles\<id>\` (isolated Chromium/Firefox browser user-data directories)
- `logs\app.log` (automatically scrubbed of proxy credentials, tokens, and subscription URLs)
</details>
