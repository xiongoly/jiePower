# JiePower Browser 开源宣传物料包（封面 / 标题 / 标签 / 宣发文案）

本目录集中管理 **JiePower Browser** 开源发布所需的全部视觉资产、GitHub 仓库元数据与海内外技术社区宣发文案，所有界面截图均采用 **RFC 5737 虚构测试 IP 与虚拟演示环境**，零个人隐私残留。

---

## 1. 视觉资产清单（`docs/assets/`）

| 文件名 | 尺寸 | 风格 | 推荐用途 |
| --- | --- | --- | --- |
| [`assets/cover-banner.png`](assets/cover-banner.png) | `1440 × 640` | 深邃海军蓝 · 英文主视觉 | GitHub 根 `README.md` 顶部头图 / GitHub Release 封面 |
| [`assets/cover-banner-zh.png`](assets/cover-banner-zh.png) | `1440 × 640` | 深邃海军蓝 · 中文主视觉 | `docs/README.zh-CN.md` 头图 / 掘金、知乎、公众号头图 |
| [`assets/social-preview.png`](assets/social-preview.png) | `1280 × 640` | 亮色清爽卡片 · 2:1 标准比例 | **GitHub 仓库 Social Preview** / Twitter(X) / 微信分享卡片 |
| [`assets/features-overview.png`](assets/features-overview.png) | `1440 × 820` | 4 宫格 Bento 架构卡片 | README 特性展示 / 技术社区长图配图 |
| [`assets/ui-workspace-zh.png`](assets/ui-workspace-zh.png) | `1280 × 747` | 真机脱敏截图（简体中文） | 中文使用文档、帖子演示图 |
| [`assets/ui-workspace-en.png`](assets/ui-workspace-en.png) | `1280 × 747` | 真机脱敏截图（English） | 英文 README、Reddit / Product Hunt / HN 配图 |

### 设置 GitHub 分享封面（Social Preview）步骤
1. 打开 GitHub 仓库主页 → 点击右上角 **Settings** → **General**。
2. 向下滚动至 **Social preview** → 点击 **Edit → Upload an image...**。
3. 上传本仓库的 **`docs/assets/social-preview.png`**（精确符合 GitHub 推荐的 `1280 × 640` 2:1 尺寸）。

---

## 2. GitHub 仓库标题、About 简介与 Topics 标签

### 推荐仓库展示名
- **英文**：`JiePower Browser`
- **中文**：`JiePower Browser — 本地优先的开源反检测指纹浏览器`

### GitHub 右侧 `About` 一句话简介（直接复制）
- **English (Recommended for GitHub About)**：
  > Open-source, local-first antidetect fingerprint browser for Windows 10/11 built with Tauri v2, Rust & React 19 — dual C++ engines (Chromium 148 & Camoufox), anti-leak proxy relay, DPAPI+AEAD vault, and Local Open API.
- **中文备选**：
  > 基于 Tauri v2 + Rust 构建的开源、本地优先高性能反检测指纹浏览器，支持双 C++ 真内核、启动前防泄露门禁、DPAPI+ChaCha20 本地加密与 Playwright 并发 Open API。

### 推荐 GitHub Topics（标签）
```text
antidetect-browser fingerprint-browser tauri rust react privacy browser-automation playwright chromium camoufox proxy local-first windows opensource mit-license
```

---

## 3. 中文社区发布标题与文案模板（V2EX / Linux.do / 掘金 / 知乎 / 公众号）

### 备选高点击标题
1. **技术向（推荐 V2EX / Linux.do / 掘金）**：
   `开源了一个本地优先的 Rust + Tauri v2 指纹浏览器 JiePower Browser：双 C++ 反检测真内核、零云端依赖、支持 Playwright 并发与 500+ 窗口`
2. **痛点向（推荐知乎 / 公众号）**：
   `不想再按月交指纹浏览器会员费？我用 Rust + Tauri 开源了一款 15MB 本地优先指纹浏览器，支持 Win10/11 克隆即打包`
3. **极简发布体**：
   `[开源自荐] JiePower Browser v2.0 — 15MB 本地优先、MIT 协议的开源反检测指纹浏览器（Tauri v2 + Rust + 双 C++ 内核）`

### 中文社区发帖正文模板

```markdown
大家好，今天把打磨了一段时间的个人开源项目 **JiePower Browser v2.0（MIT 协议）** 分享出来。

市面上的商业指纹浏览器大多是 200MB+ 的 Electron 壳体、强制登录云端并把 Cookie/环境配置同步到厂商服务器，还要按窗口数量按月订阅。作为个人开发者/测试工程师，我一直想要一个 **轻量、100% 本地优先、安全可审计、且能直接接 Playwright 做并发隔离** 的工具，于是用 **Tauri v2 + Rust + React 19** 从零写了这个项目。

### 核心亮点
- **15MB 原生轻量化 + Win10/11 双语**：启动极快，顶栏一键 `EN / 中文` 秒切界面与系统托盘，自带中英双语 NSIS 安装包。
- **双 C++ 反检测真内核**：支持 Fingerprint Chromium 148 与 Camoufox（Firefox 159），同时开源了 Chromium 148 的 C++20 补丁流水线；无 Chrome 黄色命令行警告横幅，修复 WebGL/WebGPU 冲突、WebRTC/DNS/DoH 泄露与 SAPI 语音泄露。
- **启动前防泄露门禁 + 代理池**：支持 HTTP / HTTPS 真 TLS（rustls）/ SOCKS5，内置 4 路并发 GeoIP 竞速与 `proxyKey` 绑定校验，代理切换自动同步真实时区与语言（BrowserScan 100%），并开启 `<-loopback>` 端口扫描防护。
- **本地纵深加密**：所有代理账密、账号密码、2FA、Cookie 全部经 Windows DPAPI + ChaCha20-Poly1305（`enc2:`）本地加密；支持 60 万轮 PBKDF2 的 `.jpvault` 加密离线备份。
- **面向 500+ 窗口与自动化**：支持批量创建、CSV 导入、1 对 1 自动分配未用代理、Win32 `<5ms` 网格平铺、拟人化群控同步，以及默认开启 Token 鉴权的 Local Open API（附 Python/Node.js Playwright 并发示例）。

### 新手 4 条命令本地打包运行（Windows 10/11）
```powershell
git clone https://github.com/FJXiongZY/jiePower.git
cd jiePower
npm run doctor        # 一键检查 Node/Rust/MSVC/Tauri 环境
npm install
npm run tauri:build   # 输出中英双语 setup.exe 与 .msi 安装包
```

- GitHub 仓库：https://github.com/FJXiongZY/jiePower
- 新手零基础打包与使用指南：https://github.com/FJXiongZY/jiePower/blob/master/docs/GETTING_STARTED.zh-CN.md

欢迎大家体验、提 Issue 或 Star 支持！
```

---

## 4. 国际社区发布文案模板（X / Reddit / Show HN）

### X / Twitter 短推文
```text
Just open-sourced JiePower Browser v2.0 (MIT) — a ~15MB, 100% local-first antidetect fingerprint browser for Windows 10/11 built with Tauri v2 + Rust + React 19.

- Dual C++ engines (Chromium 148 & Camoufox) + open C++20 patch pipeline
- Pre-launch anti-leak gate & proxyKey GeoIP auto-sync
- DPAPI + ChaCha20-Poly1305 local vault & .jpvault v2 backups
- Built-in Local Open API + Playwright concurrency examples
- Instant EN / 中文 UI switcher

Zero cloud lock-in, zero telemetry. Clone & build in minutes:
https://github.com/FJXiongZY/jiePower

#opensource #rustlang #tauri #privacy #playwright
```

### Reddit (`r/opensource`, `r/tauri`, `r/rust`) / `Show HN` 标题
- `Show HN: JiePower Browser – Open-source, local-first antidetect browser built with Tauri v2 & Rust`
- `I built an open-source, 15MB local-first antidetect fingerprint browser in Rust + Tauri v2 (MIT)`

---

## 5. GitHub Release `v2.0.0` 发布说明模板

```markdown
## JiePower Browser v2.0.0

First open-source production release of **JiePower Browser** — a local-first, MIT-licensed antidetect fingerprint browser desktop workspace for Windows 10 & 11 built with **Tauri v2 + Rust + React 19**.

### Highlights
- **Native Windows 10 / 11 Desktop & Bilingual UI**: ~15 MB installer with embedded WebView2 bootstrapper, bilingual EN/中文 NSIS wizard, and instant UI + tray language switching.
- **Dual C++ Stealth Engines**: Supports Fingerprint Chromium 148, Camoufox (Firefox 159), and our open `JiePower-Chromium 148` C++20 patch pipeline — zero Chrome yellow unsupported-flag infobar, zero DoH/AsyncDNS/WebRTC/SAPI leaks.
- **Smart Pre-Launch Anti-Leak Gate**: 4-way parallel GeoIP race with hashed `proxyKey` binding guarantees timezone & language always align with the active proxy exit IP, plus `<-loopback>` port-scan shielding.
- **Local-First Security**: DPAPI + ChaCha20-Poly1305 (`enc2:`) encryption at rest, `.jpvault` v2 encrypted offline backups (600k PBKDF2-SHA256 + AEAD), pure-Rust safe ZIP extraction, and authenticated Local Open API (`127.0.0.1:54345`).
- **Beginner-Friendly Build Experience**: Added `npm run doctor` environment checker, guided `npm run tauri:build` summary output, and bilingual Getting Started guides (`docs/GETTING_STARTED.md` & `docs/GETTING_STARTED.zh-CN.md`).

### Download / Build from Source
- Windows Installer (NSIS, recommended): `JiePower Browser_2.0.0_x64-setup.exe`
- Windows Enterprise Installer (MSI): `JiePower Browser_2.0.0_x64_en-US.msi`
- Build from source: see [Getting Started (EN)](https://github.com/FJXiongZY/jiePower/blob/master/docs/GETTING_STARTED.md) / [新手打包指南 (中文)](https://github.com/FJXiongZY/jiePower/blob/master/docs/GETTING_STARTED.zh-CN.md)
```
