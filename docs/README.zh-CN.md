<div align="center">

<img src="assets/cover-banner-zh.png" alt="JiePower Browser 中文宣传封面" width="100%" />

<br />

# JiePower Browser

**开源、本地优先（Local-First）的高性能反检测指纹浏览器桌面端（Windows 10 / 11）**

<p>
  <a href="../README.md">English</a> ·
  <strong>简体中文</strong> ·
  <a href="GETTING_STARTED.zh-CN.md">新手打包上手指南</a> ·
  <a href="OPEN_API.md">Local Open API</a> ·
  <a href="PROMO_KIT.md">开源宣传物料包</a>
</p>

[![License: MIT](https://img.shields.io/badge/License-MIT-2563eb.svg)](../LICENSE)
[![Platform: Windows 10 / 11 x64](https://img.shields.io/badge/Platform-Windows%2010%20%2F%2011%20x64-0ea5e9.svg)](GETTING_STARTED.zh-CN.md)
[![Stack: Tauri v2 + Rust + React 19](https://img.shields.io/badge/Stack-Tauri%20v2%20%7C%20Rust%20%7C%20React%2019-1d4ed8.svg)](#目录结构)
[![i18n: 中文 / English](https://img.shields.io/badge/i18n-%E4%B8%AD%E6%96%87%20%2F%20English-10b981.svg)](#核心特性)
[![Tests: 66 Rust Unit & Security Tests](https://img.shields.io/badge/Rust%20%E6%B5%8B%E8%AF%95-66%20%E9%A1%B9%E5%85%A8%E9%80%9A%E8%BF%87-16a34a.svg)](#测试与质量验证)

</div>

---

**JiePower Browser** 是一款基于 **Tauri v2 + Rust + React 19 + Pure Vite 6** 构建的 **MIT 开源、100% 本地优先** 指纹 / 反检测浏览器工作台，面向多账号隔离运营、跨境业务、跨地域本地化 QA 测试与 Playwright / RPA 并发自动化场景 —— **零强制云端登录、零按窗口数订阅收费、零遥测上报**。

---

## 新手快速开始：拉下项目即可打包运行

第一次接触 Rust / Tauri？推荐先看 3 分钟图文级 **[《新手从零拉取、打包与上手指南》](GETTING_STARTED.zh-CN.md)**（含 `winget` 一键装环境与国内镜像加速命令）。

### 环境要求（Windows 10 / 11 64位）
- **Node.js 20+ LTS** · **Rust Stable (`rustup`)** · **VS 2022 C++ 生成工具 (MSVC)** · **Tauri CLI v2 (`cargo install tauri-cli --version "^2"`)**

### 4 条命令克隆、自检并打包安装包

```powershell
# 1. 克隆仓库到本地
git clone https://github.com/FJXiongZY/jiePower.git
cd jiePower

# 2. 一键检查 Windows 编译环境（缺什么会直接给出安装命令）
npm run doctor

# 3. 安装前端依赖并启动开发预览
npm install
npm run tauri:dev

# 4. 或直接一键打包 Windows 正式安装包（中英双语 NSIS + MSI）
npm run tauri:build
```

打包完成后直接双击生成的安装包即可安装使用：

- **推荐双击安装（中英双语 NSIS）**：`src-tauri\target\release\bundle\nsis\JiePower Browser_2.0.0_x64-setup.exe`
- **企业静默安装包（MSI）**：`src-tauri\target\release\bundle\msi\JiePower Browser_2.0.0_x64_en-US.msi`
- **免安装单文件运行**：`src-tauri\target\release\jiepower-tauri.exe`

---

## 界面预览与核心架构

<div align="center">
  <img src="assets/ui-workspace-zh.png" alt="JiePower Browser 简体中文主界面" width="96%" />
  <br />
  <sub>清爽高 DPI Windows 10/11 原生桌面工作台，支持顶栏一键切换 <code>EN / 中文</code>、硬件一致性评分、住宅/机房 ASN 标识与启动前防泄露门禁。</sub>
</div>

<br />

<div align="center">
  <img src="assets/features-overview.png" alt="JiePower Browser 四大核心技术架构" width="96%" />
</div>

---

## 核心特性

- **Windows 10 / 11 原生兼容 & 全界面秒切中英文（`EN / 中文`）**
  - 全面适配 **Windows 10 (1809–22H2) 与 Windows 11 (21H2–24H2+)**：原生 Win32 进程树存活校验、系统注册表代理自动检测、`Windows 10` / `Windows 11` 独立硬件指纹画像、内嵌 **WebView2 Evergreen 自动引导** 与 **中英双语 NSIS 安装向导**。
  - 点击右上角 `EN / 中文` 按钮瞬时切换全应用界面、弹窗、启动前拦截提示及 **Windows 系统托盘菜单**，无需重启客户端。
- **双 C++ 反检测真内核 + 开放 Chromium 补丁流水线**
  - 支持用户一键下载或自编译 **JiePower-Chromium 148**（零命令行 `argv` 指纹参数暴露、Edge-Aware 零纯色失真 Canvas、原生 WebRTC Replace、原生端口扫描防护，默认免专利编解码配置）、**Fingerprint Chromium 148** 与 **Camoufox (Firefox 159)**。
  - 彻底消除 Chrome 顶部不受支持参数黄色横幅、WebGL/WebGPU 硬件冲突、WebRTC / DNS / DoH / IPv6 泄露与 Windows SAPI 语音泄露。
- **启动前防泄露门禁 & 安全代理中转**
  - 启用「启动前必检」后自动校对硬件 OS/GPU 一致性，并将每条 GeoIP 缓存绑定到哈希化 `proxyKey`：一旦更换代理或缓存过期，自动执行 **4 路并发 Hedged GeoIP 竞速**，确保 `--timezone`、`--lang` 与 `Accept-Language` 始终与真实出口 IP 一致（轻松达成 BrowserScan 100%）。
  - 支持 `HTTP`、`HTTPS`（基于 `rustls + webpki-roots` 的真 TLS 1.2/1.3 加密隧道）与 `SOCKS5` 代理池批量导入、8 路并发测出口、1 对 1 未用代理自动分配、同 IP `共用×N` 撞车预警，以及前置代理入口链式转发。
  - 端口扫描防护自动注入 `--proxy-bypass-list=<-loopback>`（Chromium）与 `network.proxy.allow_hijacking_localhost`（Camoufox），杜绝网页探测本机端口。
- **纵深本地安全架构**
  - **DPAPI + ChaCha20-Poly1305 信封加密（`enc2:`）**：主密钥采用 256-bit OS CSPRNG（`getrandom`）+ Windows DPAPI Fail-Closed 保护，覆盖窗口密码、2FA 秘钥、代理凭据、Cookie 与订阅地址；磁盘 HTML 与扩展配置绝不落盘明文密码。
  - **本地加密保险箱（`.jpvault` v2）**：采用 `PBKDF2-HMAC-SHA256`（600,000 轮）+ 头元数据 AAD 绑定 `ChaCha20-Poly1305 AEAD` 加密（向后兼容 v1 恢复），导入备份自动清洗高危执行配置。
  - **纯 Rust 安全 ZIP 解压**：内核与扩展 ZIP 导入完全由纯 Rust `zip` 流式完成，内置 Zip-Slip、符号链接与解压体积炸弹拦截（零 PowerShell 调用）。
  - **默认鉴权的 Local Open API (`127.0.0.1:54345`)**：仅监听本机回环、默认开启 256-bit Token 鉴权、过滤高危参数、显式传入 `enableCdp: true` 才开放 CDP，内置 10 秒请求总超时与日志敏感信息自动脱敏。
- **大规模并发工作台（面向 500+ 窗口）**
  - 进程内 `StoreCache`、单事务批量创建与 CSV 导入、分批错峰批量启动与宿主机内存熔断、Win32 原生 `<5ms` 网格平铺、拟人化群控同步、内置 MV3 网页双语/整页翻译助手、`Ctrl+K` 全键盘命令面板与孤儿 Profile 存储清理。

---

## 为什么选择 JiePower Browser？

| 对比维度 | JiePower Browser（MIT 开源） | 常见云端商业指纹浏览器 |
| --- | --- | --- |
| **数据归属** | 100% 本地存储（`%APPDATA%` + DPAPI/AEAD） | 强制注册账号、Cookie/配置上传云端 |
| **窗口配额与费用** | 本地无限窗口 · 永久免费开源 | 按窗口数量/席位按月付费 |
| **客户端体量** | ~15 MB 原生 Rust + Tauri v2 | ~150–300 MB Electron 壳体 |
| **反检测内核** | 双 C++ 真内核（Chromium 148 + Camoufox 159）+ 开源补丁 | 封闭黑盒内核 |
| **自动化能力** | 内置 Local Open API + Playwright / CDP 示例 | 常限制在付费套餐或额外收费 |

---

## 完整文档导航

| 分类 | 文档链接 |
| --- | --- |
| **新手入门** | [新手从零拉取打包与上手指南（中文）](GETTING_STARTED.zh-CN.md) · [Beginner Guide (English)](GETTING_STARTED.md) |
| **自动化与 API** | [Local Open API 接口文档](OPEN_API.md) · [OpenAPI 3.0 规范](openapi.yaml) · [Playwright Python 并发示例](examples/playwright_concurrent.py) · [Playwright Node.js 并发示例](examples/playwright_concurrent.mjs) |
| **迁移与自编译内核** | [从比特浏览器迁移指南](MIGRATION_FROM_BITBROWSER.md) · [JiePower-Chromium 148 C++20 补丁与编译](../kernel-patches/README.md) |
| **开源推广与发布** | [开源宣传图、封面、标题与宣发文案包](PROMO_KIT.md) · [更新日志 CHANGELOG](../CHANGELOG.md) |
| **治理、安全与合规** | [MIT 开源协议](../LICENSE) · [安全策略](../.github/SECURITY.md) · [隐私声明](PRIVACY.md) · [使用条款](TERMS.md) · [第三方许可](THIRD_PARTY_NOTICES.md) · [贡献指南](../.github/CONTRIBUTING.md) · [行为准则](../.github/CODE_OF_CONDUCT.md) |

---

## 目录结构

```text
jiePower/
├── .github/                # CI、Dependabot、Issue/PR 模板、贡献指南、安全策略与行为准则
├── docs/
│   ├── assets/             # 中英主封面、GitHub Social Preview、核心架构图、脱敏真机界面截图
│   ├── examples/           # Playwright 多窗口独立指纹并发脚本（Python / Node.js）
│   ├── GETTING_STARTED*.md # 新手零基础环境安装、一键打包与首次上手指南（中/英）
│   ├── OPEN_API.md         # Local Open API 文档与 openapi.yaml 规范
│   ├── PROMO_KIT.md        # GitHub 标题/标签、封面配置指引与中英文社区宣发文案
│   └── README.zh-CN.md     # 简体中文主页
├── kernel-patches/         # Chromium 148 C++20 反检测补丁与免专利默认编译脚本
├── scripts/                # doctor.ps1 环境体检、引导式 tauri-build.ps1 / tauri-dev.ps1 与冒烟脚本
├── src/
│   ├── renderer/           # React 19 + Pure Vite 6 桌面 UI 与 Tauri Bridge
│   └── shared/             # 前后端共享 TypeScript 类型定义
└── src-tauri/              # Tauri v2 + Rust 后端（DPAPI/AEAD 加密、代理桥、Open API、群控、Win32 FFI）
```

---

## 测试与质量验证

```powershell
# 前端 TypeScript 类型检查与生产构建
npm run build

# 运行全部 66 项 Rust 单元与安全测试（加解密、代理桥、安全 ZIP、Open API、GeoIP 同步）
npm run test:rust
```

---

## 商标免责声明

JiePower Browser 为独立开源项目，与比特浏览器（BitBrowser）、Google LLC（Chrome / Chromium）及 Mozilla Corporation（Firefox）无任何隶属、背书或赞助关系。文档中提及的第三方名称仅用于协议兼容与迁移说明，其商标归各自权利人所有。
