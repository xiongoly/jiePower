# Contributing to JiePower Browser

感谢你关注并愿意参与 **JiePower Browser** 开源项目！本文档介绍本地开发环境搭建、项目目录结构、测试规范以及提交 Pull Request 的要求。

---

## 1. 开发环境准备

- **操作系统**：Windows 10 / 11 (x64)
- **Node.js**：20+（推荐 22 LTS）
- **Rust**：Stable 工具链（`rustup`）
- **C++ 编译工具**：Visual Studio 2022 Build Tools（需勾选「使用 C++ 的桌面开发」与 Windows SDK）
- **Tauri CLI**：`cargo install tauri-cli`

```bash
# 克隆仓库并安装前端依赖
git clone https://github.com/FJXiongZY/jiePower.git
cd jiePower
npm install
```

---

## 2. 核心架构导览

| 目录 / 模块 | 职责说明 |
|---|---|
| `src/renderer/src/main.tsx` | React 19 + Pure Vite 6 主界面与交互逻辑 |
| `src/renderer/src/tauri-bridge.ts` | 前端 Tauri IPC 桥接层 |
| `src/shared/types.ts` | 前后端共享 TypeScript 类型定义 |
| `src-tauri/src/lib.rs` | 核心状态存储（带内存缓存 `StoreCache`）、环境生命周期、批量并发控制与 Tauri Command 注册 |
| `src-tauri/src/secret_store.rs` | `enc2:` 信封加密（ChaCha20-Poly1305 + 单次 Windows DPAPI 封装主密钥，兼容旧 `dpapi:` 自动升级） |
| `src-tauri/src/proxy_bridge.rs` | 本地认证代理桥接、两跳前置中转、SSRF/回环拦截与快速代理握手探测 |
| `src-tauri/src/proxy_pool.rs` | 独立代理 IP 池管理与加密落盘 |
| `src-tauri/src/kernel_manager.rs` | 多反检测内核发现、优先级调度与零泄露启动参数生成 |
| `src-tauri/src/open_api.rs` | 兼容比特浏览器协议的 `127.0.0.1:54345` Local Open API |
| `src-tauri/src/sys_metrics.rs` | 原生 Win32 内存统计与完整浏览器进程树（主进程 + Renderer + GPU）RAM 聚合 |
| `kernel-patches/` | 自研 `JiePower-Chromium 148` C++20 补丁及上游源码锚点校验脚本 |

---

## 3. 常用开发与验证命令

在提交 PR 之前，请确保本地全部检查通过：

```powershell
# 1. 前端 TypeScript 严格检查 + Vite 生产构建
npm run build

# 2. Rust 全量单元测试（请在 VS 2022 x64 Native Tools 环境或已配置 MSVC 环境中运行）
cargo test --lib --manifest-path src-tauri/Cargo.toml

# 3. 验证自研 Chromium 148 补丁锚点（修改 kernel-patches/ 时必跑）
python kernel-patches/verify_chromium_anchors.py --tag 148.0.7778.215

# 4. 启动本地桌面开发调试
npm run tauri:dev

# 5. 构建 Windows 正式安装包（MSI + NSIS）
npm run tauri:build
```

---

## 4. 代码与 PR 规范

1. **安全与隐私红线**：
   - 严禁在代码、测试数据、文档、截图或提交日志中硬编码真实代理账号、密码、本地订阅链接（如 `subscribe?token=...`）、用户数据目录、API Key 或真实个人账号信息。
   - 请使用 RFC 5737 保留测试网段（如 `198.51.100.x`、`203.0.113.x`）或 `127.0.0.1` 本地 Mock 服务编写测试；示例脚本统一存放于 `docs/examples/`。
2. **零外部非必要依赖**：
   - Rust 后端优先复用标准库、`vault_crypto` 与轻量 crate；前端保持 Pure Vite + React 精简体积。
3. **测试覆盖**：
   - 新增或修改核心后端逻辑（加密、代理桥、Open API、内核启动、数据存储）请补充对应的 Rust `#[test]` 单元测试。
4. **提交说明**：
   - 建议使用清晰的 Conventional Commits 风格，例如：`feat(proxy): ...`、`fix(modal): ...`、`perf(store): ...`、`docs: ...`。

---

## 5. 合规与合法使用边界

JiePower Browser 仅面向合法的软件自动化测试、跨地域本地化联调、隐私隔离与合规多账号运营场景。请勿提交用于绕过人机验证（CAPTCHA）、恶意爬虫攻击或侵犯他人合法权益的功能补丁。
