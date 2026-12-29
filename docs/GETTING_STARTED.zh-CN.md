# 新手从零开始：拉取代码、打包安装与快速上手指南

<p align="left">
  <a href="GETTING_STARTED.md">English</a> | <strong>简体中文</strong> · <a href="README.zh-CN.md">返回中文主页</a>
</p>

本指南面向首次接触 Rust / Tauri 的新手，带你在一台全新的 **Windows 10 / 11 (64位)** 电脑上，从克隆仓库、一键自检、打包安装包到成功打开第一个 **BrowserScan 100% 真实度**的独立指纹窗口。

---

## 第一步：3 分钟配置编译环境（仅首次需要）

以普通用户身份打开 **PowerShell**（Windows 10/11 均自带），依次执行以下命令安装 4 个基础工具：

### 方式 A：`winget` 一键自动安装（推荐）

```powershell
# 1. 安装 Git
winget install Git.Git

# 2. 安装 Node.js 20+ 长期支持版（含 npm）
winget install OpenJS.NodeJS.LTS

# 3. 安装 Rust 工具链（rustc + cargo）
winget install Rustlang.Rustup

# 4. 安装 Visual Studio 2022 C++ 生成工具（MSVC 链接器）
winget install Microsoft.VisualStudio.2022.BuildTools --override "--quiet --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
```

安装完成后，**关闭并重新打开一个新的 PowerShell 窗口**，安装 **Tauri v2 命令行工具**：

```powershell
cargo install tauri-cli --version "^2"
```

> **国内网络加速提示（可选）**：如果 `npm install` 或 `cargo` 下载较慢，可临时指定 npm 镜像或本机代理：
> ```powershell
> npm config set registry https://registry.npmmirror.com
> # 若使用本机代理（按实际端口修改）：
> $env:HTTP_PROXY = "http://127.0.0.1:7890"
> $env:HTTPS_PROXY = "http://127.0.0.1:7890"
> ```

### 方式 B：官网手动下载安装

| 工具 | 官方地址 | 安装注意点 |
| --- | --- | --- |
| **Node.js 20+ LTS** | https://nodejs.org/ | 保持默认勾选“Add to PATH” |
| **Rust (rustup)** | https://rustup.rs/ | 保持默认 `x86_64-pc-windows-msvc` |
| **VS 2022 Build Tools** | https://visualstudio.microsoft.com/zh-hans/visual-cpp-build-tools/ | 务必勾选 **“使用 C++ 的桌面开发”** |
| **WebView2 运行时** | https://developer.microsoft.com/microsoft-edge/webview2/ | Win11 已自带；Win10 若未装，安装包也会自动引导 |

---

## 第二步：拉取项目、一键体检与打包运行

```powershell
# 1. 克隆仓库到本地
git clone https://github.com/FJXiongZY/jiePower.git
cd jiePower

# 2. 运行内置环境体检脚本（自动检查 Node / Rust / MSVC / Tauri CLI / WebView2）
npm run doctor

# 3. 安装前端依赖
npm install
```

看到 `npm run doctor` 输出绿色的 **`Environment ready!`** 后，即可任选一种方式运行：

### 方式 1：开发模式直接启动（最快体验）

```powershell
npm run tauri:dev
```

命令会自动构建前端并拉起 JiePower Browser 桌面窗口，适合源码调试和二次开发。

### 方式 2：一键打包正式版安装包（推荐日常使用 / 分发）

```powershell
npm run tauri:build
```

首次编译约需 **2～4 分钟**（后续增量打包约 45 秒）。打包完成后终端会自动打印所有产物的完整路径与体积：

| 打包产物 | 相对路径 | 适用场景 |
| --- | --- | --- |
| **NSIS 双语安装包（推荐）** | `src-tauri\target\release\bundle\nsis\JiePower Browser_2.0.0_x64-setup.exe` | 支持中英双语安装向导，自动创建桌面快捷方式并引导 WebView2 |
| **MSI 企业安装包** | `src-tauri\target\release\bundle\msi\JiePower Browser_2.0.0_x64_en-US.msi` | 适合静默部署或组策略分发 |
| **单文件可执行程序** | `src-tauri\target\release\jiepower-tauri.exe` | 无需安装，双击即可直接运行测试 |

直接双击 **`JiePower Browser_2.0.0_x64-setup.exe`** 完成安装，即可从桌面快捷方式打开 **JiePower Browser**！

> **打包前可选自检**：
> ```powershell
> npm run build      # 前端 TypeScript 类型检查 + Vite 生产构建
> npm run test:rust  # 运行 66 项 Rust 单元与安全测试
> ```

---

## 第三步：首次打开 5 分钟上手全流程

### 1. 安装 C++ 真反检测内核
1. 点击左侧菜单 **「内核管理」**。
2. 推荐一键下载 **Fingerprint Chromium 148**（或 **Camoufox 159**）；若你已按 [`kernel-patches/README.md`](../kernel-patches/README.md) 自编译了 `JiePower-Chromium 148`，也可直接点击“本地导入 ZIP / 文件夹”。
3. 客户端会通过纯 Rust 安全流式解压并自动校验 SHA-256，完成后顶栏会显示 `真反检测内核 1 个`。

### 2. 导入代理 IP 并批量测出口
1. 点击左侧 **「代理 IP」→「+ 批量导入代理」**。
2. 每行粘贴一条代理，自动识别常见格式：
   ```text
   socks5://账号:密码@198.51.100.14:3000
   http://账号:密码@203.0.113.42:8080
   192.0.2.88:3000:账号:密码
   ```
3. 点击 **「一键检测全部」**，采用 4 路并发 GeoIP 竞速自动识别真实出口 IP、国家地区、时区、延迟与住宅/机房 ASN 类型。
4. **国内直连受阻提示**：如果所购海外住宅/ISP 代理在国内无法直连，可在 **「系统设置 → 默认代理入口（前置中转）」** 填写本机代理客户端端口（如 Clash / v2rayN 的 HTTP 入口 `127.0.0.1:7890` 或系统代理端口），开启后所有代理检测与浏览器窗口将自动走链式加密隧道。

### 3. 创建独立指纹窗口
- **单个创建**：点击 **「+ 创建窗口」**，选择 `Windows 10` 或 `Windows 11` 设备画像，绑定代理并保持 **“自动按出口 IP 同步时区与语言”** 开启，点击保存。
- **批量创建**：点击 **「批量创建」** 或 **「CSV 导入」** 一次性生成多个独立窗口，勾选后点击 **「1对1分未用代理」**，自动给每个窗口分配互不重复的代理节点（避免同 IP 撞车）。

### 4. 打开窗口并验证 BrowserScan 100%
1. 保持顶部工具栏 **「启动前必检: 开」**。
2. 点击窗口右侧 **「打开」** —— 客户端会自动校对硬件指纹一致性、按当前代理 `proxyKey` 同步真实出口时区与语言，再启动独立沙盒浏览器。
3. 打开 `https://www.browserscan.net`，确认 **指纹真实度 100%**、**IP 时区一致**、**无 WebRTC / DNS 泄露**、**Bot Detection = No**。

### 5. 进阶功能速览
- **本地加密备份（`.jpvault` v2）**：在 **「系统设置 → 数据备份」** 设置口令导出加密保险箱（`PBKDF2-HMAC-SHA256` 60 万轮 + `ChaCha20-Poly1305`），换机迁移零明文泄露。
- **一键平铺与群控同步**：左侧 **「群控同步」** 支持 Win32 原生 `<5ms` 网格平铺与拟人化多窗口键鼠同步。
- **并发自动化（Playwright / Open API）**：左侧 **「RPA / API」** 复制默认鉴权 Token，配合 [`OPEN_API.md`](OPEN_API.md) 和 [`examples/playwright_concurrent.py`](examples/playwright_concurrent.py) 实现外部脚本多窗口独立指纹并发控制。
- **中英文一键切换**：点击窗口右上角 **`EN` / `中文`** 即可秒级切换全部界面与系统托盘语言。

---

## 第四步：新手常见问题（FAQ）

<details>
<summary><strong>1. 打包报错 <code>link.exe not found</code> 或提示缺少 MSVC 链接器</strong></summary>

说明尚未安装 Visual Studio C++ 生成工具。请安装 **Visual Studio 2022 Build Tools** 并勾选 **“使用 C++ 的桌面开发”**，安装完成后重开 PowerShell 运行 `npm run doctor` 验证。
</details>

<details>
<summary><strong>2. 报错 <code>error: no such command: tauri</code></strong></summary>

请安装 Tauri v2 CLI 并确认 `%USERPROFILE%\.cargo\bin` 已加入系统 `PATH`：
```powershell
cargo install tauri-cli --version "^2"
```
</details>

<details>
<summary><strong>3. 运行 PowerShell 脚本提示“在此系统上禁止运行脚本”</strong></summary>

通过 `npm run doctor` / `npm run tauri:build` 调用时已自动携带 `-ExecutionPolicy Bypass`，一般不会触发拦截。如果直接手动运行 `.ps1` 文件被拦截，请使用：
```powershell
powershell -ExecutionPolicy Bypass -File scripts/doctor.ps1
```
</details>

<details>
<summary><strong>4. 双击自己打包的 <code>setup.exe</code> 时 Windows Defender SmartScreen 弹出蓝框提醒</strong></summary>

自己本地编译的安装包默认没有购买商业 EV 代码签名证书，Windows 会提示“未知发布者”。对你自己从源码构建的安装包，点击 **「更多信息 → 仍要运行」** 即可。
</details>

<details>
<summary><strong>5. 本地用户数据、指纹目录和日志保存在哪里？</strong></summary>

所有数据 100% 存储在你的本机 `%APPDATA%\jiePower Browser\` 目录下，绝不上传任何云端服务器：
- `data\store.json`、`data\proxy_pool.json`（账号密码、2FA、代理凭据与 Cookie 均经 DPAPI + ChaCha20-Poly1305 `enc2:` 加密）
- `kernels\`（已下载或导入的 C++ 反检测浏览器内核）
- `profiles\<id>\`（每个窗口完全独立的浏览器数据目录）
- `logs\app.log`（已内置脱敏，自动抹除代理账密、Token 与订阅地址）
</details>
