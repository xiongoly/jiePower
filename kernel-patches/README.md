# JiePower-Chromium C++20 Stealth Kernel

`JiePower-Chromium` 是基于官方 **Chromium `148.0.7778.215`** 源码定制的开源 C++20 隐身内核补丁工程。

## 四大原生 C++ 隐身支柱（已通过 MSVC `/W4 /WX` 与 Chromium 148 上游源码严格锚点校验）

| 支柱 | 核心能力 | 实测防风控收益 |
|---|---|---|
| **1. 零参数 `argv` 隐身启动** | `ChromeMainDelegate::BasicStartupComplete` 从 `<profile>/jiepower_fp.json`（UTF-8 中文路径安全）加载配置，并通过继承只读环境同步到 Renderer 与 Network Utility 进程 | 命令行与原版 Google Chrome **完全一致**，彻底消除 `--fingerprint=*` 特征暴露 |
| **2. 边缘感知 Canvas + 全栈硬件拟真** | `BaseRenderingContext2D::getImageDataInternal` + `ImageDataBuffer::EncodeImage` + `ImageDataBuffer::ToDataURL` 统一调用 `ApplyEdgeAwareCanvasNoise`；同步打通 WebGL、WebGPU 四元组、DirectWrite 字体白名单、AudioBuffer 单次构造扰动与 W3C `deviceMemory <= 8` | 纯色 `fillRect()` Canvas 测谎像素失真 **`0`**，同时抗锯齿文字/弧线按种子唯一且三端 API 结果完全一致 |
| **3. 原生 WebRTC Replace** | 同时拦截 `RTCIceCandidate::address/relatedAddress/candidate` 与 `RTCSessionDescription::sdp` | 同步改写 `c=IN IP4`、`typ host`、`typ srflx` 与 `raddr`，既保留正常音视频连通性又杜绝真实公网/内网 IP 泄漏 |
| **4. 原生网络层端口扫描防护** | 在 Network Service 进程同时拦截 `WebSocket::AddChannel` 与 `CorsURLLoaderFactory::CreateLoaderAndStart` | 跨源探测 `127.0.0.1`、`localhost`、`[::1]` 与 RFC-1918 内网段全部返回 `ERR_BLOCKED_BY_CLIENT`（白名单端口与本机开发放行） |

---

## 快速验证（本机 < 15 秒，无需下载全量 Chromium 源码）

```powershell
# 1. MSVC 2022 /W4 /WX 编译运行全部四大支柱 C++20 单测
cl /nologo /utf-8 /W4 /WX /EHsc /std:c++20 /I kernel-patches\include kernel-patches\src\jiepower_config.cc kernel-patches\tests\jiepower_config_test.cc /Fe:jiepower_cpp_test.exe
.\jiepower_cpp_test.exe

# 2. 拉取上游 Chromium 148.0.7778.215 真实目标文件并执行 3 轮严格锚点 + 幂等复验
python kernel-patches\verify_chromium_anchors.py --tag 148.0.7778.215
```

---

## 云端一键编译 ZIP 并发布到 GitHub Releases

1. 将代码推送至 GitHub 仓库（`FJXiongZY/jiePower`），自动触发 `.github/workflows/build-jiepower-chromium.yml` 中的 **`verify-cpp-and-anchors`** 免费校验任务（约 45 秒）。
2. 在 GitHub Actions → **Build JiePower-Chromium 148 (Windows x64)** 点击 **Run workflow**：
   - `chromium_tag`: `148.0.7778.215`
   - `source_mode`: `tarball`（官方 `-lite.tar.xz`，免 60GB `.git` 历史）或 `depot_tools`
   - `runner_label`: 填入 `windows-latest-16-cores`（GitHub Larger Runner）或 `self-hosted`（16C+/64GB/180GB Windows 机器）
   - `publish_release`: `true`（编译完成后自动发布 `kernel-v148.0.7778.215` Release，含 `JiePower-Chromium-148.0.7778.215-win64.zip`、`SHA256SUMS.txt` 与 `jiepower-kernel-manifest.json`）
3. 打开 **JiePower Browser → 内核管理**：
   - 点击 **云端一键安装自研 JiePower-Chromium 148**（自动拉取最新 GitHub Release 并执行 SHA-256 完整性校验），或
   - 点击 **导入自研 JiePower-Chromium ZIP** 离线导入并自动置为最高优先级默认 Chromium 内核。
