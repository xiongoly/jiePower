# 5 分钟从 BitBrowser（比特浏览器）平滑迁移至 JiePower Browser

JiePower Browser 在界面工作流、代理池、Cookie 导入格式以及 `:54345` Local Open API 上均针对比特浏览器用户做了深度兼容，现有自动化脚本通常 **0 行代码改动**即可直接运行。

---

## 第一步：安装 C++ 真反检测内核（1 分钟）

1. 打开 JiePower Browser，点击左侧 **内核管理**。
2. 推荐一键安装双内核：
   - **JiePower-Chromium 148**（自研零参数隐身内核，优先使用）或 **Fingerprint Chromium 148**
   - **Camoufox 159 (Firefox)**（高风控站点备选，天然具备独立 TLS/Gecko 栈）

---

## 第二步：批量迁移代理 IP 与窗口（2 分钟）

### 2.1 导入代理 IP 池
1. 进入 **代理 IP** → 点击 **批量导入代理**。
2. 直接粘贴原代理列表（支持 `socks5://user:pass@ip:port`、`http://...`、`ip:port:user:pass`、`ip:port` 混合格式），自动去重。
3. 点击 **全部并发测速**，自动识别出口 IP、国家城市、时区以及 **住宅 / 机房 ASN 类型**。

### 2.2 批量迁移账号与环境（CSV）
1. 从比特浏览器导出 Excel/CSV（或按模板整理）。
2. 在 JiePower **浏览器窗口** → **CSV 导入/导出** 中粘贴，支持字段：
   `name, group, platform, homepage, proxyType, proxyHost, proxyPort, proxyUsername, proxyPassword, accountUsername, accountPassword, twoFactorSecret, notes`
3. 勾选新导入的窗口，点击 **1对1自动分配** 即可为每个窗口绑定不同的未使用代理，杜绝同 IP 撞车。

### 2.3 迁移登录态（Cookie）
- 编辑对应窗口 → 点击左侧 **Cookie** 锚点 → 直接粘贴从比特导出的 **JSON 数组** 或 **Netscape 格式** Cookie → 保存即可生效。

---

> 注：JiePower Browser 为独立开源项目，与比特浏览器（BitBrowser）无隶属或背书关系。以下对比仅用于协议兼容与用户平滑迁移说明。

## 第三步：现有 Python / Node.js 自动化脚本平滑切换（1 分钟）

JiePower 默认监听在 `http://127.0.0.1:54345`（若本机同时开着其他客户端占用 54345，JiePower 会自动顺延到 `54346` 并在「RPA / API」页面顶部展示实际端口）。出于本地安全防护，新安装默认开启 `x-api-key` 鉴权，且 `/browser/open` 需显式传 `"enableCdp": true` 才会暴露调试端口：

| 原 BitBrowser API | JiePower Browser 兼容状态 |
|---|---|
| `POST /browser/list` | 完全兼容 |
| `POST /browser/create` | 完全兼容（额外支持 `engineType: "firefox"`） |
| `POST /browser/update` / `/browser/update/partial` | 完全兼容 |
| `POST /browser/open` | 完全兼容，返回 `data.http` 与 `data.ws` |
| `POST /browser/close` / `/browser/close/all` | 完全兼容 |
| `POST /browser/pids/alive` | 完全兼容 |
| `POST /windowbounds` | 完全兼容（升级为原生 Win32 `<5ms` 平铺） |

只需关闭原比特客户端（释放 `54345`）或将脚本中的端口指向 JiePower 面板显示的端口，即可直接接管 Playwright / Puppeteer / Selenium！

---

## 第四步：开启 JiePower 独有进阶防风控能力

- **同 IP 撞车雷达**：表格中自动标红 `共用×N`，避免多个主号误用同一出口。
- **窗口级零外挂模式**：在编辑窗口 → 内核与隐匿安全 中将高风控主号设为 **纯净零外挂**，防止带调试权限的扩展污染环境。
- **加密保险箱 `.jpvault`**：在 **系统设置** 输入 8 位以上主密码并点击 **导出加密保险箱**，所有环境、代理池与配置将以 PBKDF2-HMAC-SHA256（600,000 轮）+ ChaCha20-Poly1305 AEAD 加密落盘（无密码明文备份则会自动排除本机订阅地址与 API Token 等私密字段）。
