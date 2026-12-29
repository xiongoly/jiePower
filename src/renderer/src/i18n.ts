export type UiLang = 'zh-CN' | 'en-US'

const STORAGE_KEY = 'jiepower_ui_lang'

export function normalizeUiLang(raw?: string | null): UiLang {
  if (!raw) return 'zh-CN'
  return raw.toLowerCase().startsWith('en') ? 'en-US' : 'zh-CN'
}

export function detectInitialLang(): UiLang {
  try {
    const saved = window.localStorage.getItem(STORAGE_KEY)
    if (saved === 'zh-CN' || saved === 'en-US') return saved
  } catch {
    // ignore storage errors
  }
  const nav = (navigator.language || 'zh-CN').toLowerCase()
  return nav.startsWith('zh') ? 'zh-CN' : 'en-US'
}

export function persistUiLang(lang: UiLang): void {
  try {
    window.localStorage.setItem(STORAGE_KEY, lang)
  } catch {
    // ignore storage errors
  }
  document.documentElement.lang = lang
  document.title = lang === 'en-US' ? 'JiePower Browser' : 'JiePower Browser · 指纹浏览器'
}

export function tr(lang: UiLang, zh: string, en: string): string {
  return lang === 'en-US' ? en : zh
}

const EXACT_BACKEND_EN: Record<string, string> = {
  '窗口配置': 'Profile Config',
  '授权状态': 'License Status',
  '进程状态': 'Process State',
  '反检测内核': 'Antidetect Kernel',
  '数据目录': 'Profile Storage',
  '扩展目录': 'Extensions',
  '扩展隔离': 'Extension Isolation',
  '指纹一致性校验': 'Fingerprint Consistency',
  '指纹 OS / 显卡一致性': 'OS / GPU Consistency',
  '分辨率合法性': 'Viewport Validity',
  'CPU / 内存 W3C 规范': 'CPU / Memory W3C Spec',
  'WebRTC 防泄露策略': 'WebRTC Leak Protection',
  '端口扫描保护': 'Port-Scan Protection',
  '代理网络': 'Proxy Network',
  'IP 防撞车检测': 'Exit IP Collision Check',
  '环境配置结构完整': 'Profile structure is valid',
  '未找到该窗口环境配置': 'Browser profile configuration not found',
  '授权有效，可正常启动': 'License is active and ready to launch',
  '当前授权已过期或未激活': 'License has expired or is not activated',
  '无重复运行进程冲突': 'No conflicting running process',
  '该窗口已在运行中，再次点击将直接聚焦或跳过重复拉起': 'Profile is already running; launching again will skip duplicate startup',
  '独立用户配置与缓存目录可读写': 'Isolated profile & cache directory is writable',
  '已开启纯净零外挂模式（高风控推荐）': 'Clean zero-extension mode enabled (recommended for high-risk sites)',
  '未启用独立代理，将使用本机直连网络（多号易关联）': 'No dedicated proxy configured; using direct local connection',
  '已开启代理但未填写有效主机或端口': 'Proxy is enabled but host or port is missing',
  '该窗口正在启动中，请勿重复点击': 'This profile is already launching, please wait',
  '请先启用自定义代理后再检测': 'Please enable custom proxy before testing',
  '请填写有效的代理主机和端口': 'Please enter a valid proxy host and port',
  '代理配置不完整（缺少主机或端口）': 'Incomplete proxy configuration (host or port missing)',
  '主控窗口未运行，请先打开主控窗口': 'Master window is not running. Please launch it first',
  '请至少选择一个受控从窗口': 'Please select at least one controlled slave window',
  '没有匹配到运行中的目标窗口或有效文本行': 'No matching running windows or valid text lines found',
  '恢复备份前请先关闭所有正在运行的浏览器窗口': 'Close all running browser windows before restoring a backup',
  '无效的 JiePower 备份文件格式': 'Invalid JiePower backup file format',
  'CSV 内容为空': 'CSV content is empty',
  '路径为空': 'Path is empty',
  '所选内核 ZIP 文件不存在': 'Selected kernel ZIP file does not exist',
  '压缩包内未找到 jiepower-chrome.exe 或 chrome.exe': 'Neither jiepower-chrome.exe nor chrome.exe was found inside the ZIP archive',
  'Local Open API 当前未启动，请先点击「启动服务」': 'Local Open API is stopped. Click "Start Service" first',
  '代理连接超时（8 秒内无响应，节点可能已失效或需开启前置中转）': 'Proxy timed out (no response within 8s; node may be down or require an entry relay proxy)',
  '无法连接到代理服务器（主机/端口不可达，或国内网络需先在「系统设置」开启前置代理中转）': 'Cannot connect to proxy server (host/port unreachable, or enable Entry Relay Proxy in Settings)',
  '代理认证失败（用户名或密码错误，请检查并重新填写）': 'Proxy authentication failed (check proxy username and password)',
  '当前代理节点拒绝转发连接（节点可能已过期、流量耗尽、IP 白名单未放行，或代理服务商临时故障）': 'Proxy rejected the tunnel connection (node may be expired, out of traffic, IP-restricted, or temporarily failing)',
  '前置中转代理无法连接（请检查「系统设置」中的前置代理入口是否开启并正常运行）': 'Cannot reach Entry Relay Proxy (check your relay proxy configuration in Settings)',
  '前置中转代理未能连上目标代理（前置节点可能超时或不支持转发该端口）': 'Entry Relay Proxy failed to reach the target proxy (relay timed out or blocks that port)',
  '代理服务器域名解析失败（请检查代理主机地址是否拼写正确）': 'Proxy DNS resolution failed (verify the proxy hostname)',
  '已开启自定义代理但未填写有效主机或端口，请先编辑窗口修复代理配置': 'Proxy is enabled without a valid host/port. Edit the profile to fix it',
  '已开启自定义代理但未填写有效主机或端口': 'Proxy is enabled without a valid host/port',
  'macOS 系统画像错误搭配了 Windows (Win32 / Direct3D11) 硬件参数，极易被风控识别，请在编辑窗口重新随机生成指纹或切换 macOS 预设': 'macOS persona is mismatched with Windows (Win32 / Direct3D11) hardware parameters. Regenerate fingerprint or pick a macOS preset',
  'Windows 系统画像错误搭配了 macOS (MacIntel / Apple GPU) 硬件参数，请在编辑窗口重新随机生成指纹或切换 Windows 预设': 'Windows persona is mismatched with macOS (MacIntel / Apple GPU) hardware parameters. Regenerate fingerprint or pick a Windows preset',
  '当前 WebRTC 为「真实网络」模式，存在暴露宿主机真实 IP 风险，建议切换为「替换」或「禁用非代理 UDP」': 'WebRTC is set to "Real", risking host IP exposure. Switch to "Replace" or "Disable Non-Proxy UDP"',
  '当前已关闭 127.0.0.1 端口扫描保护，建议开启以防网站探针扫描本地服务': 'Localhost port-scan protection is disabled; enable it to block local port probing'
}

export function translateBackendText(text: string, lang: UiLang): string {
  if (lang !== 'en-US' || !text) return text
  const trimmed = text.trim()
  if (EXACT_BACKEND_EN[trimmed]) return EXACT_BACKEND_EN[trimmed]

  let out = trimmed
  // Dynamic pattern translations for Rust backend preflight / launch / error messages
  out = out
    .replace(/^已就绪：(.+)$/, 'Ready: $1')
    .replace(/^当前回退为系统浏览器 (.+)，建议在『内核管理』安装 C\+\+ 真反检测内核$/, 'Fallback to system browser $1. Install a native C++ antidetect kernel in Kernel Manager')
    .replace(/^已配置 (\d+) 个有效外部扩展$/, '$1 valid external extension(s) configured')
    .replace(/^部分扩展缺少 manifest\.json（启动时将自动跳过）：(.+)$/, 'Missing manifest.json (will skip on launch): $1')
    .replace(/^出口 IP ([^\s]+) 正被 (\d+) 个窗口共用，存在账号关联风险！$/, 'Exit IP $1 is shared by $2 profiles — account linkage risk!')
    .replace(/^([A-Z0-9]+) ([^\s]+) 已通（([^\s]+) · 机房 ASN，高风控平台建议换住宅 IP）$/, '$1 $2 OK ($3 · Datacenter ASN; residential IP recommended)')
    .replace(/^([A-Z0-9]+) ([^\s]+) 已验通（独立出口 ([^）]+)）$/, '$1 $2 verified (dedicated exit $3)')
    .replace(/^([A-Z0-9]+) ([^\s]+) 端口可达，建议先点『测出口』同步时区与语言$/, '$1 $2 reachable — click "Check Exit IP" to sync timezone & language')
    .replace(/^([A-Z0-9]+) ([^\s]+) 尚未检测（若依赖前置代理中转请点击『测出口』验证）$/, '$1 $2 not yet tested (click "Check Exit IP" to verify)')
    .replace(/^(Windows|macOS) 画像一致 · (\d+)核\/(\d+)GB · (\d+)×(\d+) · WebRTC=(.+)$/, '$1 coherent · $2C/$3GB · $4x$5 · WebRTC=$6')
    .replace(/^宿主机内存占用已达 (\d+)%，已自动暂停批量打开以防卡死或 GPU 崩溃$/, 'Host RAM usage reached $1%; paused remaining batch launches to prevent system freeze or GPU crash')
    .replace(/^出口 IP 已变更（原 ([^\s]+) → 现 ([^）]+)），已触发安全熔断阻止打开窗口$/, 'Exit IP changed ($1 -> $2); launch blocked by IP-change safety guard')
    .replace(/^代理国家\/地区已漂移（原 ([^\s]+) → 现 ([^）]+)），已触发安全熔断阻止打开窗口$/, 'Proxy country drifted ($1 -> $2); launch blocked by country-change safety guard')
    .replace(/^代理网关 ([^\s]+) 不可达，已按配置禁止启动窗口$/, 'Proxy gateway $1 is unreachable; launch blocked as configured')
    .replace(/^当前分辨率 (\d+)×(\d+) 异常偏小，建议恢复常见桌面或移动分辨率$/, 'Viewport $1x$2 is unusually small; use a standard desktop or mobile resolution')
    .replace(/^当前配置 (\d+)核 \/ (\d+)GB 不符合常见 W3C 上限（推荐 4~16 核、4 或 8 GB）$/, 'Hardware $1C / $2GB is outside common W3C bounds (recommended: 4-16 cores, 4 or 8 GB)')
    .replace(/^代理连接超时（([^）]+)）$/, 'Proxy connection timed out ($1)')
    .replace(/^代理服务器拒绝连接（([^）]+)）$/, 'Proxy rejected connection ($1)')
    .replace(/^代理握手失败（([^）]+)）$/, 'Proxy handshake failed ($1)')
    .replace(/^无法连接 ([^:]+): (.+)$/, 'Unable to connect to $1: $2')

  return out
}
