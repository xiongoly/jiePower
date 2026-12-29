import React, { useEffect, useMemo, useRef, useState } from 'react'
import ReactDOM from 'react-dom/client'
import { installTauriBridge } from './tauri-bridge'
import { detectInitialLang, normalizeUiLang, persistUiLang, tr, translateBackendText, type UiLang } from './i18n'
import { generateTotp } from './totp'
import { isUnlimitedEnvironmentLicense } from '../../shared/types'
import Bot from 'lucide-react/dist/esm/icons/bot.js'
import ChevronLeft from 'lucide-react/dist/esm/icons/chevron-left.js'
import ChevronRight from 'lucide-react/dist/esm/icons/chevron-right.js'
import Cookie from 'lucide-react/dist/esm/icons/cookie.js'
import Copy from 'lucide-react/dist/esm/icons/copy.js'
import Cpu from 'lucide-react/dist/esm/icons/cpu.js'
import Download from 'lucide-react/dist/esm/icons/download.js'
import Eraser from 'lucide-react/dist/esm/icons/eraser.js'
import ExternalLink from 'lucide-react/dist/esm/icons/external-link.js'
import FileText from 'lucide-react/dist/esm/icons/file-text.js'
import Fingerprint from 'lucide-react/dist/esm/icons/fingerprint.js'
import Globe2 from 'lucide-react/dist/esm/icons/globe-2.js'
import KeyRound from 'lucide-react/dist/esm/icons/key-round.js'
import Layers from 'lucide-react/dist/esm/icons/layers.js'
import MapPin from 'lucide-react/dist/esm/icons/map-pin.js'
import Monitor from 'lucide-react/dist/esm/icons/monitor.js'
import MoreVertical from 'lucide-react/dist/esm/icons/more-vertical.js'
import Play from 'lucide-react/dist/esm/icons/play.js'
import Plus from 'lucide-react/dist/esm/icons/plus.js'
import RefreshCw from 'lucide-react/dist/esm/icons/refresh-cw.js'
import RotateCcw from 'lucide-react/dist/esm/icons/rotate-ccw.js'
import Save from 'lucide-react/dist/esm/icons/save.js'
import Search from 'lucide-react/dist/esm/icons/search.js'
import Settings from 'lucide-react/dist/esm/icons/settings.js'
import ShieldCheck from 'lucide-react/dist/esm/icons/shield-check.js'
import Shuffle from 'lucide-react/dist/esm/icons/shuffle.js'
import Trash2 from 'lucide-react/dist/esm/icons/trash-2.js'
import Upload from 'lucide-react/dist/esm/icons/upload.js'
import X from 'lucide-react/dist/esm/icons/x.js'
import type {
  AppLogEntry,
  AppSettings,
  BookmarkItem,
  BrowserEnvironment,
  ExtensionItem,
  FingerprintProfile,
  KernelInfo,
  KernelKind,
  LicenseState,
  OpenApiRequestLog,
  OpenApiStatus,
  PersonaPreset,
  PoolProxy,
  PreflightResult,
  ProxyConfig,
  ProxyTestResult,
  RuntimeStatus,
  StorageStats,
  SubscriptionProxyNode,
  SystemMetrics,
  WindowSyncStatus
} from '../../shared/types'
import './styles.css'

installTauriBridge()

const emptyProxy: ProxyConfig = {
  enabled: false,
  type: 'socks5',
  host: '',
  port: 0,
  username: '',
  password: ''
}

const platformOptions = [
  '',
  'Google',
  'Amazon',
  'Facebook',
  'TikTok',
  'X (Twitter)',
  'Instagram',
  'PayPal',
  'eBay',
  'Shopify',
  'Discord',
  'Telegram',
  '其他平台'
] as const

const detectionLinks = [
  ['BrowserScan', 'https://www.browserscan.net/'],
  ['CreepJS', 'https://abrahamjuliot.github.io/creepjs/'],
  ['Pixelscan', 'https://pixelscan.net/']
] as const

const languageOptions = [
  ['en-US', 'English (United States)'],
  ['en-GB', 'English (United Kingdom)'],
  ['en-SG', 'English (Singapore)'],
  ['ja-JP', 'Japanese (Japan)'],
  ['de-DE', 'German (Germany)'],
  ['fr-FR', 'French (France)'],
  ['zh-HK', 'Chinese (Hong Kong)'],
  ['zh-TW', 'Chinese (Taiwan)'],
  ['zh-CN', 'Chinese (Simplified)'],
  ['es-US', 'Spanish (United States)']
] as const

const timezoneOptions = [
  ['America/New_York', 'US Eastern (New York)'],
  ['America/Chicago', 'US Central (Chicago)'],
  ['America/Denver', 'US Mountain (Denver)'],
  ['America/Los_Angeles', 'US Pacific (Los Angeles)'],
  ['Europe/London', 'UK (London)'],
  ['Europe/Berlin', 'Germany (Berlin)'],
  ['Asia/Tokyo', 'Japan (Tokyo)'],
  ['Asia/Singapore', 'Singapore'],
  ['Asia/Hong_Kong', 'Hong Kong'],
  ['Asia/Taipei', 'Taipei'],
  ['Asia/Shanghai', 'China (Shanghai)']
] as const

function createDraft(fingerprint?: FingerprintProfile, group = '默认分组'): Partial<BrowserEnvironment> {
  return {
    name: '',
    group,
    tags: [],
    notes: '',
    homepage: 'https://www.browserscan.net',
    fingerprint,
    proxy: { ...emptyProxy }
  }
}

function environmentLimitLabel(license: LicenseState | null, lang: UiLang = 'zh-CN'): string {
  if (!license) return '0'
  return isUnlimitedEnvironmentLicense(license) ? tr(lang, '不限', 'Unlimited') : String(license.environmentLimit)
}

function formatShortTime(value?: string): string {
  if (!value) return '-'
  const d = new Date(value)
  if (Number.isNaN(d.getTime())) return '-'
  const mm = String(d.getMonth() + 1).padStart(2, '0')
  const dd = String(d.getDate()).padStart(2, '0')
  const hh = String(d.getHours()).padStart(2, '0')
  const mi = String(d.getMinutes()).padStart(2, '0')
  return `${mm}-${dd} ${hh}:${mi}`
}

function computeStealthScore(
  env: BrowserEnvironment,
  hasAntidetectKernel: boolean,
  sharedIpCount: number,
  lang: UiLang = 'zh-CN'
): { score: number; tier: 'good' | 'mid' | 'bad'; reasons: string[] } {
  let score = 0
  const reasons: string[] = []
  if (hasAntidetectKernel) {
    score += 30
  } else {
    reasons.push(tr(lang, '未安装 C++ 反检测内核', 'No native C++ antidetect kernel installed'))
  }
  if (env.proxy.enabled && env.proxy.host && env.proxy.port > 0) {
    if (env.proxyCheck?.ip) {
      score += 25
      if (env.proxyCheck.ipType === 'datacenter') {
        score -= 8
        reasons.push(tr(lang, '当前出口为机房 ASN（高风控站推荐住宅 IP）', 'Datacenter ASN exit IP (residential IP recommended)'))
      }
    } else {
      score += 10
      reasons.push(tr(lang, '代理尚未点击「测出口」同步时区语言', 'Proxy exit IP not yet tested for timezone/language sync'))
    }
    if (sharedIpCount > 1) {
      score -= 22
      reasons.push(tr(lang, `同出口 IP 被 ${sharedIpCount} 个窗口共用`, `Exit IP shared across ${sharedIpCount} profiles`))
    } else {
      score += 15
    }
  } else {
    reasons.push(tr(lang, '未绑定独立代理（本地直连易关联）', 'No dedicated proxy bound (direct local IP)'))
  }
  if (env.fingerprint.autoGeoSync !== false) {
    score += 10
  } else {
    reasons.push(tr(lang, '未开启自动时区/语言同步', 'Auto timezone/language sync disabled'))
  }
  if ((env.fingerprint.webRtcMode || 'replace') !== 'real') {
    score += 10
  } else {
    reasons.push(tr(lang, 'WebRTC 为真实模式，存在 IP 暴露风险', 'WebRTC set to Real (risk of host IP leak)'))
  }
  if (env.fingerprint.portScanProtection !== false) {
    score += 5
  }
  if (env.extensionMode === 'none') {
    score += 5
  }
  const finalScore = Math.max(0, Math.min(100, score))
  const tier: 'good' | 'mid' | 'bad' = finalScore >= 85 ? 'good' : finalScore >= 60 ? 'mid' : 'bad'
  return { score: finalScore, tier, reasons }
}

function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let val = bytes
  let idx = 0
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024
    idx += 1
  }
  return `${val >= 100 || idx === 0 ? val.toFixed(0) : val.toFixed(1)} ${units[idx]}`
}

function SearchableProxySelect({
  proxies,
  valueId,
  placeholder,
  compact = false,
  dropUp = false,
  lang = 'zh-CN',
  onSelect
}: {
  proxies: PoolProxy[]
  valueId?: string
  placeholder?: string
  compact?: boolean
  dropUp?: boolean
  lang?: UiLang
  onSelect: (proxy: PoolProxy) => void
}): React.JSX.Element {
  const effectivePlaceholder = placeholder || tr(lang, '搜索并选择代理...', 'Search & select proxy...')
  const [open, setOpen] = useState(false)
  const [kw, setKw] = useState('')
  const wrapRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    if (!open) return
    const onDocClick = (e: MouseEvent): void => {
      if (wrapRef.current && !wrapRef.current.contains(e.target as Node)) {
        setOpen(false)
      }
    }
    window.addEventListener('mousedown', onDocClick)
    return () => window.removeEventListener('mousedown', onDocClick)
  }, [open])

  const selected = valueId ? proxies.find((p) => p.id === valueId) : undefined
  const trimmed = kw.trim().toLowerCase()
  const matched = useMemo(() => {
    if (!trimmed) return proxies
    return proxies.filter((p) =>
      `${p.type} ${p.host}:${p.port} ${p.exitIp} ${p.country} ${p.city} ${p.username}`
        .toLowerCase()
        .includes(trimmed)
    )
  }, [proxies, trimmed])
  const visible = matched.slice(0, 40)

  return (
    <div ref={wrapRef} className={`bit-proxy-picker ${compact ? 'compact' : ''} ${dropUp ? 'drop-up' : ''}`} onClick={(e) => e.stopPropagation()}>
      <button
        type="button"
        className="bit-proxy-picker-trigger"
        title={selected ? `${selected.type.toUpperCase()} ${selected.host}:${selected.port}` : effectivePlaceholder}
        onClick={() => {
          setOpen((v) => !v)
          setKw('')
        }}
      >
        {selected ? `${selected.type.toUpperCase()} ${selected.host}:${selected.port}${selected.country ? ` · ${selected.country}` : ''}` : effectivePlaceholder}
      </button>
      {open && (
        <div className="bit-proxy-picker-panel">
          <div className="bit-proxy-picker-search">
            <input
              autoFocus
              value={kw}
              onChange={(e) => setKw(e.target.value)}
              placeholder={tr(lang, `搜索主机 / 端口 / 出口 IP / 国家 (${proxies.length} 条)`, `Search host / port / exit IP / country (${proxies.length})`)}
            />
          </div>
          <div className="bit-proxy-picker-list">
            {visible.length === 0 ? (
              <div style={{ padding: '12px 8px', textAlign: 'center', fontSize: '12px', color: '#94a3b8' }}>
                {proxies.length === 0 ? tr(lang, '代理池暂无节点', 'Proxy pool is empty') : tr(lang, '没有匹配的代理节点', 'No matching proxies')}
              </div>
            ) : (
              visible.map((p) => (
                <button
                  key={p.id}
                  type="button"
                  className="bit-proxy-picker-opt"
                  onClick={() => {
                    onSelect(p)
                    setOpen(false)
                    setKw('')
                  }}
                >
                  <span className="bit-proxy-picker-opt-top">
                    <span className="bit-ellipsis">{p.type.toUpperCase()} {p.host}:{p.port}</span>
                    <span
                      style={{
                        fontSize: '10px',
                        fontWeight: 700,
                        color: p.status === 'ok' ? '#059669' : p.status === 'error' ? '#dc2626' : '#64748b',
                        flexShrink: 0
                      }}
                    >
                      {p.status === 'ok' ? tr(lang, '已通', 'OK') : p.status === 'error' ? tr(lang, '异常', 'Error') : tr(lang, '未测', 'Untested')}
                    </span>
                  </span>
                  <span className="bit-proxy-picker-opt-sub">
                    {p.exitIp ? `${p.exitIp} · ${p.country || ''} ${p.city || ''}`.trim() : (p.username ? tr(lang, `账号 ${p.username}`, `User ${p.username}`) : tr(lang, '尚未检测出口', 'Exit IP untested'))}
                  </span>
                </button>
              ))
            )}
            {matched.length > visible.length && (
              <div style={{ padding: '6px 8px', textAlign: 'center', fontSize: '11px', color: '#64748b' }}>
                {tr(lang, `还有 ${matched.length - visible.length} 条匹配项，请输入更精确关键词`, `${matched.length - visible.length} more matches — refine your search`)}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  )
}

function userErrorMessage(error: unknown, fallback: string, lang: UiLang = 'zh-CN'): string {
  const raw =
    typeof error === 'string'
      ? error
      : error instanceof Error
        ? error.message
        : ''
  if (!raw.trim()) return fallback
  const cleaned = raw
    .replace(/^Error invoking remote method '[^']+': Error:\s*/u, '')
    .replace(/^Error invoking remote method "[^"]+": Error:\s*/u, '')
    .replace(/^PRECHECK_[A-Z_]+:\s*/u, '')
    .trim()
  if (!cleaned) return fallback
  return translateBackendText(cleaned, lang)
}

function App(): React.JSX.Element {
  const [uiLang, setUiLang] = useState<UiLang>(() => detectInitialLang())
  const L = (zh: string, en: string): string => (uiLang === 'en-US' ? en : zh)
  const errMsg = (error: unknown, zhFallback: string, enFallback: string): string =>
    userErrorMessage(error, L(zhFallback, enFallback), uiLang)

  const [environments, setEnvironments] = useState<BrowserEnvironment[]>([])
  const [query, setQuery] = useState('')
  const [groupFilter, setGroupFilter] = useState('')
  const [subTab, setSubTab] = useState<'all' | 'running' | 'proxied' | 'direct' | 'trash'>('all')
  const [activeNav, setActiveNav] = useState<'windows' | 'proxies' | 'kernels' | 'extensions' | 'sync' | 'api' | 'settings' | 'logs'>('windows')
  const [trashEnvs, setTrashEnvs] = useState<BrowserEnvironment[]>([])
  const [openApiLogs, setOpenApiLogs] = useState<OpenApiRequestLog[]>([])
  const [syncStatus, setSyncStatus] = useState<WindowSyncStatus>({ active: false, masterId: '', masterPid: 0, slaveIds: [], slaveCount: 0, syncMouse: true, syncKeyboard: true })
  const [syncMasterId, setSyncMasterId] = useState('')
  const [syncSlaveIds, setSyncSlaveIds] = useState<string[]>([])
  const [syncMouse, setSyncMouse] = useState(true)
  const [syncKeyboard, setSyncKeyboard] = useState(true)
  const [syncHumanizeDelay, setSyncHumanizeDelay] = useState(45)
  const [syncHumanizeOffset, setSyncHumanizeOffset] = useState(3)
  const [syncDispatchText, setSyncDispatchText] = useState('')
  // Batch create & CSV modals
  const [batchCreateOpen, setBatchCreateOpen] = useState(false)
  const [batchCount, setBatchCount] = useState(5)
  const [batchPrefix, setBatchPrefix] = useState('Profile')
  const [batchGroup, setBatchGroup] = useState('默认分组')
  const [batchOs, setBatchOs] = useState<'windows' | 'windows11' | 'windows10' | 'macos'>('windows11')
  const [batchEngine, setBatchEngine] = useState<'chromium' | 'firefox'>('chromium')
  const [batchUseProxyPool, setBatchUseProxyPool] = useState(true)
  const [csvModalOpen, setCsvModalOpen] = useState(false)
  const [csvText, setCsvText] = useState('')
  const [newBmName, setNewBmName] = useState('')
  const [newBmUrl, setNewBmUrl] = useState('')
  const [confirmState, setConfirmState] = useState<{
    title: string
    message: string
    confirmText?: string
    danger?: boolean
    onConfirm: () => Promise<void> | void
  } | null>(null)
  const [preflightModal, setPreflightModal] = useState<{
    env: BrowserEnvironment
    envName: string
    result: PreflightResult
    blockKind?: 'proxy' | 'fingerprint' | 'other'
    blockReason?: string
  } | null>(null)
  const [showPassedChecks, setShowPassedChecks] = useState(false)
  const [checkedTrashIds, setCheckedTrashIds] = useState<string[]>([])
  const [checkedProxyIds, setCheckedProxyIds] = useState<string[]>([])
  const [proxyStatusFilter, setProxyStatusFilter] = useState<'' | 'ok' | 'error' | 'untested' | 'unused'>('')
  const [editingProxy, setEditingProxy] = useState<PoolProxy | null>(null)
  const [extHealthMap, setExtHealthMap] = useState<Record<string, boolean>>({})
  const [savedSettingsJson, setSavedSettingsJson] = useState('')
  const [newSettingsGroup, setNewSettingsGroup] = useState('')
  const [newSettingsTag, setNewSettingsTag] = useState('')
  const [syncDispatchDelay, setSyncDispatchDelay] = useState(45)
  const [draft, setDraft] = useState<Partial<BrowserEnvironment> | null>(null)
  const [draftInitialJson, setDraftInitialJson] = useState('')
  const [draftIndex, setDraftIndex] = useState<number | null>(null)
  const [draftCookieText, setDraftCookieText] = useState('')
  const [draftInitialCookies, setDraftInitialCookies] = useState('')
  const [systemMetrics, setSystemMetrics] = useState<SystemMetrics | null>(null)
  const [storageStats, setStorageStats] = useState<StorageStats | null>(null)
  const [cmdkOpen, setCmdkOpen] = useState(false)
  const [cmdkQuery, setCmdkQuery] = useState('')
  const [cmdkActiveIdx, setCmdkActiveIdx] = useState(0)
  const [vaultPassword, setVaultPassword] = useState('')
  const [showOpenApiToken, setShowOpenApiToken] = useState(false)
  const [showSubUrl, setShowSubUrl] = useState(false)
  const searchInputRef = useRef<HTMLInputElement>(null)

  async function copySensitive(secret: string): Promise<void> {
    if (!secret || !navigator.clipboard) return
    await navigator.clipboard.writeText(secret)
    window.setTimeout(async () => {
      try {
        const cur = await navigator.clipboard.readText()
        if (cur === secret) {
          await navigator.clipboard.writeText('')
        }
      } catch {
        // Ignore clipboard permission errors when window is unfocused
      }
    }, 30000)
  }
  const [settings, setSettings] = useState<AppSettings | null>(null)
  const [license, setLicense] = useState<LicenseState | null>(null)
  const [licenseKeyInput, setLicenseKeyInput] = useState('')
  const [licenseEmailInput, setLicenseEmailInput] = useState('')
  const [status, setStatus] = useState(() => tr(detectInitialLang(), '正在加载本地环境...', 'Loading local workspace...'))
  const [launchingId, setLaunchingId] = useState('')
  const [stoppingId, setStoppingId] = useState('')
  const [checkingIpId, setCheckingIpId] = useState('')
  const [openMenuId, setOpenMenuId] = useState('')
  const [openMenuPos, setOpenMenuPos] = useState<{ top: number; left: number; flipUp: boolean } | null>(null)
  const [detectMenuOpen, setDetectMenuOpen] = useState(false)
  const [runtimeStatuses, setRuntimeStatuses] = useState<RuntimeStatus[]>([])
  const [kernels, setKernels] = useState<KernelInfo[]>([])
  const [presets, setPresets] = useState<PersonaPreset[]>([])
  const [proxyPool, setProxyPool] = useState<PoolProxy[]>([])
  const [logs, setLogs] = useState<AppLogEntry[]>([])
  const [logLevelFilter, setLogLevelFilter] = useState<'all' | 'info' | 'warn' | 'error'>('all')
  const [logQuery, setLogQuery] = useState('')
  const [apiLang, setApiLang] = useState<'pw' | 'py' | 'ps'>('pw')
  const [checkedIds, setCheckedIds] = useState<string[]>([])
  const [batchMoreOpen, setBatchMoreOpen] = useState(false)
  const [batchGroupTarget, setBatchGroupTarget] = useState('')
  const [batchProxyTarget, setBatchProxyTarget] = useState('')
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(20)
  const [trashPage, setTrashPage] = useState(1)
  const [trashPageSize, setTrashPageSize] = useState(20)
  const [proxyPage, setProxyPage] = useState(1)
  const [proxyPageSize, setProxyPageSize] = useState(20)

  // Proxy pool inputs
  const [proxyImportOpen, setProxyImportOpen] = useState(false)
  const [proxyImportText, setProxyImportText] = useState('')
  const [proxyImportType, setProxyImportType] = useState<'http' | 'https' | 'socks5'>('socks5')
  const [proxyProtoFilter, setProxyProtoFilter] = useState('')
  const [proxyQuery, setProxyQuery] = useState('')
  const [checkingPoolIds, setCheckingPoolIds] = useState<string[]>([])
  const [checkingAllProxies, setCheckingAllProxies] = useState(false)

  // Kernel registration inputs
  const [kernelName, setKernelName] = useState('')
  const [kernelKind, setKernelKind] = useState<KernelKind>('jiepower-chromium')
  const [kernelVersion, setKernelVersion] = useState('148')
  const [kernelPath, setKernelPath] = useState('')
  const [installingKernelKind, setInstallingKernelKind] = useState<KernelKind | ''>('')
  const [kernelProgress, setKernelProgress] = useState<{
    kind: string
    stage: string
    downloadedBytes: number
    totalBytes: number
    percent: number
    sha256Verified?: boolean
  } | null>(null)

  // Default Proxy Entry (Relay Gateway) state
  const [subNodes, setSubNodes] = useState<SubscriptionProxyNode[]>([])
  const [fetchingSub, setFetchingSub] = useState(false)
  const [testingEntry, setTestingEntry] = useState(false)
  const [entryTestMsg, setEntryTestMsg] = useState<{ ok: boolean; text: string } | null>(null)
  const [testingTranslate, setTestingTranslate] = useState(false)
  const [translateTestMsg, setTranslateTestMsg] = useState<{ ok: boolean; text: string } | null>(null)
  const [openApiStatus, setOpenApiStatus] = useState<OpenApiStatus | null>(null)
  const [apiBusy, setApiBusy] = useState(false)
  const [busyMap, setBusyMap] = useState<Record<string, boolean>>({})
  const [winMaximized, setWinMaximized] = useState(false)
  const [toast, setToast] = useState<{ kind: 'loading' | 'ok' | 'error' | 'info'; text: string } | null>(null)
  const toastTimerRef = useRef<number | null>(null)

  const isBusy = (key: string): boolean => Boolean(busyMap[key])

  function notify(text: string, kind: 'loading' | 'ok' | 'error' | 'info' = 'info'): void {
    setStatus(text)
    setToast({ kind, text })
    if (toastTimerRef.current) {
      window.clearTimeout(toastTimerRef.current)
      toastTimerRef.current = null
    }
    if (kind !== 'loading') {
      toastTimerRef.current = window.setTimeout(() => {
        setToast(null)
        toastTimerRef.current = null
      }, kind === 'error' ? 4800 : 3000)
    }
  }

  async function switchUiLang(nextLang: UiLang): Promise<void> {
    setUiLang(nextLang)
    persistUiLang(nextLang)
    const adCount = kernels.filter((k) => k.isAntidetect).length
    setStatus(
      tr(
        nextLang,
        `已就绪 · 共 ${environments.length} 个窗口，运行中 ${runtimeStatuses.length} 个，真反检测内核 ${adCount} 个`,
        `Ready · ${environments.length} profiles, ${runtimeStatuses.length} running, ${adCount} C++ kernels`
      )
    )
    if (settings) {
      try {
        const saved = await window.jiePower.updateSettings({ ...settings, uiLanguage: nextLang })
        setSettings(saved)
        setSavedSettingsJson(JSON.stringify(saved))
      } catch {
        // localStorage already updated
      }
    }
    notify(tr(nextLang, '界面语言已切换为简体中文', 'Interface language switched to English'), 'ok')
  }

  async function withBusy<T>(key: string, loadingText: string, fn: () => Promise<T>): Promise<T | undefined> {
    if (busyMap[key]) return undefined
    setBusyMap((prev) => ({ ...prev, [key]: true }))
    if (loadingText) notify(loadingText, 'loading')
    try {
      return await fn()
    } catch (error) {
      notify(errMsg(error, '操作失败', 'Operation failed'), 'error')
      return undefined
    } finally {
      setBusyMap((prev) => {
        const next = { ...prev }
        delete next[key]
        return next
      })
    }
  }

  const runtimeByEnvironment = useMemo(() => {
    return new Map(runtimeStatuses.map((runtime) => [runtime.environmentId, runtime]))
  }, [runtimeStatuses])

  const antidetectKernels = useMemo(() => kernels.filter((k) => k.isAntidetect), [kernels])
  const proxyEnabledCount = useMemo(() => environments.filter((e) => e.proxy.enabled).length, [environments])
  const ipCollisionMap = useMemo(() => {
    const counts = new Map<string, number>()
    for (const env of environments) {
      if (!env.proxy.enabled) continue
      const key = (env.proxyCheck?.ip || `${env.proxy.host}:${env.proxy.port}`).trim()
      if (!key || key === ':0') continue
      counts.set(key, (counts.get(key) || 0) + 1)
    }
    return counts
  }, [environments])

  async function refresh(): Promise<void> {
    const [items, nextSettings, nextLicense, nextRuntimes, nextKernels, nextPresets, nextPool, nextLogs, nextApi, nextTrash, nextApiLogs, nextSync, nextExtHealth] = await Promise.all([
      window.jiePower.listEnvironments(),
      window.jiePower.getSettings(),
      window.jiePower.getLicense(),
      window.jiePower.listRuntimeStatuses(),
      window.jiePower.listKernels().catch(() => [] as KernelInfo[]),
      window.jiePower.listPersonaPresets().catch(() => [] as PersonaPreset[]),
      window.jiePower.listProxyPool().catch(() => [] as PoolProxy[]),
      window.jiePower.getDiagnosticsLogs().catch(() => [] as AppLogEntry[]),
      window.jiePower.getOpenApiStatus().catch(() => null),
      window.jiePower.listTrashEnvironments().catch(() => [] as BrowserEnvironment[]),
      window.jiePower.getOpenApiLogs().catch(() => [] as OpenApiRequestLog[]),
      window.jiePower.getWindowSyncStatus().catch(() => null),
      window.jiePower.checkExtensionsHealth().catch(() => ({} as Record<string, boolean>))
    ])
    setEnvironments(items)
    setSettings(nextSettings)
    setSavedSettingsJson(JSON.stringify(nextSettings))
    const resolvedLang = nextSettings.uiLanguage ? normalizeUiLang(nextSettings.uiLanguage) : uiLang
    if (nextSettings.uiLanguage && resolvedLang !== uiLang) {
      setUiLang(resolvedLang)
    }
    persistUiLang(resolvedLang)
    setLicense(nextLicense)
    setRuntimeStatuses(nextRuntimes)
    setKernels(nextKernels)
    setPresets(nextPresets)
    setProxyPool(nextPool)
    setLogs(nextLogs)
    if (nextApi) setOpenApiStatus(nextApi)
    setTrashEnvs(nextTrash)
    setOpenApiLogs(nextApiLogs)
    if (nextSync) setSyncStatus(nextSync)
    setExtHealthMap(nextExtHealth)
    const adCount = nextKernels.filter((k) => k.isAntidetect).length
    setStatus(
      tr(
        resolvedLang,
        `已就绪 · 共 ${items.length} 个窗口，运行中 ${nextRuntimes.length} 个，真反检测内核 ${adCount} 个`,
        `Ready · ${items.length} profiles, ${nextRuntimes.length} running, ${adCount} C++ kernels`
      )
    )
  }

  // Fast 2-IPC refresh for high-frequency actions (open/close/checkIp) instead of 13-IPC full reload
  async function refreshLight(): Promise<void> {
    const [items, nextRuntimes] = await Promise.all([
      window.jiePower.listEnvironments(),
      window.jiePower.listRuntimeStatuses()
    ])
    setEnvironments(items)
    setRuntimeStatuses(nextRuntimes)
  }

  useEffect(() => {
    persistUiLang(uiLang)
    refresh().catch((error) => setStatus(errMsg(error, '加载失败', 'Failed to load workspace')))
  }, [])

  // Prevent accidental mouse-wheel mutation on focused <input type="number"> while scrolling modals/pages
  useEffect(() => {
    const onWheel = (): void => {
      const el = document.activeElement as HTMLInputElement | null
      if (el && el.tagName === 'INPUT' && el.type === 'number') {
        el.blur()
      }
    }
    window.addEventListener('wheel', onWheel, { passive: true })
    return () => window.removeEventListener('wheel', onWheel)
  }, [])

  // Auto-sync running window statuses & live Win32 full-process-tree RAM in a single IPC snapshot
  useEffect(() => {
    const syncNow = (): void => {
      window.jiePower
        .getRuntimeOverview()
        .then(({ runtimes, metrics }) => {
          setRuntimeStatuses(runtimes)
          setSystemMetrics(metrics)
          const aliveSet = new Set(runtimes.map((r) => r.environmentId))
          setSyncMasterId((prev) => (prev && !aliveSet.has(prev) ? '' : prev))
          setSyncSlaveIds((prev) => prev.filter((id) => aliveSet.has(id)))
        })
        .catch(() => {})
    }
    syncNow()
    const intervalMs = runtimeStatuses.length > 0 ? 4000 : 8000
    const timer = window.setInterval(syncNow, intervalMs)
    return () => window.clearInterval(timer)
  }, [runtimeStatuses.length])

  // Load disk storage stats when opening System Settings
  useEffect(() => {
    if (activeNav !== 'settings') return
    window.jiePower.getStorageStats().then(setStorageStats).catch(() => {})
  }, [activeNav])

  // Subscribe to real-time kernel download/extract progress events from Tauri
  useEffect(() => {
    if (!('__TAURI_INTERNALS__' in window)) return
    let unlisten: (() => void) | null = null
    import('@tauri-apps/api/event')
      .then(({ listen }) =>
        listen<{
          kind: string
          stage: string
          downloadedBytes: number
          totalBytes: number
          percent: number
        }>('kernel-install-progress', (event) => {
          setKernelProgress(event.payload)
        })
      )
      .then((fn) => {
        unlisten = fn
      })
      .catch(() => {})
    return () => {
      if (unlisten) unlisten()
    }
  }, [])

  useEffect(() => {
    const closeMenu = (): void => {
      setOpenMenuId('')
      setOpenMenuPos(null)
      setDetectMenuOpen(false)
      setBatchMoreOpen(false)
    }
    window.addEventListener('click', closeMenu)
    return () => window.removeEventListener('click', closeMenu)
  }, [])

  const filtered = useMemo(() => {
    const kw = query.trim().toLowerCase()
    return environments.filter((env) => {
      if (groupFilter && env.group !== groupFilter) return false
      if (subTab === 'running' && !runtimeByEnvironment.has(env.id)) return false
      if (subTab === 'proxied' && !env.proxy.enabled) return false
      if (subTab === 'direct' && env.proxy.enabled) return false
      if (!kw) return true
      return [env.name, env.group, env.notes, env.proxy.host, env.proxyCheck?.ip || '', env.proxyCheck?.country || '', ...env.tags]
        .join(' ')
        .toLowerCase()
        .includes(kw)
    })
  }, [environments, groupFilter, subTab, query, runtimeByEnvironment])

  const totalPages = Math.max(1, Math.ceil(filtered.length / pageSize))
  const safePage = Math.min(page, totalPages)
  const pagedEnvironments = useMemo(() => {
    const start = (safePage - 1) * pageSize
    return filtered.slice(start, start + pageSize)
  }, [filtered, safePage, pageSize])

  const trashTotalPages = Math.max(1, Math.ceil(trashEnvs.length / trashPageSize))
  const safeTrashPage = Math.min(trashPage, trashTotalPages)
  const pagedTrashEnvs = useMemo(() => {
    const start = (safeTrashPage - 1) * trashPageSize
    return trashEnvs.slice(start, start + trashPageSize)
  }, [trashEnvs, safeTrashPage, trashPageSize])

  function requestCloseDraft(): void {
    if (!draft) return
    const dirty = JSON.stringify(draft) !== draftInitialJson || draftCookieText !== draftInitialCookies
    if (!dirty) {
      setDraft(null)
      setDraftIndex(null)
      return
    }
    setConfirmState({
      title: L('放弃未保存的修改？', 'Discard unsaved changes?'),
      message: L('当前窗口配置已修改但尚未保存，确定放弃修改并关闭编辑弹框吗？', 'You have unsaved changes to this profile. Discard changes and close?'),
      confirmText: L('放弃并关闭', 'Discard & Close'),
      danger: true,
      onConfirm: () => {
        setDraft(null)
        setDraftIndex(null)
      }
    })
  }

  const allGroups = useMemo(() => {
    const set = new Set<string>(settings?.groupOptions || ['默认分组'])
    environments.forEach((e) => {
      if (e.group) set.add(e.group)
    })
    return Array.from(set)
  }, [settings, environments])

  // Sync window maximized icon when user maximizes via Win+Up / Aero Snap
  useEffect(() => {
    const syncMax = (): void => {
      window.jiePower.windowIsMaximized().then(setWinMaximized).catch(() => {})
    }
    syncMax()
    window.addEventListener('resize', syncMax)
    return () => window.removeEventListener('resize', syncMax)
  }, [])

  // Global keyboard shortcuts: Ctrl+K command palette, Ctrl+F focus search, Esc closes modals, Ctrl+S saves
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent): void => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault()
        setCmdkOpen((v) => !v)
        setCmdkQuery('')
        return
      }
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'f' && activeNav === 'windows' && !draft) {
        e.preventDefault()
        searchInputRef.current?.focus()
        searchInputRef.current?.select()
        return
      }
      if (e.key === 'Escape') {
        if (cmdkOpen) setCmdkOpen(false)
        else if (confirmState) setConfirmState(null)
        else if (preflightModal) setPreflightModal(null)
        else if (editingProxy) setEditingProxy(null)
        else if (batchMoreOpen) setBatchMoreOpen(false)
        else if (openMenuId) { setOpenMenuId(''); setOpenMenuPos(null) }
        else if (detectMenuOpen) setDetectMenuOpen(false)
        else if (proxyImportOpen) setProxyImportOpen(false)
        else if (batchCreateOpen) setBatchCreateOpen(false)
        else if (csvModalOpen) setCsvModalOpen(false)
        else if (draft) {
          requestCloseDraft()
        }
      } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 's') {
        if (draft) {
          e.preventDefault()
          void saveDraft()
        } else if (activeNav === 'settings' && settings) {
          e.preventDefault()
          void saveSettings('settings-save')
        }
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [cmdkOpen, draft, draftInitialJson, draftCookieText, draftInitialCookies, proxyImportOpen, editingProxy, batchMoreOpen, batchCreateOpen, csvModalOpen, confirmState, preflightModal, openMenuId, detectMenuOpen, activeNav, settings])

  async function startCreate(presetProxy?: PoolProxy): Promise<void> {
    if (license && !isUnlimitedEnvironmentLicense(license) && environments.length >= license.environmentLimit) {
      notify(L(`当前套餐最多创建 ${license.environmentLimit} 个窗口`, `Current plan allows up to ${license.environmentLimit} profiles`), 'error')
      return
    }
    await withBusy('create-draft', L('正在生成随机设备指纹...', 'Generating random device fingerprint...'), async () => {
      const fingerprint = await window.jiePower.generateFingerprint('windows')
      const nextNum = environments.length + 1
      const baseDraft = createDraft(fingerprint, settings?.groupOptions?.[0] || '默认分组')
      if (settings?.defaultHomepage?.trim().startsWith('http')) {
        baseDraft.homepage = settings.defaultHomepage.trim()
      }
      baseDraft.name = presetProxy
        ? `${presetProxy.country || presetProxy.type.toUpperCase()}-${presetProxy.host}`
        : `${L('窗口', 'Profile')}-${nextNum}`
      if (presetProxy) {
        baseDraft.proxy = {
          enabled: true,
          type: presetProxy.type,
          host: presetProxy.host,
          port: presetProxy.port,
          username: presetProxy.username,
          password: presetProxy.password
        }
        if (baseDraft.fingerprint && (baseDraft.fingerprint.autoGeoSync ?? true)) {
          if (presetProxy.timezone) baseDraft.fingerprint.timezone = presetProxy.timezone
          if (presetProxy.language) baseDraft.fingerprint.language = presetProxy.language
        }
      }
      setDraftIndex(nextNum)
      setDraftCookieText('')
      setDraftInitialCookies('')
      setDraftInitialJson(JSON.stringify(baseDraft))
      setDraft(baseDraft)
      setToast(null)
    })
  }

  async function handleArrangeWindows(): Promise<void> {
    await withBusy('arrange-windows', L('正在一键网格排列运行中窗口...', 'Arranging running windows in a grid...'), async () => {
      try {
        const count = await window.jiePower.arrangeWindows()
        notify(
          count > 0 ? L(`已自动排列 ${count} 个窗口`, `Arranged ${count} running windows`) : L('当前没有运行中的窗口', 'No running windows to arrange'),
          count > 0 ? 'ok' : 'info'
        )
      } catch (error) {
        notify(errMsg(error, '排列窗口失败', 'Failed to arrange windows'), 'error')
      }
    })
  }

  function handleCloseAllRunning(): void {
    const ids = runtimeStatuses.map((r) => r.environmentId)
    if (!ids.length) return
    setConfirmState({
      title: L(`关闭全部运行中窗口 (${ids.length})`, `Close All Running Profiles (${ids.length})`),
      message: L(`确定立即关闭全部 ${ids.length} 个正在运行的浏览器窗口吗？未提交的网页表单可能会丢失。`, `Close all ${ids.length} running browser windows immediately? Unsaved web forms may be lost.`),
      confirmText: L(`确认全部关闭 (${ids.length})`, `Close All (${ids.length})`),
      danger: true,
      onConfirm: async () => {
        await withBusy('close-all-running', L(`正在关闭全部 ${ids.length} 个运行中窗口...`, `Closing ${ids.length} running windows...`), async () => {
          const res = await window.jiePower.batchCloseEnvironments(ids)
          await refresh()
          notify(L(`已关闭 ${res.filter((r) => r.ok).length} / ${res.length} 个运行中窗口`, `Closed ${res.filter((r) => r.ok).length} / ${res.length} windows`), 'ok')
        })
      }
    })
  }

  async function editEnvironment(env: BrowserEnvironment, indexNumber: number): Promise<void> {
    const cloned = JSON.parse(JSON.stringify(env)) as Partial<BrowserEnvironment>
    setDraftIndex(indexNumber)
    setDraftInitialJson(JSON.stringify(cloned))
    setDraft(cloned)
    setDraftCookieText('')
    setDraftInitialCookies('')
    try {
      const data = await window.jiePower.exportEnvironmentCookies(env.id)
      const txt = data.count > 0 ? JSON.stringify(data.cookies, null, 2) : ''
      setDraftCookieText(txt)
      setDraftInitialCookies(txt)
    } catch {
      setDraftCookieText('')
      setDraftInitialCookies('')
    }
  }

  async function saveDraft(): Promise<void> {
    if (!draft?.fingerprint) return
    if (!draft.name?.trim()) {
      notify(L('请填写窗口名称', 'Please enter a profile name'), 'error')
      return
    }
    await withBusy('save-draft', L('正在保存窗口配置...', 'Saving profile...'), async () => {
      try {
        const saved = await window.jiePower.saveEnvironment({
          ...draft,
          name: draft.name!.trim(),
          tags: draft.tags || [],
          proxy: {
            ...emptyProxy,
            ...draft.proxy,
            port: Number(draft.proxy?.port || 0)
          }
        })
        let cookieErrorMsg = ''
        if (draftCookieText.trim()) {
          if (draftCookieText !== draftInitialCookies) {
            try {
              await window.jiePower.importEnvironmentCookies(saved.id, draftCookieText)
            } catch (cookieErr) {
              cookieErrorMsg = errMsg(cookieErr, 'Cookie 格式错误', 'Invalid cookie format')
            }
          }
        } else if (draftInitialCookies.trim()) {
          await window.jiePower.clearEnvironmentCookies(saved.id).catch(() => {})
        }
        setDraft(null)
        setDraftIndex(null)
        await refresh()
        if (cookieErrorMsg) {
          notify(L(`窗口「${saved.name}」已保存，但 Cookie 导入失败：${cookieErrorMsg}`, `Saved "${saved.name}", but cookie import failed: ${cookieErrorMsg}`), 'error')
        } else {
          notify(L(`已保存窗口：${saved.name}`, `Saved profile: ${saved.name}`), 'ok')
        }
      } catch (error) {
        notify(errMsg(error, '保存失败', 'Save failed'), 'error')
      }
    })
  }

  async function launch(env: BrowserEnvironment, force = false): Promise<void> {
    try {
      setLaunchingId(env.id)
      const willVerify = !force && (settings?.verifyBeforeLaunch ?? true) && env.proxy.enabled
      notify(
        willVerify
          ? L(`正在启动前检测「${env.name}」代理出口与指纹一致性...`, `Pre-checking proxy & fingerprint for "${env.name}"...`)
          : L(`正在启动「${env.name}」...`, `Launching "${env.name}"...`),
        'loading'
      )
      const result = await window.jiePower.launchEnvironment(env.id, force)
      await refreshLight()
      notify(
        result.alreadyRunning
          ? L(`「${env.name}」已在运行 (PID ${result.pid})`, `"${env.name}" is already running (PID ${result.pid})`)
          : L(`已打开「${env.name}」(PID ${result.pid})`, `Launched "${env.name}" (PID ${result.pid})`),
        'ok'
      )
    } catch (error) {
      const rawMsg = typeof error === 'string' ? error : error instanceof Error ? error.message : ''
      const cleanMsg = errMsg(error, '启动失败', 'Launch failed')
      notify(cleanMsg, 'error')
      if (rawMsg.includes('PRECHECK_')) {
        const blockKind: 'proxy' | 'fingerprint' | 'other' =
          rawMsg.includes('PRECHECK_FINGERPRINT')
            ? 'fingerprint'
            : rawMsg.includes('PRECHECK_PROXY') || rawMsg.includes('PRECHECK_IP') || rawMsg.includes('PRECHECK_COUNTRY')
              ? 'proxy'
              : 'other'
        const pf = await window.jiePower.preflightEnvironment(env.id).catch(() => null)
        if (pf) {
          // Ensure the live failure overrides stale cached proxy status so the modal never contradicts itself!
          const syncedChecks = pf.checks.map((c) => {
            if (blockKind === 'proxy' && c.key === 'proxy') {
              return { ...c, status: 'error' as const, detail: cleanMsg }
            }
            return c
          })
          setShowPassedChecks(false)
          setPreflightModal({
            env,
            envName: env.name,
            result: { ...pf, checks: syncedChecks },
            blockKind,
            blockReason: cleanMsg
          })
        }
      }
    } finally {
      setLaunchingId('')
    }
  }

  async function closeRunning(env: BrowserEnvironment): Promise<void> {
    try {
      setStoppingId(env.id)
      notify(L(`正在关闭「${env.name}」...`, `Closing "${env.name}"...`), 'loading')
      await window.jiePower.closeEnvironment(env.id)
      await refreshLight()
      notify(L(`已关闭「${env.name}」`, `Closed "${env.name}"`), 'ok')
    } catch (error) {
      notify(errMsg(error, '关闭失败', 'Close failed'), 'error')
    } finally {
      setStoppingId('')
    }
  }

  async function checkIp(env: BrowserEnvironment): Promise<void> {
    try {
      setCheckingIpId(env.id)
      notify(L(`正在检测「${env.name}」代理出口...`, `Checking proxy exit IP for "${env.name}"...`), 'loading')
      const updated = await window.jiePower.checkProxyIp(env.id)
      setEnvironments((prev) => prev.map((e) => (e.id === updated.id ? updated : e)))
      notify(
        L(
          `代理出口：${updated.proxyCheck?.ip || '-'} (${updated.proxyCheck?.country || ''} ${updated.proxyCheck?.city || ''})`,
          `Exit IP: ${updated.proxyCheck?.ip || '-'} (${updated.proxyCheck?.country || ''} ${updated.proxyCheck?.city || ''})`
        ),
        'ok'
      )
    } catch (error) {
      notify(errMsg(error, '查询代理 IP 失败', 'Proxy exit check failed'), 'error')
    } finally {
      setCheckingIpId('')
    }
  }

  async function copy2faCode(env: BrowserEnvironment): Promise<void> {
    if (!env.twoFaSecret?.trim()) {
      notify(L('该窗口尚未配置 2FA 秘钥', 'No 2FA secret configured for this profile'), 'error')
      return
    }
    try {
      const { code, remainingSec } = await generateTotp(env.twoFaSecret)
      await copySensitive(code)
      notify(L(`已复制 2FA 验证码：${code}（剩余 ${remainingSec}s，30 秒后自动清空剪贴板）`, `Copied 2FA code: ${code} (${remainingSec}s left, auto-clears in 30s)`), 'ok')
    } catch (error) {
      notify(errMsg(error, '生成 2FA 验证码失败', 'Failed to generate 2FA code'), 'error')
    }
  }

  async function preflight(env: BrowserEnvironment): Promise<void> {
    await withBusy(`preflight:${env.id}`, L(`正在对「${env.name}」执行启动前体检...`, `Running preflight check for "${env.name}"...`), async () => {
      try {
        const res = await window.jiePower.preflightEnvironment(env.id)
        setToast(null)
        setShowPassedChecks(true)
        setPreflightModal({ env, envName: env.name, result: res })
      } catch (error) {
        notify(errMsg(error, '预检失败', 'Preflight check failed'), 'error')
      }
    })
  }

  async function clearCache(env: BrowserEnvironment): Promise<void> {
    await withBusy(`clear-cache:${env.id}`, L(`正在清理「${env.name}」缓存...`, `Clearing cache for "${env.name}"...`), async () => {
      try {
        const res = await window.jiePower.clearEnvironmentCache(env.id)
        notify(
          L(
            `已清理「${env.name}」缓存 ${res.count} 项（Cookie 与登录态已保留）`,
            `Cleared ${res.count} cache item(s) for "${env.name}" (cookies preserved)`
          ),
          'ok'
        )
      } catch (error) {
        notify(errMsg(error, '清理缓存失败', 'Failed to clear cache'), 'error')
      }
    })
  }

  async function duplicate(env: BrowserEnvironment): Promise<void> {
    await withBusy(`dup:${env.id}`, L(`正在复制窗口「${env.name}」...`, `Duplicating "${env.name}"...`), async () => {
      try {
        const created = await window.jiePower.duplicateEnvironment(env.id)
        await refresh()
        notify(L(`已复制窗口：${created.name}`, `Duplicated profile: ${created.name}`), 'ok')
      } catch (error) {
        notify(errMsg(error, '复制失败', 'Duplicate failed'), 'error')
      }
    })
  }

  function remove(env: BrowserEnvironment): void {
    setConfirmState({
      title: L('移入回收站', 'Move to Recycle Bin'),
      message: L(
        `确认将窗口「${env.name}」移入回收站吗？（Cookie 与本地 Profile 将完整保留，可随时一键恢复）`,
        `Move "${env.name}" to Recycle Bin? Cookies and local profile data will be preserved for one-click restore.`
      ),
      confirmText: L('移入回收站', 'Move to Bin'),
      danger: true,
      onConfirm: async () => {
        await withBusy(`del:${env.id}`, L(`正在移入回收站「${env.name}」...`, `Moving "${env.name}" to Recycle Bin...`), async () => {
          try {
            await window.jiePower.deleteEnvironment(env.id)
            setCheckedIds((prev) => prev.filter((id) => id !== env.id))
            await refresh()
            notify(L(`已移入回收站：${env.name}`, `Moved to Recycle Bin: ${env.name}`), 'ok')
          } catch (error) {
            notify(errMsg(error, '删除失败', 'Delete failed'), 'error')
          }
        })
      }
    })
  }

  function toggleCheck(id: string): void {
    setCheckedIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]))
  }

  function toggleCheckPage(): void {
    const pageIds = pagedEnvironments.map((e) => e.id)
    const allSelected = pageIds.length > 0 && pageIds.every((id) => checkedIds.includes(id))
    if (allSelected) {
      setCheckedIds((prev) => prev.filter((id) => !pageIds.includes(id)))
    } else {
      setCheckedIds((prev) => Array.from(new Set([...prev, ...pageIds])))
    }
  }

  async function handleBatchLaunch(): Promise<void> {
    if (!checkedIds.length) return
    await withBusy('batch-launch', L(`正在并发打开 ${checkedIds.length} 个窗口...`, `Launching ${checkedIds.length} profiles...`), async () => {
      const res = await window.jiePower.batchLaunchEnvironments(checkedIds)
      await refreshLight()
      const okCount = res.filter((r) => r.ok).length
      const failed = res.filter((r) => !r.ok)
      if (failed.length > 0) {
        const firstErr = translateBackendText(failed[0].error || L('请检查代理或内核', 'Check proxy or kernel'), uiLang)
        notify(
          L(
            `批量打开：成功 ${okCount}/${res.length}，失败 ${failed.length} 个（首条原因：${firstErr}）`,
            `Batch launch: ${okCount}/${res.length} succeeded, ${failed.length} failed (${firstErr})`
          ),
          'error'
        )
      } else {
        notify(L(`批量打开完成：全部 ${okCount} 个窗口已就绪`, `Batch launch complete: ${okCount} profile(s) ready`), 'ok')
      }
    })
  }

  async function handleBatchClose(): Promise<void> {
    if (!checkedIds.length) return
    await withBusy('batch-close', L(`正在批量关闭 ${checkedIds.length} 个窗口...`, `Closing ${checkedIds.length} profiles...`), async () => {
      const res = await window.jiePower.batchCloseEnvironments(checkedIds)
      await refreshLight()
      notify(L(`批量关闭完成：成功 ${res.filter((r) => r.ok).length} / ${res.length}`, `Batch close complete: ${res.filter((r) => r.ok).length} / ${res.length}`), 'ok')
    })
  }

  async function handleBatchGroup(): Promise<void> {
    if (!checkedIds.length || !batchGroupTarget) return
    await withBusy('batch-group', L('正在批量移动分组...', 'Moving profiles to group...'), async () => {
      const count = await window.jiePower.batchUpdateGroup(checkedIds, batchGroupTarget)
      await refresh()
      notify(L(`已将 ${count} 个窗口移动至分组「${batchGroupTarget}」`, `Moved ${count} profile(s) to "${batchGroupTarget}"`), 'ok')
    })
  }

  async function handleBatchAutoAssignProxies(): Promise<void> {
    if (!checkedIds.length) return
    await withBusy('batch-auto-proxy', L(`正在为 ${checkedIds.length} 个窗口 1对1 分配未使用代理...`, `Auto-assigning unique unused proxies to ${checkedIds.length} profiles...`), async () => {
      const res = await window.jiePower.autoAssignUnusedProxies(checkedIds)
      await refresh()
      if (res.assigned === 0) {
        notify(L('代理池中没有未使用的健康代理节点，请先在「代理 IP」导入', 'No unused healthy proxies in pool. Import proxies first'), 'error')
      } else if (res.assigned < res.requested) {
        notify(L(`已 1对1 无撞车分配 ${res.assigned} / ${res.requested} 个窗口（剩余未用代理不足）`, `Assigned unique proxies to ${res.assigned} / ${res.requested} profiles (insufficient unused proxies)`), 'info')
      } else {
        notify(L(`已为全部 ${res.assigned} 个窗口 1对1 独立分配不同代理（剩余可用 ${res.remainingUnused} 条）`, `Assigned unique proxies to all ${res.assigned} profiles (${res.remainingUnused} unused left)`), 'ok')
      }
    })
  }

  async function handleBatchAssignProxy(): Promise<void> {
    if (!checkedIds.length || !batchProxyTarget) return
    const runBind = async () => {
      await withBusy('batch-proxy', L('正在批量绑定代理...', 'Assigning proxy...'), async () => {
        const count = await window.jiePower.assignProxyToEnvironments(batchProxyTarget, checkedIds)
        await refresh()
        notify(L(`已为 ${count} 个窗口绑定代理`, `Assigned proxy to ${count} profile(s)`), 'ok')
      })
    }
    if (checkedIds.length > 1) {
      setConfirmState({
        title: L('多窗口共用同一代理预警', 'Shared Proxy IP Warning'),
        message: L(
          `您正在将同一个代理同时绑定到 ${checkedIds.length} 个窗口，会导致同 IP 撞车！如需每个窗口独立不同 IP，请点击「1对1自动分配」。确定仍要共用吗？`,
          `You are binding the same proxy to ${checkedIds.length} profiles, which causes IP collision. Use "1-to-1 Assign" for unique IPs. Bind anyway?`
        ),
        confirmText: L('仍要共用绑定', 'Bind Anyway'),
        danger: true,
        onConfirm: runBind
      })
      return
    }
    await runBind()
  }

  async function handleBatchCheckIp(): Promise<void> {
    const targets = environments.filter((e) => checkedIds.includes(e.id) && e.proxy.enabled)
    if (!targets.length) {
      notify(L('所选窗口均未配置代理，无需检测出口 IP', 'None of the selected profiles have a proxy enabled'), 'info')
      return
    }
    await withBusy('batch-check-ip', L(`正在并发检测 ${targets.length} 个窗口代理出口并同步时区/语言...`, `Checking exit IPs for ${targets.length} profiles...`), async () => {
      const queue = [...targets]
      let ok = 0
      let fail = 0
      const workers = Array.from({ length: Math.min(8, queue.length) }, async () => {
        while (queue.length > 0) {
          const item = queue.shift()
          if (!item) break
          try {
            const updated = await window.jiePower.checkProxyIp(item.id)
            setEnvironments((prev) => prev.map((e) => (e.id === updated.id ? updated : e)))
            ok += 1
          } catch {
            fail += 1
          }
        }
      })
      await Promise.all(workers)
      notify(
        L(
          `批量出口检测完成：成功 ${ok} / ${targets.length}${fail > 0 ? `，失败 ${fail} 个` : '（已自动同步时区与语言）'}`,
          `Exit IP check complete: ${ok} / ${targets.length} passed${fail > 0 ? `, ${fail} failed` : ' (timezone & language synced)'}`
        ),
        fail === 0 ? 'ok' : ok > 0 ? 'info' : 'error'
      )
    })
  }

  function handleBatchRegenerateFp(): void {
    if (!checkedIds.length) return
    const targetIds = [...checkedIds]
    setConfirmState({
      title: L(`批量重新生成设备指纹 (${targetIds.length})`, `Regenerate Fingerprints (${targetIds.length})`),
      message: L(
        `确定为选中的 ${targetIds.length} 个窗口重新生成全新硬件指纹 Seed、显卡与分辨率画像吗？（将保留各自的操作系统类型、代理配置、Cookie 与时区语言）`,
        `Regenerate fresh hardware seeds, GPU & viewport personas for ${targetIds.length} selected profiles? (OS family, proxies, cookies & geo settings are kept.)`
      ),
      confirmText: L(`确认重生成 (${targetIds.length})`, `Regenerate (${targetIds.length})`),
      onConfirm: async () => {
        await withBusy('batch-regen-fp', L(`正在为 ${targetIds.length} 个窗口重新生成设备指纹...`, `Regenerating fingerprints for ${targetIds.length} profiles...`), async () => {
          const n = await window.jiePower.batchRegenerateFingerprints(targetIds)
          await refresh()
          notify(L(`已为 ${n} 个窗口生成全新设备指纹`, `Regenerated fingerprints for ${n} profile(s)`), 'ok')
        })
      }
    })
  }

  async function handleBatchClearCaches(): Promise<void> {
    if (!checkedIds.length) return
    const targetIds = [...checkedIds]
    await withBusy('batch-clear-cache', L(`正在清理 ${targetIds.length} 个窗口缓存...`, `Clearing caches for ${targetIds.length} profiles...`), async () => {
      const res = await window.jiePower.batchClearCaches(targetIds)
      notify(
        L(
          `已清理 ${res.environments} 个窗口缓存共 ${res.items} 项（Cookie 与登录态完整保留）`,
          `Cleared ${res.items} cache item(s) across ${res.environments} profile(s) (cookies preserved)`
        ),
        'ok'
      )
    })
  }

  async function toggleVerifyBeforeLaunch(): Promise<void> {
    if (!settings) return
    const nextVal = !(settings.verifyBeforeLaunch ?? true)
    await withBusy('toggle-verify-launch', nextVal ? L('正在开启启动前自动检测...', 'Enabling pre-launch gate...') : L('正在关闭启动前自动检测...', 'Disabling pre-launch gate...'), async () => {
      const saved = await window.jiePower.updateSettings({ ...settings, verifyBeforeLaunch: nextVal })
      setSettings(saved)
      setSavedSettingsJson(JSON.stringify(saved))
      notify(
        nextVal
          ? L('已开启「启动前必检」：打开窗口前自动验证代理出口与指纹一致性', 'Pre-Launch Gate ON: verifies proxy & fingerprint consistency before opening')
          : L('已关闭「启动前必检」：打开窗口将跳过前置拦截（仍保留单窗口熔断设置）', 'Pre-Launch Gate OFF: skips global pre-launch blocking (per-profile guards remain)'),
        'ok'
      )
    })
  }

  function handleBatchDelete(): void {
    if (!checkedIds.length) return
    const targetIds = [...checkedIds]
    setConfirmState({
      title: L('批量移入回收站', 'Move Selected to Recycle Bin'),
      message: L(`确定将选中的 ${targetIds.length} 个窗口移入回收站吗？（支持在回收站随时一键恢复）`, `Move ${targetIds.length} selected profiles to Recycle Bin? You can restore them anytime.`),
      confirmText: L(`移入回收站 (${targetIds.length})`, `Move to Bin (${targetIds.length})`),
      danger: true,
      onConfirm: async () => {
        await withBusy('batch-delete', L(`正在批量移入回收站 ${targetIds.length} 个窗口...`, `Moving ${targetIds.length} profiles to Recycle Bin...`), async () => {
          const count = await window.jiePower.batchDeleteEnvironments(targetIds, false)
          setCheckedIds([])
          await refresh()
          notify(L(`已将 ${count} 个窗口移入回收站`, `Moved ${count} profile(s) to Recycle Bin`), 'ok')
        })
      }
    })
  }

  async function handleImportProxyPool(): Promise<void> {
    if (!proxyImportText.trim()) {
      notify(L('请先粘贴要导入的代理列表', 'Please paste proxy lines to import'), 'error')
      return
    }
    await withBusy('proxy-import', L('正在解析并导入代理...', 'Parsing & importing proxies...'), async () => {
      try {
        const res = await window.jiePower.importProxyPool(proxyImportText, proxyImportType)
        setProxyPool(res.items)
        setProxyImportText('')
        setProxyImportOpen(false)
        notify(L(`代理池导入完成：新增 ${res.added} 条，跳过 ${res.skipped} 条`, `Proxy import complete: ${res.added} added, ${res.skipped} skipped`), 'ok')
      } catch (error) {
        notify(errMsg(error, '代理导入失败', 'Proxy import failed'), 'error')
      }
    })
  }

  async function handleCheckAllProxies(onlyFailedOrUntested = false, subsetIds?: string[]): Promise<void> {
    const baseList = subsetIds?.length ? proxyPool.filter((p) => subsetIds.includes(p.id)) : proxyPool
    const targets = onlyFailedOrUntested
      ? baseList.filter((p) => p.status !== 'ok')
      : [...baseList]
    if (!targets.length || checkingAllProxies) {
      if (onlyFailedOrUntested) notify(L('所有代理均已连通，无需重测', 'All proxies are already healthy'), 'ok')
      return
    }
    setCheckingAllProxies(true)
    notify(L(`正在并发检测 ${targets.length} 条代理...`, `Testing ${targets.length} proxies concurrently...`), 'loading')
    const queue = [...targets]
    let ok = 0
    const concurrency = Math.min(8, queue.length)
    const workers = Array.from({ length: concurrency }, async () => {
      while (queue.length > 0) {
        const p = queue.shift()
        if (!p) break
        try {
          setCheckingPoolIds((prev) => (prev.includes(p.id) ? prev : [...prev, p.id]))
          const updated = await window.jiePower.checkPoolProxy(p.id)
          setProxyPool((prev) => prev.map((item) => (item.id === p.id ? updated : item)))
          ok++
        } catch (error) {
          const em = errMsg(error, '代理检测失败', 'Proxy test failed')
          setProxyPool((prev) =>
            prev.map((item) =>
              item.id === p.id ? { ...item, status: 'error', lastError: em } : item
            )
          )
        } finally {
          setCheckingPoolIds((prev) => prev.filter((id) => id !== p.id))
        }
      }
    })
    await Promise.all(workers)
    setCheckingPoolIds([])
    setCheckingAllProxies(false)
    if (ok === 0 && !settings?.defaultProxyEntryEnabled) {
      notify(L(`检测完成：连通 0 / ${targets.length}（国内网络建议在「系统设置」开启默认代理入口）`, `Test complete: 0 / ${targets.length} reachable (enable Entry Relay Proxy in Settings if needed)`), 'error')
    } else {
      notify(L(`批量并发代理检测完成：连通 ${ok} / ${targets.length}`, `Batch proxy test complete: ${ok} / ${targets.length} reachable`), ok > 0 ? 'ok' : 'error')
    }
  }

  async function handleCheckPoolProxy(id: string): Promise<void> {
    try {
      setCheckingPoolIds((prev) => (prev.includes(id) ? prev : [...prev, id]))
      notify(L('正在检测代理出口与延迟...', 'Testing proxy exit IP & latency...'), 'loading')
      const updated = await window.jiePower.checkPoolProxy(id)
      setProxyPool((prev) => prev.map((p) => (p.id === id ? updated : p)))
      notify(L(`代理检测成功：${updated.exitIp} (${updated.country}) · ${updated.latencyMs ?? 0}ms`, `Proxy OK: ${updated.exitIp} (${updated.country}) · ${updated.latencyMs ?? 0}ms`), 'ok')
    } catch (error) {
      const em = errMsg(error, '代理检测失败', 'Proxy test failed')
      setProxyPool((prev) =>
        prev.map((p) => (p.id === id ? { ...p, status: 'error', lastError: em } : p))
      )
      notify(em, 'error')
    } finally {
      setCheckingPoolIds((prev) => prev.filter((item) => item !== id))
    }
  }

  function handleDeletePoolProxy(p: PoolProxy): void {
    const boundCount = environments.filter(
      (e) => e.proxy.enabled && e.proxy.host === p.host && Number(e.proxy.port) === Number(p.port)
    ).length
    setConfirmState({
      title: L('删除代理池节点', 'Delete Pool Proxy'),
      message: L(
        `确认从代理池删除 ${p.type.toUpperCase()}://${p.host}:${p.port} 吗？${boundCount > 0 ? `（提示：当前有 ${boundCount} 个窗口配置了该网关，删除池记录不会清除已写入窗口的代理参数）` : ''}`,
        `Remove ${p.type.toUpperCase()}://${p.host}:${p.port} from proxy pool?${boundCount > 0 ? ` (${boundCount} profile(s) reference this gateway; their saved config will remain intact.)` : ''}`
      ),
      confirmText: L('确认删除', 'Delete'),
      danger: true,
      onConfirm: async () => {
        await withBusy(`proxy-del:${p.id}`, L('正在删除代理...', 'Deleting proxy...'), async () => {
          const next = await window.jiePower.deletePoolProxy(p.id)
          setProxyPool(next)
          setCheckedProxyIds((prev) => prev.filter((x) => x !== p.id))
          notify(L('已删除代理', 'Proxy deleted'), 'ok')
        })
      }
    })
  }

  function handleBatchDeletePoolProxies(): void {
    if (!checkedProxyIds.length) return
    const targetIds = [...checkedProxyIds]
    setConfirmState({
      title: L(`批量删除代理 (${targetIds.length})`, `Delete Selected Proxies (${targetIds.length})`),
      message: L(`确认从代理池删除选中的 ${targetIds.length} 条代理吗？`, `Delete ${targetIds.length} selected proxies from the pool?`),
      confirmText: L(`确认删除 (${targetIds.length})`, `Delete (${targetIds.length})`),
      danger: true,
      onConfirm: async () => {
        await withBusy('proxy-batch-del', L(`正在删除 ${targetIds.length} 条代理...`, `Deleting ${targetIds.length} proxies...`), async () => {
          const next = await window.jiePower.batchDeletePoolProxies(targetIds)
          setProxyPool(next)
          setCheckedProxyIds([])
          notify(L(`已批量删除 ${targetIds.length} 条代理`, `Deleted ${targetIds.length} proxies`), 'ok')
        })
      }
    })
  }

  async function handleSaveEditedProxy(): Promise<void> {
    if (!editingProxy) return
    if (!editingProxy.host.trim() || !Number(editingProxy.port)) {
      notify(L('请填写有效的代理主机和端口', 'Please enter a valid proxy host and port'), 'error')
      return
    }
    await withBusy('proxy-edit-save', L('正在保存代理配置...', 'Saving proxy...'), async () => {
      const updated = await window.jiePower.updatePoolProxy(editingProxy.id, {
        proxyType: editingProxy.type,
        host: editingProxy.host.trim(),
        port: Number(editingProxy.port),
        username: editingProxy.username || '',
        password: editingProxy.password || ''
      })
      setProxyPool((prev) => prev.map((x) => (x.id === updated.id ? updated : x)))
      setEditingProxy(null)
      notify(L('代理节点已更新（如修改了网关/凭据请重新测出口）', 'Proxy updated (re-test exit IP if host/credentials changed)'), 'ok')
    })
  }

  function handleExportProxies(subsetIds?: string[]): void {
    const list = subsetIds?.length ? proxyPool.filter((p) => subsetIds.includes(p.id)) : proxyPool
    if (!list.length) {
      notify(L('没有可导出的代理节点', 'No proxies available to export'), 'info')
      return
    }
    const text = list
      .map((p) => {
        const auth = p.username ? `${p.username}:${p.password || ''}@` : ''
        return `${p.type}://${auth}${p.host}:${p.port}`
      })
      .join('\n')
    void copySensitive(text)
    notify(L(`已复制 ${list.length} 条代理到剪贴板（30 秒后自动清空）`, `Copied ${list.length} proxy URI(s) to clipboard (auto-clears in 30s)`), 'ok')
  }

  async function handlePickKernel(): Promise<void> {
    const picked = await window.jiePower.pickExecutableFile()
    if (picked) setKernelPath(picked)
  }

  async function handleRegisterKernel(): Promise<void> {
    if (!kernelPath.trim()) {
      notify(L('请先选择内核可执行文件（jiepower-chrome.exe / chrome.exe / camoufox.exe）', 'Please select a kernel executable (jiepower-chrome.exe / chrome.exe / camoufox.exe)'), 'error')
      return
    }
    await withBusy('kernel-register', L('正在注册反检测内核...', 'Registering kernel...'), async () => {
      try {
        await window.jiePower.registerKernel({
          name: kernelName.trim() || `${kernelKind}-${kernelVersion}`,
          kind: kernelKind,
          version: kernelVersion.trim() || '148',
          executable: kernelPath.trim()
        })
        setKernelName('')
        setKernelPath('')
        await refresh()
        notify(L('反检测内核注册成功', 'Antidetect kernel registered'), 'ok')
      } catch (error) {
        notify(errMsg(error, '注册内核失败', 'Failed to register kernel'), 'error')
      }
    })
  }

  function handleRemoveKernel(k: KernelInfo): void {
    setConfirmState({
      title: L('移除已注册内核', 'Unregister Kernel'),
      message: L(
        `确定从内核列表中移除「${k.name}」吗？（仅取消注册，不会删除磁盘上的可执行文件）`,
        `Remove "${k.name}" from the kernel registry? (This does not delete the executable on disk.)`
      ),
      confirmText: L('确认移除', 'Remove'),
      danger: true,
      onConfirm: async () => {
        await withBusy(`kernel-remove:${k.id}`, L('正在移除内核注册...', 'Removing kernel...'), async () => {
          await window.jiePower.removeKernel(k.id)
          await refresh()
          notify(L('已移除内核注册', 'Kernel unregistered'), 'ok')
        })
      }
    })
  }

  async function handleInstallKernel(kind: KernelKind): Promise<void> {
    if (installingKernelKind) return
    const label =
      kind === 'jiepower-chromium'
        ? L('JiePower-Chromium 148 自研隐身内核', 'JiePower-Chromium 148 Stealth Kernel')
        : kind === 'camoufox'
          ? 'Camoufox (~1.2GB)'
          : 'fingerprint-chromium (~185MB)'
    try {
      setInstallingKernelKind(kind)
      notify(L(`正在下载并安装 ${label}，请稍候...`, `Downloading & installing ${label}...`), 'loading')
      const installed = await window.jiePower.installKernelFromGithub(kind)
      await refresh()
      notify(L(`内核安装成功并已自动注册：${installed.name}`, `Kernel installed & registered: ${installed.name}`), 'ok')
    } catch (error) {
      notify(errMsg(error, '一键下载安装内核失败', 'Kernel installation failed'), 'error')
    } finally {
      setInstallingKernelKind('')
      setKernelProgress(null)
    }
  }

  async function saveSettings(busyKey = 'settings-save'): Promise<void> {
    if (!settings) return
    await withBusy(busyKey, L('正在保存设置...', 'Saving settings...'), async () => {
      try {
        const updated = await window.jiePower.updateSettings(settings)
        setSettings(updated)
        setSavedSettingsJson(JSON.stringify(updated))
        const nextHealth = await window.jiePower.checkExtensionsHealth().catch(() => extHealthMap)
        setExtHealthMap(nextHealth)
        notify(L('系统设置已保存', 'Settings saved'), 'ok')
      } catch (error) {
        notify(errMsg(error, '保存设置失败', 'Failed to save settings'), 'error')
      }
    })
  }

  const settingsDirty = useMemo(() => {
    if (!settings || !savedSettingsJson) return false
    return JSON.stringify(settings) !== savedSettingsJson
  }, [settings, savedSettingsJson])

  async function handleFetchSubscription(): Promise<void> {
    const url = settings?.defaultProxySubscriptionUrl?.trim() || ''
    if (!url) {
      notify(L('请先填写代理入口订阅地址', 'Please enter a subscription URL first'), 'error')
      return
    }
    try {
      setFetchingSub(true)
      notify(L('正在拉取并解析代理订阅...', 'Fetching & parsing proxy subscription...'), 'loading')
      const nodes = await window.jiePower.fetchProxySubscription(url)
      setSubNodes(nodes)
      if (nodes[0] && settings) {
        const first = nodes[0]
        const nextSettings: AppSettings = {
          ...settings,
          defaultProxyEntryEnabled: true,
          defaultProxyEntryType: first.type,
          defaultProxyEntryHost: first.host,
          defaultProxyEntryPort: first.port,
          defaultProxyEntryUsername: first.username,
          defaultProxyEntryPassword: first.password
        }
        const saved = await window.jiePower.updateSettings(nextSettings)
        setSettings(saved)
        setSavedSettingsJson(JSON.stringify(saved))
        notify(L(`订阅拉取成功：已解析 ${nodes.length} 个入口节点并自动保存生效`, `Subscription loaded: ${nodes.length} relay node(s) parsed & applied`), 'ok')
      } else {
        notify(L(`订阅拉取成功：解析出 ${nodes.length} 个入口节点`, `Subscription loaded: ${nodes.length} node(s) parsed`), 'ok')
      }
    } catch (error) {
      notify(errMsg(error, '拉取订阅失败', 'Failed to fetch subscription'), 'error')
    } finally {
      setFetchingSub(false)
    }
  }

  async function handleDetectLocalEntry(): Promise<void> {
    await withBusy('settings-detect-entry', L('正在扫描本机代理端口 (7890/7891/10808)...', 'Scanning local proxy ports (7890/7891/10808)...'), async () => {
      const detected = await window.jiePower.detectProxy()
      if (!detected || !settings) {
        notify(L('未检测到本机代理入口（如 Clash / v2rayN 7890/7891）', 'No local proxy detected (e.g. Clash / v2rayN 7890/7891)'), 'error')
        return
      }
      const nextSettings: AppSettings = {
        ...settings,
        defaultProxyEntryEnabled: true,
        defaultProxyEntryType: detected.type,
        defaultProxyEntryHost: detected.host,
        defaultProxyEntryPort: detected.port,
        defaultProxyEntryUsername: detected.username || '',
        defaultProxyEntryPassword: detected.password || ''
      }
      const saved = await window.jiePower.updateSettings(nextSettings)
      setSettings(saved)
      setSavedSettingsJson(JSON.stringify(saved))
      notify(
        L(
          `已检测到本机入口 ${detected.type.toUpperCase()}://${detected.host}:${detected.port} 并自动保存生效`,
          `Detected local relay ${detected.type.toUpperCase()}://${detected.host}:${detected.port} & applied`
        ),
        'ok'
      )
    })
  }

  async function handleTestDefaultEntry(): Promise<void> {
    if (!settings) return
    try {
      setTestingEntry(true)
      setEntryTestMsg(null)
      notify(L('正在测试前置代理入口连通性...', 'Testing Entry Relay Proxy...'), 'loading')
      const res = await window.jiePower.testProxyConfig(
        {
          enabled: true,
          type: settings.defaultProxyEntryType || 'http',
          host: settings.defaultProxyEntryHost || '',
          port: Number(settings.defaultProxyEntryPort || 0),
          username: settings.defaultProxyEntryUsername || '',
          password: settings.defaultProxyEntryPassword || ''
        },
        true
      )
      const msg = L(
        `入口连通正常 · ${res.ip} (${res.country} ${res.city}) · ${res.latencyMs}ms`,
        `Relay OK · ${res.ip} (${res.country} ${res.city}) · ${res.latencyMs}ms`
      )
      setEntryTestMsg({ ok: true, text: msg })
      notify(msg, 'ok')
    } catch (error) {
      const msg = errMsg(error, '前置代理入口连通失败', 'Entry Relay Proxy connection failed')
      setEntryTestMsg({ ok: false, text: msg })
      notify(msg, 'error')
    } finally {
      setTestingEntry(false)
    }
  }

  async function handleTestPageTranslate(): Promise<void> {
    if (!settings) return
    try {
      setTestingTranslate(true)
      setTranslateTestMsg(null)
      notify(L('正在测试全局页面翻译引擎...', 'Testing page translation engine...'), 'loading')
      const res = await window.jiePower.testPageTranslate({
        sampleText: 'Welcome to JiePower Browser. Global page translation is ready.',
        targetLang: settings.pageTranslateTargetLang || 'zh-CN',
        engine: settings.pageTranslateEngine || 'bing',
        customUrl: settings.pageTranslateCustomUrl || '',
        customKey: settings.pageTranslateCustomKey || '',
        customModel: settings.pageTranslateCustomModel || 'gpt-4o-mini'
      })
      const msg = L(
        `翻译成功 (${res.engine} · ${res.latencyMs}ms)：${res.translated}`,
        `Translation OK (${res.engine} · ${res.latencyMs}ms): ${res.translated}`
      )
      setTranslateTestMsg({ ok: true, text: msg })
      notify(msg, 'ok')
    } catch (error) {
      const msg = errMsg(error, '翻译引擎测试失败', 'Translation engine test failed')
      setTranslateTestMsg({ ok: false, text: msg })
      notify(msg, 'error')
    } finally {
      setTestingTranslate(false)
    }
  }

  async function openLogs(): Promise<void> {
    await withBusy('logs-open', L('正在打开系统日志文件...', 'Opening diagnostic log file...'), async () => {
      try {
        await window.jiePower.openDiagnosticsLog()
        notify(L('已打开本地日志文件', 'Opened local log file'), 'ok')
      } catch (error) {
        notify(errMsg(error, '打开日志失败', 'Failed to open log file'), 'error')
      }
    })
  }

  async function activateLicense(): Promise<void> {
    await withBusy('license-activate', L('正在激活授权...', 'Activating license...'), async () => {
      try {
        if (settings) await window.jiePower.updateSettings(settings)
        const next = await window.jiePower.activateLicense({ licenseKey: licenseKeyInput, userEmail: licenseEmailInput })
        setLicense(next)
        await refresh()
        notify(L('授权激活成功', 'License activated'), 'ok')
      } catch (error) {
        notify(errMsg(error, '授权激活失败', 'License activation failed'), 'error')
      }
    })
  }

  async function validateLicense(): Promise<void> {
    await withBusy('license-validate', L('正在校验授权...', 'Validating license...'), async () => {
      try {
        if (settings) await window.jiePower.updateSettings(settings)
        const next = await window.jiePower.validateLicense()
        setLicense(next)
        notify(L('授权校验通过', 'License validated'), 'ok')
      } catch (error) {
        notify(errMsg(error, '授权校验失败', 'License validation failed'), 'error')
      }
    })
  }

  function resetLocalLicense(): void {
    setConfirmState({
      title: L('切换本机无限个人授权', 'Switch to Local Personal License'),
      message: L('确认切回本机无限个人授权吗？', 'Switch back to unlimited local personal license?'),
      confirmText: L('确认切换', 'Switch'),
      onConfirm: async () => {
        await withBusy('license-reset', L('正在切换授权...', 'Switching license...'), async () => {
          const next = await window.jiePower.resetLicense()
          setLicense(next)
          await refresh()
          notify(L('已切回本机无限个人授权', 'Switched to unlimited local personal license'), 'ok')
        })
      }
    })
  }

  async function exportBackup(): Promise<void> {
    const pass = vaultPassword.trim()
    await withBusy(
      'settings-export',
      pass
        ? L('正在生成 ChaCha20-Poly1305 加密保险箱 (.jpvault)...', 'Encrypting .jpvault archive (ChaCha20-Poly1305)...')
        : L('正在导出本地备份...', 'Exporting local JSON backup...'),
      async () => {
        const res = await window.jiePower.exportBackup(pass || undefined)
        if (res) {
          notify(
            res.encrypted
              ? L(`已导出加密保险箱 (.jpvault)：${res.environmentCount} 个窗口 + ${res.proxyCount ?? 0} 条代理`, `Exported encrypted vault (.jpvault): ${res.environmentCount} profiles + ${res.proxyCount ?? 0} proxies`)
              : L(`已导出本地备份：${res.environmentCount} 个窗口 + ${res.proxyCount ?? 0} 条代理`, `Exported backup: ${res.environmentCount} profiles + ${res.proxyCount ?? 0} proxies`),
            'ok'
          )
        } else {
          setToast(null)
        }
      }
    )
  }

  function importBackup(): void {
    const pass = vaultPassword.trim()
    setConfirmState({
      title: pass ? L('解密恢复加密保险箱 (.jpvault)', 'Decrypt & Restore Vault (.jpvault)') : L('恢复本地备份', 'Restore Local Backup'),
      message: L(
        '恢复备份将更新窗口列表、代理池与系统设置（自动保留本机硬件授权，不会覆盖激活状态），是否继续？',
        'Restoring will overwrite profiles, proxy pool, and settings (your local device license is preserved). Continue?'
      ),
      confirmText: L('继续恢复', 'Restore'),
      danger: true,
      onConfirm: async () => {
        await withBusy('settings-import', L('正在校验并恢复备份...', 'Verifying & restoring backup...'), async () => {
          const res = await window.jiePower.importBackup(pass || undefined)
          if (res) {
            await refresh()
            notify(
              L(
                `已恢复${res.encrypted ? '加密保险箱' : '本地备份'}：${res.environmentCount} 个窗口${res.proxyCount ? ` + ${res.proxyCount} 条代理` : ''}`,
                `Restored ${res.encrypted ? 'encrypted vault' : 'backup'}: ${res.environmentCount} profiles${res.proxyCount ? ` + ${res.proxyCount} proxies` : ''}`
              ),
              'ok'
            )
          } else {
            setToast(null)
          }
        })
      }
    })
  }

  async function handleExportDiagnostics(): Promise<void> {
    await withBusy('export-diag', L('正在生成脱敏诊断支持包...', 'Generating redacted diagnostic bundle...'), async () => {
      const res = await window.jiePower.exportDiagnosticBundle()
      if (res) {
        notify(L(`已导出脱敏诊断包（含 ${res.logCount} 条日志，零密码泄露）`, `Exported redacted diagnostics (${res.logCount} logs, zero secrets)`), 'ok')
      } else {
        setToast(null)
      }
    })
  }

  const quotaPct = useMemo(() => {
    if (!license || isUnlimitedEnvironmentLicense(license)) return 100
    return Math.min(100, Math.round((environments.length / Math.max(1, license.environmentLimit)) * 100))
  }, [license, environments.length])

  return (
    <div className="bit-shell">
      {/* Left Ice-Blue Sidebar */}
      <aside className="bit-sidebar">
        <div
          className="bit-brand"
          data-tauri-drag-region
          onDoubleClick={() => {
            window.jiePower.windowToggleMaximize().then(setWinMaximized).catch(() => {})
          }}
        >
          <div className="bit-brand-logo">
            <svg width="32" height="32" viewBox="0 0 256 256" fill="none" aria-label="JiePower Logo">
              <defs>
                <linearGradient id="jpBrandBg" x1="20" y1="12" x2="236" y2="244" gradientUnits="userSpaceOnUse">
                  <stop offset="0%" stopColor="#0EA5E9" />
                  <stop offset="50%" stopColor="#2563EB" />
                  <stop offset="100%" stopColor="#4F46E5" />
                </linearGradient>
                <linearGradient id="jpBrandRibbon" x1="80" y1="50" x2="184" y2="204" gradientUnits="userSpaceOnUse">
                  <stop offset="0%" stopColor="#FFFFFF" />
                  <stop offset="100%" stopColor="#DBEAFE" />
                </linearGradient>
              </defs>
              <rect x="10" y="10" width="236" height="236" rx="58" fill="url(#jpBrandBg)" />
              <path d="M146 54 H186 V146 C186 184 159 208 119 208 C86 208 62 189 56 160 L94 148 C98 164 107 172 120 172 C137 172 146 161 146 142 V54 Z" fill="url(#jpBrandRibbon)" />
              <circle cx="88" cy="84" r="24" fill="#67E8F9" />
            </svg>
          </div>
          <span className="bit-brand-name" data-tauri-drag-region>JiePower</span>
          <span className="bit-ver-badge" data-tauri-drag-region>2.0.0</span>
        </div>

        <nav className="bit-nav">
          <button
            className={`bit-nav-item ${activeNav === 'windows' ? 'active' : ''}`}
            onClick={() => setActiveNav('windows')}
          >
            <Monitor size={16} />
            <span>{L('浏览器窗口', 'Profiles')}</span>
            <span className="bit-nav-count">{environments.length}</span>
          </button>
          <button
            className={`bit-nav-item ${activeNav === 'proxies' ? 'active' : ''}`}
            onClick={() => setActiveNav('proxies')}
          >
            <Globe2 size={16} />
            <span>{L('代理 IP', 'Proxies')}</span>
            <span className="bit-nav-count">{proxyPool.length}</span>
          </button>
          <button
            className={`bit-nav-item ${activeNav === 'kernels' ? 'active' : ''}`}
            onClick={() => setActiveNav('kernels')}
          >
            <Cpu size={16} />
            <span>{L('内核管理', 'Kernels')}</span>
            <span className="bit-nav-count">{antidetectKernels.length}</span>
          </button>
          <button
            className={`bit-nav-item ${activeNav === 'extensions' ? 'active' : ''}`}
            onClick={() => setActiveNav('extensions')}
          >
            <Layers size={16} />
            <span>{L('扩展中心', 'Extensions')}</span>
            {(settings?.extensionItems?.length ?? 0) > 0 && (
              <span className="bit-nav-count">{settings?.extensionItems?.length}</span>
            )}
          </button>
          <button
            className={`bit-nav-item ${activeNav === 'sync' ? 'active' : ''}`}
            onClick={async () => {
              setActiveNav('sync')
              const nextSync = await window.jiePower.getWindowSyncStatus().catch(() => null)
              if (nextSync) setSyncStatus(nextSync)
            }}
          >
            <Shuffle size={16} />
            <span>{L('群控同步', 'Window Sync')}</span>
            {syncStatus.active && <span className="bit-nav-count" style={{ background: '#dcfce7', color: '#15803d' }}>{L('同步中', 'Live')}</span>}
          </button>
          <button
            className={`bit-nav-item ${activeNav === 'api' ? 'active' : ''}`}
            onClick={async () => {
              setActiveNav('api')
              const nextApiLogs = await window.jiePower.getOpenApiLogs().catch(() => [] as OpenApiRequestLog[])
              setOpenApiLogs(nextApiLogs)
            }}
          >
            <Bot size={16} />
            <span>RPA / API</span>
          </button>
          <button
            className={`bit-nav-item ${activeNav === 'settings' ? 'active' : ''}`}
            onClick={() => setActiveNav('settings')}
          >
            <Settings size={16} />
            <span>{L('系统设置', 'Settings')}</span>
          </button>
          <button
            className={`bit-nav-item ${activeNav === 'logs' ? 'active' : ''}`}
            onClick={async () => {
              setActiveNav('logs')
              const nextLogs = await window.jiePower.getDiagnosticsLogs().catch(() => [] as AppLogEntry[])
              setLogs(nextLogs)
            }}
          >
            <FileText size={16} />
            <span>{L('运行日志', 'Logs')}</span>
            {logs.length > 0 && <span className="bit-nav-count">{logs.length}</span>}
          </button>
        </nav>

        {/* Bottom Quota Card */}
        <section className="bit-quota-card">
          <div className="bit-quota-head">
            <span className="bit-quota-title">{L('窗口配额', 'Profiles')}</span>
            <strong className="bit-quota-value">
              {environments.length}
              <span className="bit-quota-sep">/</span>
              <span>{environmentLimitLabel(license, uiLang)}</span>
            </strong>
          </div>
          <div className="bit-progress-track">
            <div className="bit-progress-fill" style={{ width: `${quotaPct}%` }} />
          </div>
          <div className="bit-quota-grid">
            <div className="bit-quota-stat" title={L('当前运行中的浏览器窗口数', 'Currently running profiles')}>
              <strong className={runtimeStatuses.length > 0 ? 'is-live' : ''}>{runtimeStatuses.length}</strong>
              <span>{L('运行中', 'Live')}</span>
            </div>
            <div className="bit-quota-stat" title={L('已绑定代理 IP 的窗口数', 'Profiles with proxy configured')}>
              <strong>{proxyEnabledCount}</strong>
              <span>{L('代理', 'Proxy')}</span>
            </div>
            <div className="bit-quota-stat" title={L('已安装的 C++ 真反检测内核数', 'Installed native C++ antidetect kernels')}>
              <strong className={antidetectKernels.length > 0 ? 'is-primary' : 'is-warn'}>{antidetectKernels.length}</strong>
              <span>{L('真内核', 'Kernel')}</span>
            </div>
          </div>
          {systemMetrics && systemMetrics.totalMemoryMb > 0 && (
            <div className="bit-quota-ram">
              <div className="bit-quota-row">
                <span>{L('系统内存', 'Host RAM')}</span>
                <strong
                  className={
                    systemMetrics.memoryPercent >= 85
                      ? 'is-danger'
                      : systemMetrics.memoryPercent >= 70
                        ? 'is-warn'
                        : ''
                  }
                >
                  {systemMetrics.memoryPercent}% · {(systemMetrics.usedMemoryMb / 1024).toFixed(1)}G
                </strong>
              </div>
              <div className="bit-progress-track is-thin">
                <div
                  className="bit-progress-fill"
                  style={{
                    width: `${Math.min(100, systemMetrics.memoryPercent)}%`,
                    background:
                      systemMetrics.memoryPercent >= 85
                        ? 'linear-gradient(90deg, #f87171 0%, #ef4444 100%)'
                        : systemMetrics.memoryPercent >= 70
                          ? 'linear-gradient(90deg, #fbbf24 0%, #f59e0b 100%)'
                          : 'linear-gradient(90deg, #3b82f6 0%, #2563eb 100%)'
                  }}
                />
              </div>
            </div>
          )}
        </section>
      </aside>

      {/* Main Content Area */}
      <main className="bit-main">
        {/* Top Global Strip (Frameless Custom Draggable Titlebar) */}
        <header
          className="bit-top-strip"
          data-tauri-drag-region
          onDoubleClick={(e) => {
            if ((e.target as HTMLElement).closest('button')) return
            window.jiePower.windowToggleMaximize().then(setWinMaximized).catch(() => {})
          }}
        >
          <div className="bit-notice-pill" title={status} data-tauri-drag-region>
            <span className="bit-notice-dot" />
            <span data-tauri-drag-region>{status}</span>
          </div>
          <div className="bit-top-right">
            {syncStatus.active && (
              <button
                type="button"
                className="bit-sync-pill"
                title={L('点击前往群控同步页面管理或停止', 'Open Window Sync to manage or stop')}
                onClick={() => setActiveNav('sync')}
              >
                <span className="bit-notice-dot" />
                <span>{L(`群控同步中 1→${syncStatus.slaveCount}`, `Syncing 1→${syncStatus.slaveCount}`)}</span>
              </button>
            )}
            <button
              type="button"
              className="bit-lang-btn"
              title={L('切换界面语言（简体中文 / English）', 'Switch UI language (中文 / English)')}
              onClick={() => void switchUiLang(uiLang === 'zh-CN' ? 'en-US' : 'zh-CN')}
            >
              {uiLang === 'zh-CN' ? 'EN' : '中文'}
            </button>
            <button
              type="button"
              className="bit-icon-btn"
              title={L('快速命令面板 (Ctrl+K)', 'Quick Command Palette (Ctrl+K)')}
              onClick={() => { setCmdkOpen(true); setCmdkQuery('') }}
            >
              <Search size={13} />
              <span>Ctrl+K</span>
            </button>
            <div className="bit-more-wrap" onClick={(e) => e.stopPropagation()}>
              <button
                className="bit-icon-btn"
                title={L('在线指纹检测站', 'Online Fingerprint Checkers')}
                onClick={() => setDetectMenuOpen((v) => !v)}
              >
                <Fingerprint size={14} />
                <span>{L('指纹检测', 'Checkers')}</span>
              </button>
              {detectMenuOpen && (
                <div className="bit-dropdown" style={{ top: '34px' }}>
                  {detectionLinks.map(([label, url]) => (
                    <button key={url} onClick={() => { setDetectMenuOpen(false); window.jiePower.openExternal(url) }}>
                      <ExternalLink size={12} /> {label}
                    </button>
                  ))}
                </div>
              )}
            </div>
            <button
              className={`bit-icon-btn ${isBusy('refresh-all') ? 'is-loading' : ''}`}
              style={{ width: '30px', padding: 0 }}
              title={L('刷新数据', 'Refresh')}
              disabled={isBusy('refresh-all')}
              onClick={() => withBusy('refresh-all', L('正在刷新数据...', 'Refreshing data...'), async () => { await refresh(); notify(L('数据已刷新', 'Refreshed'), 'ok') })}
            >
              <RefreshCw size={14} className={isBusy('refresh-all') ? 'bit-spin' : ''} />
            </button>
            <button className="bit-icon-btn" style={{ width: '30px', padding: 0 }} title={L('系统设置', 'Settings')} onClick={() => setActiveNav('settings')}>
              <Settings size={14} />
            </button>
            <span className="bit-win-divider" />
            <div className="bit-win-controls">
              <button
                type="button"
                className="bit-win-btn"
                title={L('最小化', 'Minimize')}
                onClick={() => { window.jiePower.windowMinimize().catch(() => {}) }}
              >
                <svg width="12" height="12" viewBox="0 0 12 12" fill="none">
                  <path d="M2 6h8" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" />
                </svg>
              </button>
              <button
                type="button"
                className="bit-win-btn"
                title={winMaximized ? L('向下还原', 'Restore') : L('最大化', 'Maximize')}
                onClick={() => { window.jiePower.windowToggleMaximize().then(setWinMaximized).catch(() => {}) }}
              >
                {winMaximized ? (
                  <svg width="12" height="12" viewBox="0 0 12 12" fill="none">
                    <rect x="3.5" y="1.5" width="7" height="7" rx="1.2" stroke="currentColor" strokeWidth="1.2" />
                    <path d="M2 4v5.3A1.2 1.2 0 0 0 3.2 10.5H8.5" stroke="currentColor" strokeWidth="1.2" strokeLinecap="round" />
                  </svg>
                ) : (
                  <svg width="12" height="12" viewBox="0 0 12 12" fill="none">
                    <rect x="2" y="2" width="8" height="8" rx="1.3" stroke="currentColor" strokeWidth="1.3" />
                  </svg>
                )}
              </button>
              <button
                type="button"
                className="bit-win-btn close"
                title={L('关闭', 'Close')}
                onClick={() => { window.jiePower.windowClose().catch(() => {}) }}
              >
                <svg width="12" height="12" viewBox="0 0 12 12" fill="none">
                  <path d="M2.5 2.5l7 7M9.5 2.5l-7 7" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" />
                </svg>
              </button>
            </div>
          </div>
        </header>

        {/* Main White Card */}
        <section className="bit-card">
          {activeNav === 'windows' && (
            <>
              {antidetectKernels.length === 0 && (
                <div
                  style={{
                    margin: '12px 16px 0',
                    padding: '10px 14px',
                    borderRadius: 10,
                    background: 'linear-gradient(90deg, #eff6ff 0%, #f8fafc 100%)',
                    border: '1px solid #bfdbfe',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    gap: 12,
                    fontSize: 13,
                    color: '#1e3a8a',
                  }}
                >
                  <span>
                    <strong>{L('首次使用提示：', 'First-run Tip: ')}</strong>
                    {L(
                      '尚未安装 C++ 真反检测内核（当前启动将回退到系统浏览器）。建议先一键安装 Fingerprint Chromium 148 以获得 100% 指纹真实度。',
                      'No native C++ antidetect kernel installed yet (launches fall back to system browser). Install Fingerprint Chromium 148 for full stealth.'
                    )}
                  </span>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexShrink: 0 }}>
                    <button
                      className="bit-btn-primary"
                      style={{ height: 30, padding: '0 12px', fontSize: 12 }}
                      disabled={Boolean(installingKernelKind)}
                      onClick={() => {
                        setActiveNav('kernels')
                        void handleInstallKernel('fingerprint-chromium')
                      }}
                    >
                      {installingKernelKind ? L('内核安装中...', 'Installing...') : L('一键安装反检测内核', '1-Click Install Kernel')}
                    </button>
                    <button
                      className="bit-btn-outline"
                      style={{ height: 30, padding: '0 10px', fontSize: 12 }}
                      onClick={() => setActiveNav('kernels')}
                    >
                      {L('前往内核管理', 'Kernel Manager')}
                    </button>
                  </div>
                </div>
              )}
              <div className="bit-toolbar">
                <div className="bit-toolbar-left">
                  <button
                    className={`bit-btn-primary ${isBusy('create-draft') ? 'is-loading' : ''}`}
                    disabled={isBusy('create-draft')}
                    onClick={() => startCreate()}
                  >
                    {isBusy('create-draft') ? <span className="bit-spinner" /> : <Plus size={16} />}
                    {isBusy('create-draft') ? L('准备中...', 'Preparing...') : L('创建窗口', 'New Profile')}
                  </button>
                  <button className="bit-btn-outline" onClick={() => setBatchCreateOpen(true)} title={L('一键批量创建多个独立随机指纹窗口', 'Batch create multiple isolated profiles')}>
                    <Layers size={14} /> {L('批量创建', 'Batch Create')}
                  </button>
                  <button className="bit-btn-outline" onClick={() => setCsvModalOpen(true)} title={L('通过 CSV / Excel 批量导入或导出窗口配置', 'Import or export profiles via CSV / Excel')}>
                    <Upload size={14} /> {L('CSV 导入/导出', 'CSV Import/Export')}
                  </button>
                  <button className="bit-btn-outline" onClick={() => setActiveNav('kernels')}>
                    <Cpu size={14} />
                    {L(`内核管理 (${antidetectKernels.length})`, `Kernels (${antidetectKernels.length})`)}
                  </button>
                  <button
                    type="button"
                    className={`bit-guard-pill ${(settings?.verifyBeforeLaunch ?? true) ? 'on' : ''}`}
                    disabled={isBusy('toggle-verify-launch')}
                    title={L(
                      '开启后：打开任何窗口前自动验证指纹硬件一致性与代理出口连通（缓存期内免重复耗时），检测不通过将自动拦截并提示修复',
                      'When ON: validates fingerprint coherence & proxy connectivity before opening any profile'
                    )}
                    onClick={toggleVerifyBeforeLaunch}
                  >
                    <ShieldCheck size={13} />
                    <span>{(settings?.verifyBeforeLaunch ?? true) ? L('启动前必检：开', 'Pre-Check: ON') : L('启动前必检：关', 'Pre-Check: OFF')}</span>
                  </button>
                  {runtimeStatuses.length > 0 && (
                    <>
                      <button
                        className={`bit-btn-outline ${isBusy('arrange-windows') ? 'is-loading' : ''}`}
                        disabled={isBusy('arrange-windows')}
                        onClick={handleArrangeWindows}
                        title={L('将所有运行中的指纹浏览器窗口一键平铺排列', 'Tile all running browser windows into a grid')}
                      >
                        {isBusy('arrange-windows') ? <span className="bit-spinner" /> : <Layers size={14} />}
                        {isBusy('arrange-windows') ? L('排列中...', 'Tiling...') : L('一键排列窗口', 'Tile Windows')}
                      </button>
                      <button
                        className={`bit-btn-outline danger ${isBusy('close-all-running') ? 'is-loading' : ''}`}
                        disabled={isBusy('close-all-running')}
                        onClick={handleCloseAllRunning}
                      >
                        {isBusy('close-all-running') ? <span className="bit-spinner" /> : <X size={14} />}
                        {isBusy('close-all-running') ? L('关闭中...', 'Closing...') : L(`全部关闭 (${runtimeStatuses.length})`, `Close All (${runtimeStatuses.length})`)}
                      </button>
                    </>
                  )}
                </div>
                <div className="bit-toolbar-right">
                  <div className="bit-combo-search">
                    <select
                      className="bit-combo-select"
                      value={groupFilter}
                      onChange={(e) => {
                        setGroupFilter(e.target.value)
                        setPage(1)
                      }}
                    >
                      <option value="">{L('全部分组', 'All Groups')}</option>
                      {allGroups.map((g) => (
                        <option key={g} value={g}>{g}</option>
                      ))}
                    </select>
                    <span className="bit-combo-divider" />
                    <div className="bit-combo-input-wrap">
                      <input
                        ref={searchInputRef}
                        value={query}
                        onChange={(e) => {
                          setQuery(e.target.value)
                          setPage(1)
                          setCheckedIds([])
                        }}
                        placeholder={L('搜索窗口 / IP / 标签 (Ctrl+F)', 'Search profile / IP / tag (Ctrl+F)')}
                      />
                      {query ? (
                        <button
                          type="button"
                          style={{ border: 0, background: 'transparent', padding: 0, display: 'inline-flex', color: '#64748b' }}
                          title={L('清空搜索', 'Clear search')}
                          onClick={() => { setQuery(''); setPage(1) }}
                        >
                          <X size={13} />
                        </button>
                      ) : (
                        <Search size={14} style={{ flexShrink: 0 }} />
                      )}
                    </div>
                  </div>
                </div>
              </div>

              <div className="bit-subtabs">
                <div className="bit-tabs-left">
                  <button className={`bit-tab ${subTab === 'all' ? 'active' : ''}`} onClick={() => { setSubTab('all'); setPage(1); setCheckedIds([]); setCheckedTrashIds([]) }}>
                    {L(`全部 (${environments.length})`, `All (${environments.length})`)}
                  </button>
                  <button className={`bit-tab ${subTab === 'running' ? 'active' : ''}`} onClick={() => { setSubTab('running'); setPage(1); setCheckedIds([]); setCheckedTrashIds([]) }}>
                    {L(`已打开 (${runtimeStatuses.length})`, `Running (${runtimeStatuses.length})`)}
                  </button>
                  <button className={`bit-tab ${subTab === 'proxied' ? 'active' : ''}`} onClick={() => { setSubTab('proxied'); setPage(1); setCheckedIds([]); setCheckedTrashIds([]) }}>
                    {L(`已配代理 (${proxyEnabledCount})`, `Proxied (${proxyEnabledCount})`)}
                  </button>
                  <button className={`bit-tab ${subTab === 'direct' ? 'active' : ''}`} onClick={() => { setSubTab('direct'); setPage(1); setCheckedIds([]); setCheckedTrashIds([]) }}>
                    {L(`直连 (${environments.length - proxyEnabledCount})`, `Direct (${environments.length - proxyEnabledCount})`)}
                  </button>
                  <button className={`bit-tab ${subTab === 'trash' ? 'active' : ''}`} onClick={() => { setSubTab('trash'); setPage(1); setCheckedIds([]); setCheckedTrashIds([]) }}>
                    {L(`回收站 (${trashEnvs.length})`, `Recycle Bin (${trashEnvs.length})`)}
                  </button>
                </div>
                <div className="bit-quick-tools">
                  {subTab === 'trash' && trashEnvs.length > 0 && (
                    <button
                      className={`bit-btn-outline bit-btn-sm danger ${isBusy('trash-purge-all') ? 'is-loading' : ''}`}
                      disabled={isBusy('trash-purge-all')}
                      onClick={() => {
                        setConfirmState({
                          title: L('彻底清空回收站', 'Empty Recycle Bin'),
                          message: L(
                            `确定彻底清空回收站中的 ${trashEnvs.length} 个窗口及其磁盘 Profile 数据吗？此操作不可恢复。`,
                            `Permanently delete all ${trashEnvs.length} binned profiles and their disk folders? This cannot be undone.`
                          ),
                          confirmText: L('彻底清空', 'Empty Bin'),
                          danger: true,
                          onConfirm: async () => {
                            await withBusy('trash-purge-all', L('正在彻底清空回收站...', 'Emptying Recycle Bin...'), async () => {
                              const n = await window.jiePower.purgeTrashEnvironments([])
                              setCheckedTrashIds([])
                              await refresh()
                              notify(L(`已彻底清空 ${n} 个回收站窗口`, `Permanently purged ${n} profile(s)`), 'ok')
                            })
                          }
                        })
                      }}
                    >
                      {isBusy('trash-purge-all') ? <span className="bit-spinner" /> : <Trash2 size={13} />} {L('清空回收站', 'Empty Bin')}
                    </button>
                  )}
                </div>
              </div>

              {/* Clean Single-Row Batch Action Bar */}
              {subTab !== 'trash' && checkedIds.length > 0 && (
                <div className="bit-batch-bar">
                  <div className="bit-batch-bar-left">
                    <span className="bit-batch-count-badge">{L(`已选 ${checkedIds.length} 项`, `${checkedIds.length} selected`)}</span>
                    <button
                      type="button"
                      className={`bit-btn-primary bit-btn-sm ${isBusy('batch-launch') ? 'is-loading' : ''}`}
                      disabled={isBusy('batch-launch')}
                      onClick={handleBatchLaunch}
                    >
                      {isBusy('batch-launch') ? <span className="bit-spinner" /> : <Play size={12} />}
                      {isBusy('batch-launch') ? L('打开中', 'Launching') : L('批量打开', 'Launch')}
                    </button>
                    <button
                      type="button"
                      className={`bit-btn-outline bit-btn-sm ${isBusy('batch-close') ? 'is-loading' : ''}`}
                      disabled={isBusy('batch-close')}
                      onClick={handleBatchClose}
                    >
                      {isBusy('batch-close') ? <span className="bit-spinner" /> : <X size={12} />}
                      {isBusy('batch-close') ? L('关闭中', 'Closing') : L('关闭', 'Close')}
                    </button>
                    <button
                      type="button"
                      className={`bit-btn-outline bit-btn-sm ${isBusy('batch-check-ip') ? 'is-loading' : ''}`}
                      disabled={isBusy('batch-check-ip')}
                      title={L('并发检测选中窗口代理出口并同步时区/语言', 'Test proxy exit IPs & sync timezone/language concurrently')}
                      onClick={handleBatchCheckIp}
                    >
                      {isBusy('batch-check-ip') ? <span className="bit-spinner" /> : <Globe2 size={12} />}
                      {isBusy('batch-check-ip') ? L('检测中', 'Testing') : L('测出口', 'Check IP')}
                    </button>
                    <button
                      type="button"
                      className={`bit-btn-outline bit-btn-sm ${isBusy('batch-auto-proxy') ? 'is-loading' : ''}`}
                      disabled={isBusy('batch-auto-proxy')}
                      title={L('从代理池 1对1 自动分配未用代理，防多号同 IP 撞车', 'Assign unique unused proxies 1-to-1 from pool')}
                      onClick={handleBatchAutoAssignProxies}
                    >
                      {isBusy('batch-auto-proxy') ? <span className="bit-spinner" /> : <Shuffle size={12} />}
                      {isBusy('batch-auto-proxy') ? L('分配中', 'Assigning') : L('1对1分代理', '1:1 Proxy')}
                    </button>
                    <div className="bit-more-wrap" onClick={(e) => e.stopPropagation()}>
                      <button
                        type="button"
                        className="bit-btn-outline bit-btn-sm"
                        onClick={() => setBatchMoreOpen((v) => !v)}
                      >
                        {L('更多操作 ▾', 'More ▾')}
                      </button>
                      {batchMoreOpen && (
                        <div className="bit-batch-popover">
                          {filtered.length > checkedIds.length && (
                            <button
                              type="button"
                              className="bit-batch-pop-item"
                              onClick={() => {
                                setCheckedIds(filtered.map((e) => e.id))
                                setBatchMoreOpen(false)
                              }}
                            >
                              <Layers size={13} /> {L(`全选全部 ${filtered.length} 个窗口`, `Select all ${filtered.length} profiles`)}
                            </button>
                          )}
                          <button
                            type="button"
                            className="bit-batch-pop-item"
                            disabled={isBusy('batch-regen-fp')}
                            onClick={() => {
                              setBatchMoreOpen(false)
                              handleBatchRegenerateFp()
                            }}
                          >
                            <Fingerprint size={13} /> {L('批量换随机指纹', 'Regenerate Fingerprints')}
                          </button>
                          <button
                            type="button"
                            className="bit-batch-pop-item"
                            disabled={isBusy('batch-clear-cache')}
                            onClick={() => {
                              setBatchMoreOpen(false)
                              void handleBatchClearCaches()
                            }}
                          >
                            <Eraser size={13} /> {L('批量清理缓存', 'Clear Caches')}
                          </button>
                          <div className="bit-batch-pop-section">
                            <span className="bit-batch-pop-label">{L('移动到分组', 'Move to Group')}</span>
                            <div className="bit-batch-pop-row">
                              <select value={batchGroupTarget} onChange={(e) => setBatchGroupTarget(e.target.value)}>
                                <option value="">{L('选择分组...', 'Select group...')}</option>
                                {allGroups.map((g) => <option key={g} value={g}>{g}</option>)}
                              </select>
                              <button
                                type="button"
                                className="bit-btn-primary"
                                style={{ height: '30px', padding: '0 10px', fontSize: '12px', flexShrink: 0 }}
                                disabled={!batchGroupTarget || isBusy('batch-group')}
                                onClick={async () => {
                                  await handleBatchGroup()
                                  setBatchMoreOpen(false)
                                }}
                              >
                                {L('移动', 'Move')}
                              </button>
                            </div>
                          </div>
                          <div className="bit-batch-pop-section">
                            <span className="bit-batch-pop-label">{L('绑定代理池节点', 'Bind Pool Proxy')}</span>
                            <div className="bit-batch-pop-row">
                              <SearchableProxySelect
                                proxies={proxyPool}
                                valueId={batchProxyTarget}
                                placeholder={L('搜索并选择代理...', 'Search proxy...')}
                                compact
                                dropUp
                                lang={uiLang}
                                onSelect={(p) => setBatchProxyTarget(p.id)}
                              />
                              <button
                                type="button"
                                className="bit-btn-outline"
                                style={{ height: '30px', padding: '0 10px', fontSize: '12px', flexShrink: 0 }}
                                disabled={!batchProxyTarget || isBusy('batch-proxy')}
                                onClick={async () => {
                                  setBatchMoreOpen(false)
                                  await handleBatchAssignProxy()
                                }}
                              >
                                {L('绑定', 'Bind')}
                              </button>
                            </div>
                          </div>
                        </div>
                      )}
                    </div>
                  </div>
                  <div className="bit-batch-bar-right">
                    <button
                      type="button"
                      className={`bit-btn-outline bit-btn-sm danger ${isBusy('batch-delete') ? 'is-loading' : ''}`}
                      disabled={isBusy('batch-delete')}
                      onClick={handleBatchDelete}
                    >
                      {isBusy('batch-delete') ? <span className="bit-spinner" /> : <Trash2 size={12} />}
                      {L('删除', 'Delete')}
                    </button>
                    <button
                      type="button"
                      className="bit-link-btn"
                      style={{ color: '#64748b', padding: '0 4px' }}
                      onClick={() => { setCheckedIds([]); setBatchMoreOpen(false) }}
                    >
                      {L('取消', 'Cancel')}
                    </button>
                  </div>
                </div>
              )}

              {/* Contextual Batch Action Bar for Recycle Bin */}
              {subTab === 'trash' && checkedTrashIds.length > 0 && (
                <div className="bit-batch-bar">
                  <div className="bit-batch-bar-left">
                    <span className="bit-batch-count-badge">{L(`已选 ${checkedTrashIds.length} 项`, `${checkedTrashIds.length} selected`)}</span>
                    <button
                      type="button"
                      className={`bit-btn-primary bit-btn-sm ${isBusy('trash-batch-restore') ? 'is-loading' : ''}`}
                      disabled={isBusy('trash-batch-restore')}
                      onClick={() =>
                        withBusy('trash-batch-restore', L(`正在批量恢复 ${checkedTrashIds.length} 个窗口...`, `Restoring ${checkedTrashIds.length} profiles...`), async () => {
                          const n = await window.jiePower.restoreTrashEnvironments(checkedTrashIds)
                          setCheckedTrashIds([])
                          await refresh()
                          notify(L(`已从回收站恢复 ${n} 个窗口`, `Restored ${n} profile(s) from Recycle Bin`), 'ok')
                        })
                      }
                    >
                      {isBusy('trash-batch-restore') ? <span className="bit-spinner" /> : <RotateCcw size={12} />}
                      {L('批量恢复', 'Restore')}
                    </button>
                    <button
                      type="button"
                      className={`bit-btn-outline bit-btn-sm danger ${isBusy('trash-batch-purge') ? 'is-loading' : ''}`}
                      disabled={isBusy('trash-batch-purge')}
                      onClick={() => {
                        const targetIds = [...checkedTrashIds]
                        setConfirmState({
                          title: L(`彻底删除选中的 ${targetIds.length} 个窗口`, `Permanently Delete ${targetIds.length} Profiles`),
                          message: L(
                            `确定彻底删除选中的 ${targetIds.length} 个回收站窗口及其本地 Profile 磁盘数据吗？此操作不可恢复。`,
                            `Permanently delete ${targetIds.length} binned profiles and their disk folders? This cannot be undone.`
                          ),
                          confirmText: L(`彻底删除 (${targetIds.length})`, `Delete Permanently (${targetIds.length})`),
                          danger: true,
                          onConfirm: async () => {
                            await withBusy('trash-batch-purge', L(`正在彻底删除 ${targetIds.length} 个窗口...`, `Purging ${targetIds.length} profiles...`), async () => {
                              const n = await window.jiePower.purgeTrashEnvironments(targetIds)
                              setCheckedTrashIds([])
                              await refresh()
                              notify(L(`已彻底删除 ${n} 个回收站窗口`, `Permanently deleted ${n} profile(s)`), 'ok')
                            })
                          }
                        })
                      }}
                    >
                      {isBusy('trash-batch-purge') ? <span className="bit-spinner" /> : <Trash2 size={12} />}
                      {L('彻底删除', 'Delete Forever')}
                    </button>
                  </div>
                  <div className="bit-batch-bar-right">
                    <button type="button" className="bit-link-btn" style={{ color: '#64748b' }} onClick={() => setCheckedTrashIds([])}>{L('取消', 'Cancel')}</button>
                  </div>
                </div>
              )}

              <div
                className="bit-table-scroll"
                onScroll={() => {
                  if (openMenuId) {
                    setOpenMenuId('')
                    setOpenMenuPos(null)
                  }
                }}
              >
                <div className={`bit-table-head ${subTab === 'trash' ? 'bit-table-trash' : ''}`}>
                  <span className="bit-cell-center">
                    {subTab === 'trash' ? (
                      <input
                        type="checkbox"
                        disabled={pagedTrashEnvs.length === 0}
                        checked={pagedTrashEnvs.length > 0 && pagedTrashEnvs.every((e) => checkedTrashIds.includes(e.id))}
                        onChange={() => {
                          const pageIds = pagedTrashEnvs.map((e) => e.id)
                          if (pageIds.every((id) => checkedTrashIds.includes(id))) {
                            setCheckedTrashIds((prev) => prev.filter((id) => !pageIds.includes(id)))
                          } else {
                            setCheckedTrashIds((prev) => Array.from(new Set([...prev, ...pageIds])))
                          }
                        }}
                      />
                    ) : (
                      <input
                        type="checkbox"
                        checked={pagedEnvironments.length > 0 && pagedEnvironments.every((e) => checkedIds.includes(e.id))}
                        onChange={toggleCheckPage}
                      />
                    )}
                  </span>
                  <span>{L('序号', '#')}</span>
                  <span>{L('分组', 'Group')}</span>
                  <span>{L('窗口名称', 'Profile Name')}</span>
                  <span>{L('代理 IP', 'Proxy IP')}</span>
                  <span>{L('备注', 'Notes')}</span>
                  <span>{L('配置', 'Spec')}</span>
                  <span>{L('打开', 'Action')}</span>
                  <span className="bit-col-time">{L('最近打开', 'Last Open')}</span>
                </div>

                {subTab === 'trash' ? (
                  trashEnvs.length === 0 ? (
                    <div className="bit-empty-state">
                      <div className="bit-empty-icon"><Trash2 size={26} /></div>
                      <h3>{L('回收站为空', 'Recycle Bin is empty')}</h3>
                      <p>{L('删除的浏览器窗口会先暂存在这里并完整保留 Cookie 与登录态，随时可以一键恢复。', 'Deleted profiles are kept here with cookies intact for one-click restore.')}</p>
                    </div>
                  ) : (
                    pagedTrashEnvs.map((env, idx) => {
                      const trashSeq = (safeTrashPage - 1) * trashPageSize + idx + 1
                      const trashChecked = checkedTrashIds.includes(env.id)
                      return (
                      <div key={env.id} className={`bit-table-row bit-table-trash ${trashChecked ? 'checked' : ''}`}>
                        <span className="bit-cell-center">
                          <input
                            type="checkbox"
                            checked={trashChecked}
                            onChange={() =>
                              setCheckedTrashIds((prev) =>
                                prev.includes(env.id) ? prev.filter((x) => x !== env.id) : [...prev, env.id]
                              )
                            }
                          />
                        </span>
                        <span style={{ color: 'var(--muted)' }}>{trashSeq}</span>
                        <span><span className="bit-group-tag">{env.group || L('默认分组', 'Default')}</span></span>
                        <span className="bit-ellipsis">
                          <span className="bit-env-name">{env.name}</span>
                          <span className="bit-subtext">{L(`删除于 ${formatShortTime(env.deletedAt)}`, `Deleted ${formatShortTime(env.deletedAt)}`)}</span>
                        </span>
                        <span className="bit-ellipsis">{env.proxy?.enabled ? `${env.proxy.host}:${env.proxy.port}` : L('本地直连', 'Direct')}</span>
                        <span className="bit-ellipsis" style={{ color: 'var(--muted)' }}>{env.notes || '-'}</span>
                        <span className="bit-subtext">{env.fingerprint?.os === 'macos' ? 'macOS' : 'Win'}</span>
                        <span className="bit-row-ops">
                          <button
                            className="bit-btn-primary bit-btn-sm"
                            onClick={() =>
                              withBusy(`restore:${env.id}`, L(`正在恢复「${env.name}」...`, `Restoring "${env.name}"...`), async () => {
                                await window.jiePower.restoreTrashEnvironments([env.id])
                                setCheckedTrashIds((prev) => prev.filter((x) => x !== env.id))
                                await refresh()
                                notify(L(`已恢复窗口：${env.name}`, `Restored profile: ${env.name}`), 'ok')
                              })
                            }
                          >
                            <RotateCcw size={12} /> {L('恢复', 'Restore')}
                          </button>
                          <button
                            className="bit-foot-icon danger"
                            title={L('彻底删除', 'Delete Permanently')}
                            aria-label={L('彻底删除', 'Delete Permanently')}
                            onClick={() => {
                              setConfirmState({
                                title: L('彻底删除窗口', 'Delete Permanently'),
                                message: L(
                                  `彻底删除「${env.name}」及其本地 Profile 磁盘数据？此操作不可恢复。`,
                                  `Permanently delete "${env.name}" and its disk folder? This cannot be undone.`
                                ),
                                confirmText: L('彻底删除', 'Delete Forever'),
                                danger: true,
                                onConfirm: async () => {
                                  await withBusy(`purge:${env.id}`, L('正在彻底删除...', 'Purging...'), async () => {
                                    await window.jiePower.purgeTrashEnvironments([env.id])
                                    setCheckedTrashIds((prev) => prev.filter((x) => x !== env.id))
                                    await refresh()
                                    notify(L(`已彻底删除：${env.name}`, `Permanently deleted: ${env.name}`), 'ok')
                                  })
                                }
                              })
                            }}
                          >
                            <Trash2 size={14} />
                          </button>
                        </span>
                        <span className="bit-col-time">{L('已删除', 'Deleted')}</span>
                      </div>
                      )
                    })
                  )
                ) : pagedEnvironments.length === 0 ? (
                  <div className="bit-empty-state">
                    <div className="bit-empty-icon">
                      <Monitor size={26} />
                    </div>
                    <h3>{L('暂无匹配的浏览器窗口', 'No matching browser profiles')}</h3>
                    <p>{L('创建一个拥有独立真实设备指纹、独立存储与代理隔离的浏览器环境，一键过检 BrowserScan / CreepJS。', 'Create an isolated profile with coherent hardware fingerprint, independent storage, and dedicated proxy.')}</p>
                    <button className="bit-btn-primary" onClick={() => startCreate()}>
                      <Plus size={15} />
                      {L('立即创建窗口', 'Create Profile')}
                    </button>
                  </div>
                ) : (
                  pagedEnvironments.map((env, idx) => {
                    const seqNum = filtered.length - ((safePage - 1) * pageSize + idx)
                    const runtime = runtimeByEnvironment.get(env.id)
                    const isChecked = checkedIds.includes(env.id)
                    const protoClass = env.proxy.enabled ? env.proxy.type : 'direct'
                    const protoChar = env.proxy.enabled ? (env.proxy.type === 'socks5' ? 'S' : 'H') : L('直', 'D')
                    const ipKeyForScore = env.proxy.enabled ? (env.proxyCheck?.ip || `${env.proxy.host}:${env.proxy.port}`).trim() : ''
                    const sharedForScore = ipKeyForScore ? (ipCollisionMap.get(ipKeyForScore) || 1) : 0
                    const stealth = computeStealthScore(env, antidetectKernels.length > 0, sharedForScore, uiLang)
                    const procRamMb = runtime ? systemMetrics?.processMemoryMb?.[String(runtime.pid)] : undefined

                    return (
                      <div key={env.id} className={`bit-table-row ${isChecked ? 'checked' : ''}`}>
                        <span className="bit-cell-center">
                          <input type="checkbox" checked={isChecked} onChange={() => toggleCheck(env.id)} />
                        </span>
                        <span style={{ color: '#6b7280' }}>{seqNum}</span>
                        <span className="bit-ellipsis" title={env.group}>
                          <span className="bit-group-tag">{env.group || L('未分组', 'Ungrouped')}</span>
                        </span>
                        <span className="bit-ellipsis">
                          <span style={{ display: 'flex', alignItems: 'center', gap: '5px', minWidth: 0 }}>
                            <span
                              className="bit-env-name bit-ellipsis"
                              style={{ cursor: 'pointer' }}
                              title={L(`${env.name}（双击快速编辑）`, `${env.name} (double-click to edit)`)}
                              onDoubleClick={() => editEnvironment(env, seqNum)}
                            >
                              {env.name}
                            </span>
                            <button
                              type="button"
                              className={`bit-score-pill ${stealth.tier}`}
                              title={
                                stealth.reasons.length
                                  ? L(`隐身就绪评分 ${stealth.score}/100（点击体检）：${stealth.reasons.join('；')}`, `Stealth readiness ${stealth.score}/100 (click to inspect): ${stealth.reasons.join('; ')}`)
                                  : L(`隐身就绪评分 ${stealth.score}/100（点击查看体检详情）`, `Stealth readiness ${stealth.score}/100 (click to inspect)`)
                              }
                              onClick={() => preflight(env)}
                            >
                              {L(`${stealth.score}分`, `${stealth.score}`)}
                            </button>
                            {env.twoFaSecret && (
                              <button
                                type="button"
                                className="bit-tag-mini"
                                style={{ cursor: 'pointer', background: '#f5f3ff', color: '#6d28d9', borderColor: '#ddd6fe' }}
                                title={L('一键复制当前 2FA 动态验证码', 'Copy current 2FA TOTP code')}
                                onClick={() => void copy2faCode(env)}
                              >
                                2FA
                              </button>
                            )}
                          </span>
                          <span
                            className="bit-subtext"
                            style={{ cursor: 'pointer', display: 'flex', alignItems: 'center', gap: '4px' }}
                            title={L('点击复制窗口 ID（用于 RPA / Open API 对接）', 'Click to copy Profile ID (for RPA / Open API)')}
                            onClick={() => {
                              navigator.clipboard?.writeText(env.id)
                              notify(L(`已复制窗口 ID：${env.id}`, `Copied Profile ID: ${env.id}`), 'ok')
                            }}
                          >
                            <span className="bit-ellipsis">
                              {runtime
                                ? `${L('运行中', 'Running')} · PID ${runtime.pid}${procRamMb ? ` · ${procRamMb} MB` : ''}`
                                : `ID ${env.id} · Seed ${env.fingerprint.seed ?? '-'}`}
                            </span>
                            {(env.tags || []).slice(0, 2).map((t) => (
                              <span key={t} className="bit-tag-mini">{t}</span>
                            ))}
                          </span>
                        </span>
                        <span className="bit-proxy-cell">
                          <span className={`bit-proto-badge ${protoClass}`}>{protoChar}</span>
                          <span className="bit-ellipsis">
                            {env.proxy.enabled ? (() => {
                              const ipKey = (env.proxyCheck?.ip || `${env.proxy.host}:${env.proxy.port}`).trim()
                              const sharedCount = ipCollisionMap.get(ipKey) || 0
                              const ipType = env.proxyCheck?.ipType
                              return (
                                <>
                                  <span style={{ display: 'flex', alignItems: 'center', gap: '4px', fontWeight: 500, minWidth: 0 }}>
                                    <span className="bit-ellipsis">{env.proxyCheck?.ip || `${env.proxy.host}:${env.proxy.port}`}</span>
                                    {sharedCount > 1 && (
                                      <span
                                        title={L(`同 IP 防撞预警：共有 ${sharedCount} 个窗口使用相同出口/代理，建议避免多号共用 IP`, `IP Collision Warning: ${sharedCount} profiles share this proxy/exit IP`)}
                                        style={{
                                          fontSize: '10px',
                                          fontWeight: 700,
                                          padding: '1px 5px',
                                          borderRadius: '4px',
                                          background: '#fef2f2',
                                          color: '#dc2626',
                                          border: '1px solid #fecaca',
                                          flexShrink: 0
                                        }}
                                      >
                                        {L(`共用×${sharedCount}`, `Shared×${sharedCount}`)}
                                      </span>
                                    )}
                                  </span>
                                  <span className="bit-subtext" style={{ display: 'flex', alignItems: 'center', gap: '4px' }}>
                                    <span className="bit-ellipsis">
                                      {env.proxyCheck?.country
                                        ? `${env.proxyCheck.country}${env.proxyCheck.countryCode ? ` (${env.proxyCheck.countryCode})` : ''}`
                                        : `${env.proxy.type.toUpperCase()} ${L('未查出口', 'Untested')}`}
                                    </span>
                                    {ipType === 'datacenter' && (
                                      <span
                                        title={L(`机房 ASN：${env.proxyCheck?.org || 'Datacenter'}（高风控站建议使用住宅/ISP代理）`, `Datacenter ASN: ${env.proxyCheck?.org || 'Datacenter'} (Residential IP recommended)`)}
                                        style={{ fontSize: '10px', color: '#b45309', background: '#fef3c7', padding: '0 4px', borderRadius: '3px', flexShrink: 0 }}
                                      >
                                        {L('机房', 'DC')}
                                      </span>
                                    )}
                                    {ipType === 'residential' && (
                                      <span
                                        title={L(`ISP / 住宅网络：${env.proxyCheck?.org || 'Residential'}`, `Residential / ISP: ${env.proxyCheck?.org || 'Residential'}`)}
                                        style={{ fontSize: '10px', color: '#047857', background: '#ecfdf5', padding: '0 4px', borderRadius: '3px', flexShrink: 0 }}
                                      >
                                        {L('住宅', 'ISP')}
                                      </span>
                                    )}
                                  </span>
                                </>
                              )
                            })() : (
                              <span style={{ color: '#9ca3af' }}>{L('本地直连', 'Direct')}</span>
                            )}
                          </span>
                        </span>
                        <span className="bit-ellipsis" style={{ color: 'var(--muted)' }} title={env.notes || ''}>
                          {env.notes || '-'}
                        </span>
                        <span className="bit-ellipsis">
                          <span style={{ fontWeight: 500, color: '#2563eb' }}>
                            {env.fingerprint.os === 'macos' ? 'macOS' : env.fingerprint.platformVersion === '10.0.0' ? 'Win10' : 'Win11'} · {env.fingerprint.engineType === 'firefox' ? 'Camoufox' : 'Chrome'}
                          </span>
                          <span className="bit-subtext">
                            {env.fingerprint.hardwareConcurrency || 8}{L('核', 'C')} / {env.fingerprint.viewport.width}×{env.fingerprint.viewport.height}
                          </span>
                        </span>
                        <span className="bit-row-ops">
                          {runtime ? (
                            <button
                              type="button"
                              className={`bit-open-btn running ${stoppingId === env.id ? 'is-loading' : ''}`}
                              disabled={stoppingId === env.id}
                              onClick={() => closeRunning(env)}
                            >
                              {stoppingId === env.id && <span className="bit-spinner" />}
                              {stoppingId === env.id ? L('关闭中', 'Closing') : L('关闭', 'Close')}
                            </button>
                          ) : (
                            <button
                              type="button"
                              className={`bit-open-btn ${launchingId === env.id ? 'is-loading' : ''}`}
                              disabled={launchingId === env.id}
                              onClick={() => launch(env)}
                            >
                              {launchingId === env.id ? <span className="bit-spinner" /> : <Play size={12} />}
                              {launchingId === env.id ? L('启动中', 'Opening') : L('打开', 'Open')}
                            </button>
                          )}
                          <div className="bit-more-wrap" onClick={(e) => e.stopPropagation()}>
                            <button
                              type="button"
                              className="bit-more-btn"
                              title={L('更多操作', 'More actions')}
                              onClick={(e) => {
                                if (openMenuId === env.id) {
                                  setOpenMenuId('')
                                  setOpenMenuPos(null)
                                  return
                                }
                                const rect = e.currentTarget.getBoundingClientRect()
                                const estHeight = env.twoFaSecret ? 295 : 262
                                const flip = window.innerHeight - rect.bottom < estHeight && rect.top > estHeight
                                const left = Math.max(8, Math.min(window.innerWidth - 180, rect.right - 168))
                                const top = flip ? Math.max(8, rect.top - 4) : Math.min(window.innerHeight - 16, rect.bottom + 4)
                                setOpenMenuId(env.id)
                                setOpenMenuPos({ top, left, flipUp: flip })
                              }}
                            >
                              <MoreVertical size={15} />
                            </button>
                            {openMenuId === env.id && openMenuPos && (
                              <div
                                className="bit-dropdown fixed-menu"
                                style={{
                                  left: `${openMenuPos.left}px`,
                                  top: openMenuPos.flipUp ? undefined : `${openMenuPos.top}px`,
                                  bottom: openMenuPos.flipUp ? `${window.innerHeight - openMenuPos.top}px` : undefined
                                }}
                              >
                                <button onClick={() => { setOpenMenuId(''); setOpenMenuPos(null); editEnvironment(env, seqNum) }}>
                                  <Settings size={13} /> {L('编辑窗口', 'Edit Profile')}
                                </button>
                                {env.twoFaSecret && (
                                  <button onClick={() => { setOpenMenuId(''); setOpenMenuPos(null); void copy2faCode(env) }}>
                                    <KeyRound size={13} /> {L('复制 2FA 验证码', 'Copy 2FA Code')}
                                  </button>
                                )}
                                <button onClick={() => { setOpenMenuId(''); setOpenMenuPos(null); checkIp(env) }}>
                                  <Globe2 size={13} /> {checkingIpId === env.id ? L('查询中...', 'Checking...') : L('检测代理 IP', 'Check Proxy IP')}
                                </button>
                                <button onClick={() => { setOpenMenuId(''); setOpenMenuPos(null); preflight(env) }}>
                                  <ShieldCheck size={13} /> {L('启动前体检', 'Preflight Check')}
                                </button>
                                <button
                                  onClick={() => {
                                    setOpenMenuId('')
                                    setOpenMenuPos(null)
                                    void withBusy(`warmup:${env.id}`, L(`正在为 [${env.name}] 启动 Cookie Robot 养号预热...`, `Starting Cookie Robot warmup for "${env.name}"...`), async () => {
                                      await window.jiePower.warmupEnvironment(env.id)
                                      const nextRuntime = await window.jiePower.listRuntimeStatuses().catch(() => runtimeStatuses)
                                      setRuntimeStatuses(nextRuntime)
                                      notify(L(`已启动 [${env.name}] 养号预热（自动打开目标语区常用站点沉淀自然 Cookie）`, `Cookie Robot started for "${env.name}"`), 'ok')
                                    })
                                  }}
                                >
                                  <Cookie size={13} /> {L('养号预热 (Cookie Robot)', 'Cookie Robot Warmup')}
                                </button>
                                <button onClick={() => { setOpenMenuId(''); setOpenMenuPos(null); clearCache(env) }}>
                                  <Eraser size={13} /> {L('清理缓存', 'Clear Cache')}
                                </button>
                                <button onClick={() => { setOpenMenuId(''); setOpenMenuPos(null); duplicate(env) }}>
                                  <Copy size={13} /> {L('复制窗口', 'Duplicate')}
                                </button>
                                <button className="danger" onClick={() => { setOpenMenuId(''); setOpenMenuPos(null); remove(env) }}>
                                  <Trash2 size={13} /> {L('删除窗口', 'Delete')}
                                </button>
                              </div>
                            )}
                          </div>
                        </span>
                        <span className="bit-col-time">{formatShortTime(env.lastOpenedAt)}</span>
                      </div>
                    )
                  })
                )}
              </div>

              {/* Bottom Summary & Pagination */}
              <footer className="bit-footer-bar">
                <div className="bit-batch-left">
                  <span style={{ fontSize: '12px', color: 'var(--subtle)' }}>
                    {subTab === 'trash'
                      ? L('勾选项目可批量恢复或彻底删除', 'Select profiles to batch restore or permanently purge')
                      : L('双击窗口名称快速编辑 · Ctrl+K 唤起快捷面板', 'Double-click name to edit · Press Ctrl+K for command palette')}
                  </span>
                </div>

                <div className="bit-pagination">
                  {subTab === 'trash' ? (
                    <>
                      <span>{L(`回收站共 ${trashEnvs.length} 条（上限 100 条）`, `${trashEnvs.length} in Bin (max 100)`)}</span>
                      <select
                        value={trashPageSize}
                        onChange={(e) => {
                          setTrashPageSize(Number(e.target.value))
                          setTrashPage(1)
                        }}
                      >
                        <option value={20}>{L('20条/页', '20 / page')}</option>
                        <option value={50}>{L('50条/页', '50 / page')}</option>
                        <option value={100}>{L('100条/页', '100 / page')}</option>
                      </select>
                      <button className="bit-page-btn" disabled={safeTrashPage <= 1} onClick={() => setTrashPage(safeTrashPage - 1)}>
                        <ChevronLeft size={14} />
                      </button>
                      <span style={{ minWidth: '48px', textAlign: 'center', fontWeight: 600, color: '#2563eb' }}>
                        {safeTrashPage} / {trashTotalPages}
                      </span>
                      <button className="bit-page-btn" disabled={safeTrashPage >= trashTotalPages} onClick={() => setTrashPage(safeTrashPage + 1)}>
                        <ChevronRight size={14} />
                      </button>
                    </>
                  ) : (
                    <>
                      <span>{L(`共 ${filtered.length} 条`, `${filtered.length} total`)}</span>
                      <select
                        value={pageSize}
                        onChange={(e) => {
                          setPageSize(Number(e.target.value))
                          setPage(1)
                        }}
                      >
                        <option value={20}>{L('20条/页', '20 / page')}</option>
                        <option value={50}>{L('50条/页', '50 / page')}</option>
                        <option value={100}>{L('100条/页', '100 / page')}</option>
                      </select>
                      <button className="bit-page-btn" disabled={safePage <= 1} onClick={() => setPage(safePage - 1)}>
                        <ChevronLeft size={14} />
                      </button>
                      <span style={{ minWidth: '48px', textAlign: 'center', fontWeight: 600, color: '#2563eb' }}>
                        {safePage} / {totalPages}
                      </span>
                      <button className="bit-page-btn" disabled={safePage >= totalPages} onClick={() => setPage(safePage + 1)}>
                        <ChevronRight size={14} />
                      </button>
                    </>
                  )}
                </div>
              </footer>
            </>
          )}

          {activeNav === 'proxies' && (() => {
            const boundCounts = new Map<string, number>()
            for (const env of environments) {
              if (!env.proxy.enabled || !env.proxy.host) continue
              const k = `${env.proxy.host.trim().toLowerCase()}:${Number(env.proxy.port)}`
              boundCounts.set(k, (boundCounts.get(k) || 0) + 1)
            }
            const filteredProxies = proxyPool.filter((p) => {
              if (proxyProtoFilter && p.type !== proxyProtoFilter) return false
              const bCount = boundCounts.get(`${p.host.trim().toLowerCase()}:${Number(p.port)}`) || 0
              if (proxyStatusFilter === 'ok' && p.status !== 'ok') return false
              if (proxyStatusFilter === 'error' && p.status !== 'error') return false
              if (proxyStatusFilter === 'untested' && (p.status === 'ok' || p.status === 'error')) return false
              if (proxyStatusFilter === 'unused' && bCount > 0) return false
              const kw = proxyQuery.trim().toLowerCase()
              if (!kw) return true
              return [p.host, String(p.port), p.username, p.exitIp, p.country, p.city, p.timezone, p.org || '']
                .join(' ')
                .toLowerCase()
                .includes(kw)
            })
            const proxyTotalPages = Math.max(1, Math.ceil(filteredProxies.length / proxyPageSize))
            const safeProxyPage = Math.min(proxyPage, proxyTotalPages)
            const pagedProxies = filteredProxies.slice((safeProxyPage - 1) * proxyPageSize, safeProxyPage * proxyPageSize)
            const allVisibleChecked = pagedProxies.length > 0 && pagedProxies.every((p) => checkedProxyIds.includes(p.id))
            return (
              <>
                <div className="bit-toolbar">
                  <div className="bit-toolbar-left">
                    <button className="bit-btn-primary" onClick={() => setProxyImportOpen(true)}>
                      <Plus size={15} /> {L('批量导入代理', 'Import Proxies')}
                    </button>
                    <button
                      className={`bit-btn-outline ${checkingAllProxies ? 'is-loading' : ''}`}
                      disabled={!proxyPool.length || checkingAllProxies}
                      onClick={() => handleCheckAllProxies(false)}
                    >
                      {checkingAllProxies ? <span className="bit-spinner" /> : <RefreshCw size={13} />} {checkingAllProxies ? L('批量检测中...', 'Testing...') : L('一键检测全部', 'Test All')}
                    </button>
                    <button
                      className="bit-btn-outline"
                      disabled={!proxyPool.length || checkingAllProxies}
                      onClick={() => handleCheckAllProxies(true)}
                      title={L('重测所有未检测或检测失败的代理', 'Retest untested or failed proxies')}
                    >
                      {L('仅测未通', 'Test Failed/New')}
                    </button>
                    <button
                      className="bit-btn-outline"
                      disabled={!proxyPool.length}
                      onClick={() => handleExportProxies()}
                      title={L('以标准 URI 格式复制全部代理到剪贴板', 'Copy all proxies as standard URIs')}
                    >
                      <Copy size={13} /> {L('导出全部', 'Export All')}
                    </button>
                    <button
                      className={`bit-btn-outline danger ${isBusy('proxy-clean-failed') ? 'is-loading' : ''}`}
                      disabled={!proxyPool.some((p) => p.status === 'error') || isBusy('proxy-clean-failed')}
                      onClick={() =>
                        setConfirmState({
                          title: L('清理全部检测失败代理', 'Remove Failed Proxies'),
                          message: L(
                            `确定移除代理池中全部 ${proxyPool.filter((p) => p.status === 'error').length} 条检测失败的代理吗？`,
                            `Remove all ${proxyPool.filter((p) => p.status === 'error').length} failed proxies from the pool?`
                          ),
                          confirmText: L('确认清理', 'Remove'),
                          danger: true,
                          onConfirm: async () => {
                            await withBusy('proxy-clean-failed', L('正在清理检测失败的代理...', 'Cleaning failed proxies...'), async () => {
                              const next = await window.jiePower.deleteFailedPoolProxies()
                              setProxyPool(next)
                              setCheckedProxyIds([])
                              notify(L('已一键清理全部失效代理', 'Removed all failed proxies'), 'ok')
                            })
                          }
                        })
                      }
                      title={L('一键移除所有状态为检测失败的代理', 'Remove all proxies marked as Failed')}
                    >
                      {isBusy('proxy-clean-failed') ? <span className="bit-spinner" /> : <Trash2 size={13} />} {L('清理失效', 'Clean Failed')}
                    </button>
                  </div>
                  <div className="bit-toolbar-right">
                    <div className="bit-combo-search">
                      <select
                        className="bit-combo-select"
                        value={proxyProtoFilter}
                        onChange={(e) => { setProxyProtoFilter(e.target.value); setProxyPage(1) }}
                      >
                        <option value="">{L('全部协议', 'All Protocols')}</option>
                        <option value="socks5">SOCKS5</option>
                        <option value="http">HTTP</option>
                        <option value="https">HTTPS</option>
                      </select>
                      <span className="bit-combo-divider" />
                      <select
                        className="bit-combo-select"
                        value={proxyStatusFilter}
                        onChange={(e) => { setProxyStatusFilter(e.target.value as '' | 'ok' | 'error' | 'untested' | 'unused'); setProxyPage(1) }}
                      >
                        <option value="">{L('全部状态', 'All Status')}</option>
                        <option value="ok">{L('连通正常', 'Healthy')}</option>
                        <option value="error">{L('检测失败', 'Failed')}</option>
                        <option value="untested">{L('未检测', 'Untested')}</option>
                        <option value="unused">{L('未被绑定', 'Unbound')}</option>
                      </select>
                      <span className="bit-combo-divider" />
                      <div className="bit-combo-input-wrap">
                        <input
                          value={proxyQuery}
                          onChange={(e) => { setProxyQuery(e.target.value); setProxyPage(1) }}
                          placeholder={L('搜索主机、出口 IP、国家', 'Search host, exit IP, country')}
                        />
                        {proxyQuery ? (
                          <button type="button" aria-label={L('清空搜索', 'Clear search')} style={{ border: 0, background: 'transparent', padding: 0, display: 'inline-flex', alignItems: 'center', color: '#64748b' }} onClick={() => { setProxyQuery(''); setProxyPage(1) }}>
                            <X size={13} />
                          </button>
                        ) : (
                          <Search size={14} style={{ flexShrink: 0 }} />
                        )}
                      </div>
                    </div>
                  </div>
                </div>

                <div className={`bit-info-banner ${settings?.defaultProxyEntryEnabled ? 'ok' : ''}`}>
                  <span>
                    {settings?.defaultProxyEntryEnabled
                      ? L(
                          `全局前置中转已开启：当前所有代理检测与窗口流量均经 ${(settings.defaultProxyEntryType || 'http').toUpperCase()}://${settings.defaultProxyEntryHost}:${settings.defaultProxyEntryPort} 中转`,
                          `Global Entry Relay ON: all proxy checks & profile traffic chain via ${(settings.defaultProxyEntryType || 'http').toUpperCase()}://${settings.defaultProxyEntryHost}:${settings.defaultProxyEntryPort}`
                        )
                      : L(
                          '当前为直连目标代理模式（如国内直连海外住宅代理超时，可前往「系统设置」开启全局前置中转入口）',
                          'Direct-to-proxy mode (enable Entry Relay Proxy in Settings if your network needs an upstream relay)'
                        )}
                  </span>
                  <button type="button" className="bit-link-btn" onClick={() => setActiveNav('settings')}>
                    {L('前往配置中转 →', 'Configure Relay →')}
                  </button>
                </div>

                {checkedProxyIds.length > 0 && (
                  <div className="bit-batch-bar">
                    <div className="bit-batch-bar-left">
                      <span className="bit-batch-count-badge">{L(`已选 ${checkedProxyIds.length} 条`, `${checkedProxyIds.length} selected`)}</span>
                      <button
                        type="button"
                        className={`bit-btn-primary bit-btn-sm ${checkingAllProxies ? 'is-loading' : ''}`}
                        disabled={checkingAllProxies}
                        onClick={() => handleCheckAllProxies(false, checkedProxyIds)}
                      >
                        <RefreshCw size={12} /> {L('批量检测', 'Test Selected')}
                      </button>
                      <button
                        type="button"
                        className="bit-btn-outline bit-btn-sm"
                        onClick={() => handleExportProxies(checkedProxyIds)}
                      >
                        <Copy size={12} /> {L('复制选中', 'Copy Selected')}
                      </button>
                    </div>
                    <div className="bit-batch-bar-right">
                      <button
                        type="button"
                        className={`bit-btn-outline bit-btn-sm danger ${isBusy('proxy-batch-del') ? 'is-loading' : ''}`}
                        disabled={isBusy('proxy-batch-del')}
                        onClick={handleBatchDeletePoolProxies}
                      >
                        <Trash2 size={12} /> {L('删除', 'Delete')}
                      </button>
                      <button type="button" className="bit-link-btn" style={{ color: '#64748b' }} onClick={() => setCheckedProxyIds([])}>{L('取消', 'Cancel')}</button>
                    </div>
                  </div>
                )}

                <div className="bit-table-scroll">
                  <div className="bit-table-head bit-table-proxy">
                    <span className="bit-cell-center">
                      <input
                        type="checkbox"
                        checked={allVisibleChecked}
                        onChange={() => {
                          if (allVisibleChecked) {
                            setCheckedProxyIds((prev) => prev.filter((id) => !pagedProxies.some((p) => p.id === id)))
                          } else {
                            setCheckedProxyIds((prev) => Array.from(new Set([...prev, ...pagedProxies.map((p) => p.id)])))
                          }
                        }}
                      />
                    </span>
                    <span>{L('协议', 'Proto')}</span>
                    <span>{L('代理网关', 'Gateway')}</span>
                    <span>{L('认证账号', 'Username')}</span>
                    <span>{L('出口 IP / 国家地区', 'Exit IP / Location')}</span>
                    <span>{L('时区 / 延迟', 'Timezone / Latency')}</span>
                    <span>{L('检测状态', 'Status')}</span>
                    <span style={{ textAlign: 'right' }}>{L('操作', 'Actions')}</span>
                  </div>
                  {filteredProxies.length === 0 ? (
                    <div className="bit-empty-state">
                      <div className="bit-empty-icon">
                        <Globe2 size={26} />
                      </div>
                      <h3>{proxyPool.length === 0 ? L('独立代理池暂无数据', 'Proxy Pool is empty') : L('没有符合筛选条件的代理', 'No matching proxies')}</h3>
                      <p>
                        {proxyPool.length === 0
                          ? L('批量导入你的 HTTP / HTTPS / SOCKS5 住宅或 ISP 代理，一键检测出口 IP、时区与延迟，并快速分配给多个浏览器窗口。', 'Batch import HTTP / HTTPS / SOCKS5 proxies, test exit IPs, timezones & latency, and assign 1-to-1 to profiles.')
                          : L('请调整上方的协议、状态筛选或搜索关键词。', 'Adjust your protocol/status filter or search keyword.')}
                      </p>
                      {proxyPool.length === 0 && (
                        <button className="bit-btn-primary" onClick={() => setProxyImportOpen(true)}>
                          <Plus size={15} /> {L('批量导入代理', 'Import Proxies')}
                        </button>
                      )}
                    </div>
                  ) : (
                    pagedProxies.map((p) => {
                      const isTesting = checkingPoolIds.includes(p.id)
                      const isProxyChecked = checkedProxyIds.includes(p.id)
                      const bCount = boundCounts.get(`${p.host.trim().toLowerCase()}:${Number(p.port)}`) || 0
                      const derivedStatus = isTesting
                        ? 'testing'
                        : p.status === 'error'
                          ? 'error'
                          : p.status === 'ok' || Boolean(p.exitIp)
                            ? 'ok'
                            : 'neutral'
                      const statusLabel = isTesting
                        ? L('检测中...', 'Testing...')
                        : derivedStatus === 'error'
                          ? L('检测失败', 'Failed')
                          : derivedStatus === 'ok'
                            ? L('连通正常', 'Healthy')
                            : L('未检测', 'Untested')
                      const statusTitle =
                        derivedStatus === 'error'
                          ? translateBackendText(p.lastError || L('代理检测失败', 'Proxy test failed'), uiLang)
                          : p.checkedAt
                            ? L(`最近检测：${formatShortTime(p.checkedAt)}`, `Last checked: ${formatShortTime(p.checkedAt)}`)
                            : L('尚未检测', 'Not yet tested')

                      return (
                        <div key={p.id} className={`bit-table-row bit-table-proxy ${isProxyChecked ? 'checked' : ''}`}>
                          <span className="bit-cell-center">
                            <input
                              type="checkbox"
                              checked={isProxyChecked}
                              onChange={() =>
                                setCheckedProxyIds((prev) =>
                                  prev.includes(p.id) ? prev.filter((x) => x !== p.id) : [...prev, p.id]
                                )
                              }
                            />
                          </span>
                          <span>
                            <span className={`bit-proto-badge ${p.type}`}>{p.type === 'socks5' ? 'S' : 'H'}</span>
                          </span>
                          <span className="bit-ellipsis">
                            <strong style={{ color: '#0f172a' }}>{p.host}:{p.port}</strong>
                            <span className="bit-subtext">
                              {p.type.toUpperCase()} · {L(`已绑 ${bCount} 窗口`, `${bCount} bound`)}
                            </span>
                          </span>
                          <span className="bit-ellipsis" style={{ color: 'var(--muted)' }}>
                            {p.username || L('免密', 'None')}
                          </span>
                          <span className="bit-ellipsis">
                            <span style={{ display: 'flex', alignItems: 'center', gap: '4px' }}>
                              <strong className="bit-ellipsis" style={{ color: p.exitIp ? '#0f172a' : '#94a3b8' }}>{p.exitIp || L('未检测', 'Untested')}</strong>
                              {p.ipType === 'residential' && (
                                <span title={p.org || 'Residential/ISP'} style={{ fontSize: '10px', color: '#047857', background: '#ecfdf5', padding: '0 4px', borderRadius: '3px', flexShrink: 0 }}>{L('住宅', 'ISP')}</span>
                              )}
                              {p.ipType === 'datacenter' && (
                                <span title={p.org || 'Datacenter'} style={{ fontSize: '10px', color: '#b45309', background: '#fef3c7', padding: '0 4px', borderRadius: '3px', flexShrink: 0 }}>{L('机房', 'DC')}</span>
                              )}
                            </span>
                            <span className="bit-subtext">{[p.country, p.city].filter(Boolean).join(' ') || L('点击右侧测出口', 'Click Test to probe')}</span>
                          </span>
                          <span className="bit-ellipsis">
                            <span>{p.timezone || '-'}</span>
                            {p.latencyMs != null && <span className="bit-subtext" style={{ color: '#059669' }}>{p.latencyMs} ms</span>}
                          </span>
                          <span className="bit-ellipsis">
                            <span className={`status-pill ${derivedStatus}`} title={statusTitle}>
                              {statusLabel}
                            </span>
                            {derivedStatus === 'error' && p.lastError && (
                              <span className="bit-subtext" style={{ color: '#dc2626' }} title={statusTitle}>
                                {statusTitle.slice(0, 22)}
                              </span>
                            )}
                          </span>
                          <span className="bit-row-ops" style={{ justifyContent: 'flex-end' }}>
                            <button
                              className="bit-btn-outline"
                              style={{ height: '28px', padding: '0 7px' }}
                              title={L('使用此代理快速创建新窗口', 'Create a new profile with this proxy')}
                              onClick={() => startCreate(p)}
                            >
                              {L('+ 建窗口', '+ Profile')}
                            </button>
                            <button
                              className="bit-btn-outline"
                              style={{ height: '28px', padding: '0 7px' }}
                              title={L('编辑代理地址或账密', 'Edit proxy gateway or credentials')}
                              onClick={() => setEditingProxy({ ...p })}
                            >
                              {L('编辑', 'Edit')}
                            </button>
                            <button className={`bit-btn-outline ${isTesting ? 'is-loading' : ''}`} style={{ height: '28px', padding: '0 8px' }} disabled={isTesting} onClick={() => handleCheckPoolProxy(p.id)}>
                              {isTesting && <span className="bit-spinner" />}
                              {isTesting ? L('检测中', 'Testing') : L('测出口', 'Test')}
                            </button>
                            <button className={`bit-foot-icon danger ${isBusy(`proxy-del:${p.id}`) ? 'is-loading' : ''}`} disabled={isBusy(`proxy-del:${p.id}`)} title={L('删除代理', 'Delete proxy')} onClick={() => handleDeletePoolProxy(p)}>
                              {isBusy(`proxy-del:${p.id}`) ? <span className="bit-spinner" /> : <Trash2 size={14} />}
                            </button>
                          </span>
                        </div>
                      )
                    })
                  )}
                </div>
                <footer className="bit-footer-bar">
                  <div className="bit-batch-left">
                    <span style={{ fontSize: '12px', color: 'var(--subtle)' }}>
                      {L(
                        `共 ${proxyPool.length} 条代理（连通 ${proxyPool.filter((p) => p.status === 'ok').length} · 异常 ${proxyPool.filter((p) => p.status === 'error').length}）`,
                        `${proxyPool.length} proxies (${proxyPool.filter((p) => p.status === 'ok').length} healthy · ${proxyPool.filter((p) => p.status === 'error').length} failed)`
                      )}
                    </span>
                  </div>
                  <div className="bit-pagination">
                    <span>{L(`筛选结果 ${filteredProxies.length} 条`, `${filteredProxies.length} shown`)}</span>
                    <select
                      value={proxyPageSize}
                      onChange={(e) => {
                        setProxyPageSize(Number(e.target.value))
                        setProxyPage(1)
                      }}
                    >
                      <option value={20}>{L('20条/页', '20 / page')}</option>
                      <option value={50}>{L('50条/页', '50 / page')}</option>
                      <option value={100}>{L('100条/页', '100 / page')}</option>
                    </select>
                    <button className="bit-page-btn" disabled={safeProxyPage <= 1} onClick={() => setProxyPage(safeProxyPage - 1)}>
                      <ChevronLeft size={14} />
                    </button>
                    <span style={{ minWidth: '48px', textAlign: 'center', fontWeight: 600, color: '#2563eb' }}>
                      {safeProxyPage} / {proxyTotalPages}
                    </span>
                    <button className="bit-page-btn" disabled={safeProxyPage >= proxyTotalPages} onClick={() => setProxyPage(safeProxyPage + 1)}>
                      <ChevronRight size={14} />
                    </button>
                  </div>
                </footer>
              </>
            )
          })()}

          {activeNav === 'kernels' && (() => {
            const installedJp = kernels.find((k) => k.kind === 'jiepower-chromium')
            const installedFp = kernels.find((k) => k.kind === 'fingerprint-chromium')
            const installedCamou = kernels.find((k) => k.kind === 'camoufox')
            return (
            <div className="bit-page-scroll">
              <div className="bit-section-heading">{L('反检测内核生态（C++ 原生级 · 零 JS 注入）', 'Antidetect Kernel Ecosystem (Native C++ · Zero JS Injection)')}</div>
              <div className="bit-engine-grid">
                <div className="bit-engine-card">
                  <div className="bit-engine-card-head">
                    <h3>JiePower-Chromium 148</h3>
                    <span className="status-pill ok">{installedJp ? L(`已置顶 · v${installedJp.version}`, `Pinned · v${installedJp.version}`) : L('旗舰自研 · 四大支柱', 'Flagship · 4 Pillars')}</span>
                  </div>
                  <p>
                    {L(
                      '自研 Chromium 148 C++20 隐身内核：零参数 argv、Edge-Aware 0 纯色失真 Canvas、原生 WebRTC Replace（含 SDP 改写）、原生 HTTP+WS 端口扫描防护。安装后自动置为最高优先级默认 Chromium 内核。',
                      'Self-owned Chromium 148 C++20 stealth kernel: zero-flag argv, Edge-Aware Canvas (0 flat-color distortion), native WebRTC Replace (with SDP rewrite), and native HTTP+WS port-scan shield.'
                    )}
                  </p>
                  <div className="bit-inline-row" style={{ justifyContent: 'space-between', marginTop: '4px', gap: '6px', flexWrap: 'wrap' }}>
                    <div className="bit-inline-row" style={{ gap: '6px' }}>
                      <button
                        className={`${installedJp ? 'bit-btn-outline' : 'bit-btn-primary'} ${installingKernelKind === 'jiepower-chromium' ? 'is-loading' : ''}`}
                        style={{ height: '30px', padding: '0 12px', fontSize: '12px' }}
                        disabled={Boolean(installingKernelKind) || isBusy('import-jp-kernel')}
                        onClick={() => handleInstallKernel('jiepower-chromium')}
                      >
                        {installingKernelKind === 'jiepower-chromium' ? <span className="bit-spinner" /> : <Download size={13} />}
                        {installingKernelKind === 'jiepower-chromium'
                          ? L('云端安装中...', 'Installing...')
                          : installedJp
                            ? L('检查云端更新', 'Check Updates')
                            : L('云端一键安装', '1-Click Install')}
                      </button>
                      <button
                        className={`bit-btn-outline ${isBusy('import-jp-kernel') ? 'is-loading' : ''}`}
                        style={{ height: '30px', padding: '0 10px', fontSize: '12px' }}
                        disabled={Boolean(installingKernelKind) || isBusy('import-jp-kernel')}
                        onClick={() =>
                          withBusy('import-jp-kernel', L('正在安全校验并解压导入 JiePower-Chromium 内核...', 'Verifying & extracting JiePower-Chromium ZIP...'), async () => {
                            const zipPath = await window.jiePower.pickKernelZipFile()
                            if (!zipPath) {
                              notify(L('已取消选择内核包', 'Canceled kernel ZIP import'), 'info')
                              return
                            }
                            const info = await window.jiePower.importJiepowerKernelZip(zipPath)
                            const next = await window.jiePower.listKernels()
                            setKernels(next)
                            notify(L(`已成功导入并置顶自研内核：${info.name}`, `Imported & pinned kernel: ${info.name}`), 'ok')
                          })
                        }
                      >
                        {isBusy('import-jp-kernel') ? <span className="bit-spinner" /> : <Upload size={13} />}
                        {isBusy('import-jp-kernel') ? L('导入中...', 'Importing...') : L('导入本地 ZIP', 'Import ZIP')}
                      </button>
                    </div>
                    <button
                      className="bit-link-btn"
                      onClick={() => window.jiePower.openExternal('https://github.com/FJXiongZY/jiePower/actions/workflows/build-jiepower-chromium.yml')}
                    >
                      {L('云端构建 ↗', 'Cloud Build ↗')}
                    </button>
                  </div>
                  {installingKernelKind === 'jiepower-chromium' && kernelProgress?.kind === 'jiepower-chromium' && (
                    <div style={{ marginTop: '6px' }}>
                      <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '11px', color: 'var(--primary)', marginBottom: '4px' }}>
                        <span>
                          {kernelProgress.stage === 'extracting'
                            ? kernelProgress.sha256Verified
                              ? L('SHA-256 校验通过，正在安全解压并置顶注册...', 'SHA-256 verified, safely extracting & registering...')
                              : L('下载完成，正在安全解压并注册...', 'Download complete, safely extracting & registering...')
                            : L(`下载中 ${(kernelProgress.downloadedBytes / 1048576).toFixed(1)} / ${(kernelProgress.totalBytes / 1048576).toFixed(1)} MB`, `Downloading ${(kernelProgress.downloadedBytes / 1048576).toFixed(1)} / ${(kernelProgress.totalBytes / 1048576).toFixed(1)} MB`)}
                        </span>
                        <strong>{kernelProgress.percent}%</strong>
                      </div>
                      <div className="bit-progress-track">
                        <div className="bit-progress-fill" style={{ width: `${kernelProgress.percent}%`, background: 'var(--primary)' }} />
                      </div>
                    </div>
                  )}
                </div>
                <div className="bit-engine-card">
                  <div className="bit-engine-card-head">
                    <h3>fingerprint-chromium</h3>
                    <span className="status-pill ok">{installedFp ? L(`已安装 v${installedFp.version}`, `Installed v${installedFp.version}`) : L('开箱即用 · ~185MB', 'Ready · ~185MB')}</span>
                  </div>
                  <p>
                    {L(
                      '基于 Ungoogled Chromium 的开源 C++ 确定性种子内核（Fingerprint Chromium 148），点击下方一键自动经前置代理下载、解压并注册。',
                      'Open-source deterministic-seed C++ kernel based on Ungoogled Chromium 148. Auto-downloads, extracts, and registers in one click.'
                    )}
                  </p>
                  <div className="bit-inline-row" style={{ justifyContent: 'space-between', marginTop: '4px' }}>
                    <button
                      className={`${installedFp ? 'bit-btn-outline' : 'bit-btn-primary'} ${installingKernelKind === 'fingerprint-chromium' ? 'is-loading' : ''}`}
                      style={{ height: '30px', padding: '0 12px', fontSize: '12px' }}
                      disabled={Boolean(installingKernelKind)}
                      onClick={() => handleInstallKernel('fingerprint-chromium')}
                    >
                      {installingKernelKind === 'fingerprint-chromium' ? <span className="bit-spinner" /> : <Download size={13} />}
                      {installingKernelKind === 'fingerprint-chromium'
                        ? L('下载安装中...', 'Installing...')
                        : installedFp
                          ? L('重新安装 / 更新', 'Reinstall / Update')
                          : L('一键下载安装', '1-Click Install')}
                    </button>
                    <button className="bit-link-btn" onClick={() => window.jiePower.openExternal('https://github.com/adryfish/fingerprint-chromium/releases')}>
                      {L('手动下载 ↗', 'Manual Download ↗')}
                    </button>
                  </div>
                  {installingKernelKind === 'fingerprint-chromium' && kernelProgress?.kind === 'fingerprint-chromium' && (
                    <div style={{ marginTop: '6px' }}>
                      <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '11px', color: 'var(--primary)', marginBottom: '4px' }}>
                        <span>
                          {kernelProgress.stage === 'extracting'
                            ? L('正在解压并注册...', 'Extracting & registering...')
                            : L(`下载中 ${(kernelProgress.downloadedBytes / 1048576).toFixed(1)} / ${(kernelProgress.totalBytes / 1048576).toFixed(1)} MB`, `Downloading ${(kernelProgress.downloadedBytes / 1048576).toFixed(1)} / ${(kernelProgress.totalBytes / 1048576).toFixed(1)} MB`)}
                        </span>
                        <strong>{kernelProgress.percent}%</strong>
                      </div>
                      <div className="bit-progress-track">
                        <div className="bit-progress-fill" style={{ width: `${kernelProgress.percent}%`, background: 'var(--primary)' }} />
                      </div>
                    </div>
                  )}
                </div>
                <div className="bit-engine-card">
                  <div className="bit-engine-card-head">
                    <h3>Camoufox (Firefox)</h3>
                    <span className="status-pill ok">{installedCamou ? L(`已安装 v${installedCamou.version}`, `Installed v${installedCamou.version}`) : L('双内核补位 · ~1.2GB', 'Dual-Engine · ~1.2GB')}</span>
                  </div>
                  <p>
                    {L(
                      '开源界反检测天花板之一，Firefox C++ 深度魔改，原生支持 WebGL、字体、WebRTC、地理位置与语音包强一致隔离。',
                      'Top-tier open-source patched Firefox C++ engine with native WebGL, font, WebRTC, geolocation, and speech-voice isolation.'
                    )}
                  </p>
                  <div className="bit-inline-row" style={{ justifyContent: 'space-between', marginTop: '4px' }}>
                    <button
                      className={`bit-btn-outline ${installingKernelKind === 'camoufox' ? 'is-loading' : ''}`}
                      style={{ height: '30px', padding: '0 12px', fontSize: '12px' }}
                      disabled={Boolean(installingKernelKind)}
                      onClick={() => handleInstallKernel('camoufox')}
                    >
                      {installingKernelKind === 'camoufox' ? <span className="bit-spinner" /> : <Download size={13} />}
                      {installingKernelKind === 'camoufox'
                        ? L('下载安装中...', 'Installing...')
                        : installedCamou
                          ? L('重新安装 / 更新', 'Reinstall / Update')
                          : L('一键下载安装', '1-Click Install')}
                    </button>
                    <button className="bit-link-btn" onClick={() => window.jiePower.openExternal('https://github.com/daijro/camoufox/releases')}>
                      {L('手动下载 ↗', 'Manual Download ↗')}
                    </button>
                  </div>
                  {installingKernelKind === 'camoufox' && kernelProgress?.kind === 'camoufox' && (
                    <div style={{ marginTop: '6px' }}>
                      <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '11px', color: 'var(--primary)', marginBottom: '4px' }}>
                        <span>
                          {kernelProgress.stage === 'extracting'
                            ? L('正在解压并注册...', 'Extracting & registering...')
                            : L(`下载中 ${(kernelProgress.downloadedBytes / 1048576).toFixed(1)} / ${(kernelProgress.totalBytes / 1048576).toFixed(1)} MB`, `Downloading ${(kernelProgress.downloadedBytes / 1048576).toFixed(1)} / ${(kernelProgress.totalBytes / 1048576).toFixed(1)} MB`)}
                        </span>
                        <strong>{kernelProgress.percent}%</strong>
                      </div>
                      <div className="bit-progress-track">
                        <div className="bit-progress-fill" style={{ width: `${kernelProgress.percent}%`, background: 'var(--primary)' }} />
                      </div>
                    </div>
                  )}
                </div>
              </div>

              <div>
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '10px' }}>
                  <div className="bit-section-heading" style={{ marginBottom: 0 }}>{L(`已发现与已注册内核（${kernels.length}）`, `Discovered & Registered Kernels (${kernels.length})`)}</div>
                  <button
                    type="button"
                    className={`bit-btn-outline ${isBusy('kernels-rescan') ? 'is-loading' : ''}`}
                    style={{ height: '28px', fontSize: '12px' }}
                    disabled={isBusy('kernels-rescan')}
                    onClick={() =>
                      withBusy('kernels-rescan', L('正在重新扫描本机内核目录...', 'Rescanning local kernels...'), async () => {
                        const next = await window.jiePower.listKernels()
                        setKernels(next)
                        notify(L(`重新扫描完成：发现 ${next.length} 个可用内核（真反检测 ${next.filter((k) => k.isAntidetect).length} 个）`, `Rescan complete: ${next.length} kernel(s) found (${next.filter((k) => k.isAntidetect).length} native C++)`), 'ok')
                      })
                    }
                  >
                    <RefreshCw size={12} className={isBusy('kernels-rescan') ? 'bit-spin' : ''} /> {L('重新扫描本机内核', 'Rescan Local Kernels')}
                  </button>
                </div>
                <div style={{ display: 'grid', gap: '8px' }}>
                  {kernels.map((k) => (
                    <div key={k.id} className="kernel-card">
                      <div style={{ minWidth: 0 }}>
                        <div style={{ fontWeight: 650, fontSize: '13px', color: '#0f172a' }}>
                          {k.name} <span style={{ color: 'var(--muted)', fontWeight: 400 }}>· {k.kind} · v{k.version}</span>
                        </div>
                        <div style={{ fontSize: '11px', color: 'var(--subtle)', marginTop: '3px', wordBreak: 'break-all' }}>{k.executable}</div>
                      </div>
                      <div className="bit-inline-row">
                        <span className={`status-pill ${k.isAntidetect ? 'ok' : 'warn'}`}>
                          {k.isAntidetect ? L('C++ 真反检测', 'Native C++') : L('系统回退', 'System Fallback')}
                        </span>
                        <button
                          type="button"
                          className="bit-btn-outline"
                          style={{ height: '28px', fontSize: '12px' }}
                          title={L('在资源管理器中打开内核所在目录', 'Open kernel folder in Explorer')}
                          onClick={() => {
                            window.jiePower.openPathInExplorer(k.executable).catch((err) => {
                              notify(errMsg(err, '打开内核目录失败', 'Failed to open kernel folder'), 'error')
                            })
                          }}
                        >
                          <ExternalLink size={12} /> {L('打开目录', 'Open Folder')}
                        </button>
                        {k.source === 'registered' && (
                          <button
                            className={`bit-btn-outline danger ${isBusy(`kernel-remove:${k.id}`) ? 'is-loading' : ''}`}
                            style={{ height: '28px' }}
                            disabled={isBusy(`kernel-remove:${k.id}`)}
                            onClick={() => handleRemoveKernel(k)}
                          >
                            {isBusy(`kernel-remove:${k.id}`) && <span className="bit-spinner" />}
                            {isBusy(`kernel-remove:${k.id}`) ? L('移除中', 'Removing') : L('移除', 'Remove')}
                          </button>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              <div>
                <div className="bit-section-heading">{L('注册本地反检测内核', 'Register Local Kernel')}</div>
                <div className="bit-form-card">
                  <div className="bit-field">
                    <span className="bit-field-label">{L('内核类型', 'Kernel Engine')}</span>
                    <select value={kernelKind} onChange={(e) => setKernelKind(e.target.value as KernelKind)}>
                      <option value="jiepower-chromium">{L('JiePower-Chromium（自研全功能 C++ 补丁版）', 'JiePower-Chromium (Self-owned C++20 Stealth)')}</option>
                      <option value="fingerprint-chromium">{L('fingerprint-chromium（开源 C++ 种子版）', 'fingerprint-chromium (Open-Source Seed Kernel)')}</option>
                      <option value="camoufox">{L('Camoufox（Firefox C++ 顶级隐匿版）', 'Camoufox (Patched Firefox Engine)')}</option>
                    </select>
                  </div>
                  <div className="bit-field">
                    <span className="bit-field-label">{L('内核名称与版本号', 'Display Name & Version')}</span>
                    <div className="bit-inline-row">
                      <input value={kernelName} onChange={(e) => setKernelName(e.target.value)} placeholder={L('如 JiePower Chrome 148', 'e.g. JiePower Chrome 148')} />
                      <input style={{ width: '92px', flexShrink: 0 }} value={kernelVersion} onChange={(e) => setKernelVersion(e.target.value)} placeholder="148" />
                    </div>
                  </div>
                  <div className="bit-field full">
                    <span className="bit-field-label">{L('内核可执行文件（.exe）', 'Kernel Executable (.exe)')}</span>
                    <div className="bit-inline-row">
                      <input value={kernelPath} onChange={(e) => setKernelPath(e.target.value)} placeholder={L('选择 jiepower-chrome.exe / chrome.exe / camoufox.exe', 'Select jiepower-chrome.exe / chrome.exe / camoufox.exe')} />
                      <button className="bit-btn-outline" onClick={handlePickKernel}>{L('浏览文件', 'Browse')}</button>
                      <button
                        className={`bit-btn-primary ${isBusy('kernel-register') ? 'is-loading' : ''}`}
                        disabled={isBusy('kernel-register')}
                        onClick={handleRegisterKernel}
                      >
                        {isBusy('kernel-register') && <span className="bit-spinner" />}
                        {isBusy('kernel-register') ? L('注册中...', 'Registering...') : L('注册内核', 'Register Kernel')}
                      </button>
                    </div>
                  </div>
                </div>
              </div>
            </div>
            )
          })()}

          {activeNav === 'extensions' && (
            <div className="bit-page-scroll">
              <div>
                <div className="bit-section-heading">{L('扩展中心（Chrome 插件统一管理 · 支持文件夹与 .zip 压缩包）', 'Extension Center (Unpacked Folders & .zip Packages)')}</div>
                <div className="bit-form-card">
                  <div className="bit-field full">
                    <div className="bit-inline-row is-wrap">
                      <button
                        className={`bit-btn-primary ${isBusy('ext-add-dir') ? 'is-loading' : ''}`}
                        disabled={isBusy('ext-add-dir')}
                        onClick={() =>
                          withBusy('ext-add-dir', L('正在安装本地扩展目录...', 'Installing extension folder...'), async () => {
                            const picked = await window.jiePower.pickExtensionSource(true)
                            if (!picked) { setToast(null); return }
                            const item = await window.jiePower.installExtensionItem(picked)
                            await refresh()
                            notify(L(`已添加扩展：${item.name}`, `Added extension: ${item.name}`), 'ok')
                          })
                        }
                      >
                        {isBusy('ext-add-dir') ? <span className="bit-spinner" /> : <Plus size={14} />} {L('添加解压目录', 'Add Unpacked Folder')}
                      </button>
                      <button
                        className={`bit-btn-outline ${isBusy('ext-add-zip') ? 'is-loading' : ''}`}
                        disabled={isBusy('ext-add-zip')}
                        onClick={() =>
                          withBusy('ext-add-zip', L('正在解压并安装 .zip 扩展包...', 'Extracting & installing .zip extension...'), async () => {
                            const picked = await window.jiePower.pickExtensionSource(false)
                            if (!picked) { setToast(null); return }
                            const item = await window.jiePower.installExtensionItem(picked)
                            await refresh()
                            notify(L(`已解压并添加扩展：${item.name}`, `Installed extension: ${item.name}`), 'ok')
                          })
                        }
                      >
                        {isBusy('ext-add-zip') ? <span className="bit-spinner" /> : <Upload size={14} />} {L('导入 .zip 扩展包', 'Import .zip Archive')}
                      </button>
                    </div>
                    <span style={{ fontSize: '12px', color: 'var(--muted)' }}>
                      {L('已启用的扩展将在所有 Chromium 指纹窗口启动时自动加载（支持 MetaMask、翻译、打码插件等）', 'Enabled extensions auto-load in all Chromium profiles (supports MetaMask, translators, helpers, etc.)')}
                    </span>
                  </div>
                </div>
              </div>
              <div>
                <div className="bit-section-heading">{L(`已安装托管扩展（${settings?.extensionItems?.length ?? 0}）`, `Managed Extensions (${settings?.extensionItems?.length ?? 0})`)}</div>
                {!(settings?.extensionItems?.length) ? (
                  <div className="bit-empty-state" style={{ padding: '42px 20px' }}>
                    <div className="bit-empty-icon"><Layers size={26} /></div>
                    <h3>{L('暂无托管扩展', 'No managed extensions')}</h3>
                    <p>{L('点击上方「添加解压目录」或「导入 .zip 扩展包」，一键统一分发到全部指纹窗口。', 'Click "Add Unpacked Folder" or "Import .zip Archive" above to distribute extensions across profiles.')}</p>
                  </div>
                ) : (
                  <div style={{ display: 'grid', gap: '8px' }}>
                    {(settings?.extensionItems || []).map((ext: ExtensionItem) => {
                      const healthy = extHealthMap[ext.path] !== false
                      return (
                      <div key={ext.id} className="kernel-card">
                        <div style={{ minWidth: 0 }}>
                          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                            <span style={{ fontWeight: 650, fontSize: '13px', color: '#0f172a' }}>{ext.name}</span>
                            <span className={`status-pill ${healthy ? 'ok' : 'error'}`}>
                              {healthy ? L('manifest 正常', 'Manifest OK') : L('目录或 manifest.json 缺失', 'Missing folder or manifest.json')}
                            </span>
                          </div>
                          <div style={{ fontSize: '11px', color: 'var(--subtle)', marginTop: '3px', wordBreak: 'break-all' }}>{ext.path}</div>
                        </div>
                        <div className="bit-inline-row">
                          <button
                            type="button"
                            className="bit-btn-outline"
                            style={{ height: '28px', padding: '0 9px', fontSize: '12px' }}
                            onClick={() => {
                              window.jiePower.openPathInExplorer(ext.path).catch((err) => {
                                notify(errMsg(err, '打开扩展目录失败', 'Failed to open extension folder'), 'error')
                              })
                            }}
                          >
                            <ExternalLink size={12} /> {L('打开目录', 'Open Folder')}
                          </button>
                          <button
                            className={`${ext.enabled ? 'bit-btn-primary' : 'bit-btn-outline'} ${isBusy(`ext-toggle:${ext.id}`) ? 'is-loading' : ''}`}
                            style={{ height: '28px', padding: '0 12px', fontSize: '12px' }}
                            disabled={isBusy(`ext-toggle:${ext.id}`)}
                            onClick={() =>
                              withBusy(`ext-toggle:${ext.id}`, L('正在更新扩展状态...', 'Updating extension...'), async () => {
                                if (!settings) return
                                const nextItems = (settings.extensionItems || []).map((x) =>
                                  x.id === ext.id ? { ...x, enabled: !x.enabled } : x
                                )
                                const saved = await window.jiePower.updateSettings({ ...settings, extensionItems: nextItems })
                                setSettings(saved)
                                setSavedSettingsJson(JSON.stringify(saved))
                                notify(ext.enabled ? L(`${ext.name} 已禁用`, `Disabled ${ext.name}`) : L(`${ext.name} 已启用`, `Enabled ${ext.name}`), 'ok')
                              })
                            }
                          >
                            {ext.enabled ? L('已启用', 'Enabled') : L('已禁用', 'Disabled')}
                          </button>
                          <button
                            className={`bit-btn-outline danger ${isBusy(`ext-del:${ext.id}`) ? 'is-loading' : ''}`}
                            style={{ height: '28px', padding: '0 10px', fontSize: '12px' }}
                            disabled={isBusy(`ext-del:${ext.id}`)}
                            onClick={() =>
                              setConfirmState({
                                title: L('移除托管扩展', 'Remove Extension'),
                                message: L(`确定从全局托管列表中移除扩展「${ext.name}」吗？（不会删除原始外部目录）`, `Remove "${ext.name}" from managed extensions? (Original folder will not be deleted.)`),
                                confirmText: L('确认移除', 'Remove'),
                                danger: true,
                                onConfirm: async () => {
                                  await withBusy(`ext-del:${ext.id}`, L('正在移除扩展...', 'Removing extension...'), async () => {
                                    if (!settings) return
                                    const nextItems = (settings.extensionItems || []).filter((x) => x.id !== ext.id)
                                    const saved = await window.jiePower.updateSettings({ ...settings, extensionItems: nextItems })
                                    setSettings(saved)
                                    setSavedSettingsJson(JSON.stringify(saved))
                                    notify(L(`已移除扩展：${ext.name}`, `Removed extension: ${ext.name}`), 'ok')
                                  })
                                }
                              })
                            }
                          >
                            {L('移除', 'Remove')}
                          </button>
                        </div>
                      </div>
                      )
                    })}
                  </div>
                )}
              </div>
              {(settings?.extensionPaths?.length ?? 0) > 0 && (
                <div>
                  <div className="bit-section-heading">{L(`系统设置中的手动外挂扩展目录（${settings?.extensionPaths?.length ?? 0}）`, `Manual Extension Paths from Settings (${settings?.extensionPaths?.length ?? 0})`)}</div>
                  <div style={{ display: 'grid', gap: '8px' }}>
                    {(settings?.extensionPaths || []).map((extPath) => {
                      const healthy = extHealthMap[extPath] !== false
                      const baseName = extPath.split(/[\\/]/).filter(Boolean).pop() || extPath
                      return (
                        <div key={extPath} className="kernel-card">
                          <div style={{ minWidth: 0 }}>
                            <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                              <span style={{ fontWeight: 650, fontSize: '13px', color: '#0f172a' }}>{baseName}</span>
                              <span className={`status-pill ${healthy ? 'ok' : 'error'}`}>
                                {healthy ? L('manifest 正常', 'Manifest OK') : L('目录或 manifest.json 缺失', 'Missing folder or manifest.json')}
                              </span>
                            </div>
                            <div style={{ fontSize: '11px', color: 'var(--subtle)', marginTop: '3px', wordBreak: 'break-all' }}>{extPath}</div>
                          </div>
                          <div className="bit-inline-row">
                            <button
                              type="button"
                              className="bit-btn-outline"
                              style={{ height: '28px', padding: '0 9px', fontSize: '12px' }}
                              onClick={() => {
                                window.jiePower.openPathInExplorer(extPath).catch((err) => {
                                  notify(errMsg(err, '打开扩展目录失败', 'Failed to open extension folder'), 'error')
                                })
                              }}
                            >
                              <ExternalLink size={12} /> {L('打开目录', 'Open Folder')}
                            </button>
                            <button
                              type="button"
                              className="bit-btn-outline danger"
                              style={{ height: '28px', padding: '0 10px', fontSize: '12px' }}
                              onClick={() =>
                                setConfirmState({
                                  title: L('移除手动扩展路径', 'Remove Manual Extension Path'),
                                  message: L(`确定从全局配置移除手动扩展路径「${baseName}」吗？`, `Remove manual extension path "${baseName}" from settings?`),
                                  confirmText: L('确认移除', 'Remove'),
                                  danger: true,
                                  onConfirm: async () => {
                                    await withBusy(`ext-path-del:${extPath}`, L('正在移除扩展路径...', 'Removing extension path...'), async () => {
                                      if (!settings) return
                                      const nextPaths = (settings.extensionPaths || []).filter((p) => p !== extPath)
                                      const saved = await window.jiePower.updateSettings({ ...settings, extensionPaths: nextPaths })
                                      setSettings(saved)
                                      setSavedSettingsJson(JSON.stringify(saved))
                                      notify(L(`已移除手动扩展路径：${baseName}`, `Removed manual path: ${baseName}`), 'ok')
                                    })
                                  }
                                })
                              }
                            >
                              {L('移除', 'Remove')}
                            </button>
                          </div>
                        </div>
                      )
                    })}
                  </div>
                </div>
              )}
            </div>
          )}

          {activeNav === 'sync' && (
            <div className="bit-page-scroll">
              <div>
                <div className="bit-section-heading">{L('窗口群控同步器（Win32 级键鼠同步 · 主控操作实时映射到多个从窗口）', 'Window Synchronizer (Native Win32 Mouse & Keyboard Mirroring)')}</div>
                <div className="bit-form-card">
                  <div className="bit-field full">
                    <span className="bit-field-label">{L('同步状态', 'Sync Status')}</span>
                    <div className="bit-inline-row is-wrap">
                      <span className={`status-pill ${syncStatus.active ? 'ok' : 'neutral'}`}>
                        {syncStatus.active
                          ? L(`群控同步中 · 1 主控 → ${syncStatus.slaveCount} 从窗口`, `Syncing · 1 Master → ${syncStatus.slaveCount} Slaves`)
                          : L('未开启同步', 'Inactive')}
                      </span>
                      <button
                        className={`bit-btn-outline ${isBusy('sync-refresh') ? 'is-loading' : ''}`}
                        style={{ height: '30px' }}
                        disabled={isBusy('sync-refresh')}
                        onClick={() =>
                          withBusy('sync-refresh', L('正在刷新运行中窗口...', 'Refreshing running windows...'), async () => {
                            const [rts, st] = await Promise.all([
                              window.jiePower.listRuntimeStatuses(),
                              window.jiePower.getWindowSyncStatus()
                            ])
                            setRuntimeStatuses(rts)
                            setSyncStatus(st)
                            notify(L(`当前运行中 ${rts.length} 个窗口`, `${rts.length} window(s) currently running`), 'ok')
                          })
                        }
                      >
                        <RefreshCw size={12} className={isBusy('sync-refresh') ? 'bit-spin' : ''} /> {L('刷新窗口', 'Refresh')}
                      </button>
                      <button
                        className={`bit-btn-outline ${isBusy('arrange-windows') ? 'is-loading' : ''}`}
                        style={{ height: '30px' }}
                        disabled={isBusy('arrange-windows') || runtimeStatuses.length === 0}
                        onClick={handleArrangeWindows}
                      >
                        {L('一键平铺所有窗口', 'Tile All Windows')}
                      </button>
                    </div>
                  </div>
                  <div className="bit-field">
                    <span className="bit-field-label">{L('同步通道', 'Channels')}</span>
                    <div className="bit-inline-row is-wrap">
                      <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 13 }}>
                        <input type="checkbox" checked={syncMouse} onChange={(e) => setSyncMouse(e.target.checked)} />
                        {L('同步鼠标点击与滚轮', 'Sync Mouse & Wheel')}
                      </label>
                      <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 13 }}>
                        <input type="checkbox" checked={syncKeyboard} onChange={(e) => setSyncKeyboard(e.target.checked)} />
                        {L('同步键盘输入', 'Sync Keyboard')}
                      </label>
                    </div>
                  </div>
                  <div className="bit-field">
                    <span className="bit-field-label">{L('选择主控窗口（仅列出当前运行中窗口）', 'Master Window (Running Only)')}</span>
                    <select
                      value={syncMasterId}
                      onChange={(e) => {
                        const nextMaster = e.target.value
                        setSyncMasterId(nextMaster)
                        setSyncSlaveIds((prev) => prev.filter((id) => id !== nextMaster))
                      }}
                    >
                      <option value="">{L('请选择主控窗口...', 'Select master window...')}</option>
                      {runtimeStatuses.map((rt) => {
                        const env = environments.find((e) => e.id === rt.environmentId)
                        return (
                          <option key={rt.environmentId} value={rt.environmentId}>
                            {env?.name || rt.environmentId} (PID {rt.pid})
                          </option>
                        )
                      })}
                    </select>
                  </div>
                  <div className="bit-field">
                    <span className="bit-field-label">{L('人类动力学防关联抖动（反同步点击检测）', 'Humanized Anti-Correlation Jitter')}</span>
                    <div className="bit-inline-row is-wrap">
                      <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 12 }}>
                        <span>{L('随机延迟', 'Random Delay')}</span>
                        <input
                          type="number"
                          min={0}
                          max={300}
                          style={{ width: '74px' }}
                          value={syncHumanizeDelay}
                          onChange={(e) => setSyncHumanizeDelay(Math.max(0, Math.min(300, Number(e.target.value))))}
                        />
                        <span>ms</span>
                      </label>
                      <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 12 }}>
                        <span>{L('坐标微偏 ±', 'Click Offset ±')}</span>
                        <input
                          type="number"
                          min={0}
                          max={10}
                          style={{ width: '64px' }}
                          value={syncHumanizeOffset}
                          onChange={(e) => setSyncHumanizeOffset(Math.max(0, Math.min(10, Number(e.target.value))))}
                        />
                        <span>px</span>
                      </label>
                    </div>
                  </div>
                  <div className="bit-field">
                    <span className="bit-field-label">{L('操作控制', 'Controls')}</span>
                    <div className="bit-inline-row">
                      {syncStatus.active ? (
                        <button
                          className={`bit-btn-outline danger ${isBusy('sync-stop') ? 'is-loading' : ''}`}
                          disabled={isBusy('sync-stop')}
                          onClick={() =>
                            withBusy('sync-stop', L('正在停止窗口群控同步...', 'Stopping Window Sync...'), async () => {
                              const st = await window.jiePower.stopWindowSync()
                              setSyncStatus(st)
                              notify(L('已停止窗口群控同步', 'Window Sync stopped'), 'ok')
                            })
                          }
                        >
                          {isBusy('sync-stop') && <span className="bit-spinner" />}
                          {isBusy('sync-stop') ? L('停止中...', 'Stopping...') : L('停止同步', 'Stop Sync')}
                        </button>
                      ) : (
                        <button
                          className={`bit-btn-primary ${isBusy('sync-start') ? 'is-loading' : ''}`}
                          disabled={!syncMasterId || syncSlaveIds.filter((id) => id !== syncMasterId).length === 0 || isBusy('sync-start')}
                          onClick={() =>
                            withBusy('sync-start', L('正在启动反关联 Win32 群控同步器...', 'Starting Win32 Window Sync...'), async () => {
                              try {
                                const slaves = syncSlaveIds.filter((id) => id !== syncMasterId)
                                const st = await window.jiePower.startWindowSync(
                                  syncMasterId,
                                  slaves,
                                  syncMouse,
                                  syncKeyboard,
                                  syncHumanizeDelay,
                                  syncHumanizeOffset
                                )
                                setSyncStatus(st)
                                notify(
                                  L(
                                    `反关联群控已开启：1 主控 → ${st.slaveCount} 从窗口（随机抖动 ${st.humanizeDelayMs ?? 0}ms / ±${st.humanizeOffsetPx ?? 0}px）`,
                                    `Window Sync active: 1 Master → ${st.slaveCount} Slaves (${st.humanizeDelayMs ?? 0}ms / ±${st.humanizeOffsetPx ?? 0}px jitter)`
                                  ),
                                  'ok'
                                )
                              } catch (err) {
                                notify(errMsg(err, '启动群控同步失败', 'Failed to start Window Sync'), 'error')
                              }
                            })
                          }
                        >
                          {isBusy('sync-start') ? <span className="bit-spinner" /> : <Play size={14} />} {L('开启反关联群控同步', 'Start Window Sync')}
                        </button>
                      )}
                      <button
                        className="bit-btn-outline"
                        disabled={runtimeStatuses.length < 2}
                        onClick={() => {
                          if (!runtimeStatuses.length) return
                          const master = syncMasterId || runtimeStatuses[0].environmentId
                          setSyncMasterId(master)
                          setSyncSlaveIds(runtimeStatuses.filter((r) => r.environmentId !== master).map((r) => r.environmentId))
                        }}
                      >
                        {L('全选其余运行窗口', 'Select All Other Windows')}
                      </button>
                    </div>
                  </div>
                  <div className="bit-field full">
                    <span className="bit-field-label">{L(`勾选受控从窗口（共运行 ${runtimeStatuses.length} 个窗口）`, `Controlled Slave Windows (${runtimeStatuses.length} running)`)}</span>
                    {runtimeStatuses.length < 2 ? (
                      <div style={{ fontSize: 12, color: 'var(--muted)', padding: '8px 0' }}>
                        {L('请先在「浏览器窗口」打开至少 2 个窗口（1 个主控 + 1 个以上从窗口），即可使用群控同步。', 'Launch at least 2 profiles first (1 master + 1+ slaves) to use Window Sync.')}
                      </div>
                    ) : (
                      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
                        {runtimeStatuses.filter((r) => r.environmentId !== syncMasterId).map((rt) => {
                          const env = environments.find((e) => e.id === rt.environmentId)
                          const checked = syncSlaveIds.includes(rt.environmentId)
                          return (
                            <label
                              key={rt.environmentId}
                              style={{
                                display: 'inline-flex',
                                alignItems: 'center',
                                gap: 6,
                                padding: '6px 12px',
                                borderRadius: 8,
                                border: `1px solid ${checked ? '#2563eb' : '#dce4f0'}`,
                                background: checked ? '#eff6ff' : '#fff',
                                fontSize: 12,
                                cursor: 'pointer'
                              }}
                            >
                              <input
                                type="checkbox"
                                checked={checked}
                                onChange={() =>
                                  setSyncSlaveIds((prev) =>
                                    prev.includes(rt.environmentId)
                                      ? prev.filter((x) => x !== rt.environmentId)
                                      : [...prev, rt.environmentId]
                                  )
                                }
                              />
                              <span>{env?.name || rt.environmentId} (PID {rt.pid})</span>
                            </label>
                          )
                        })}
                      </div>
                    )}
                  </div>
                </div>
              </div>

              <div>
                <div className="bit-section-heading">{L('多窗口差异化文本顺序分发（每行发给一个不同窗口 · 防同质化评论/输入）', 'Sequential Per-Window Text Dispatch (1 Unique Line per Window)')}</div>
                <div className="bit-form-card">
                  <div className="bit-field full">
                    <span className="bit-field-label">
                      <span>{L('按行输入不同文本（第 1 行 → 第 1 个运行窗口，依次对应；请先将各窗口光标点进目标输入框）', 'Enter one line per target window (Line 1 → Window 1, etc. Focus the input field in each window first)')}</span>
                      <span className="bit-char-count">
                        {L(
                          `有效 ${syncDispatchText.split('\n').filter((l) => l.trim()).length} 行 / 目标 ${runtimeStatuses.length} 窗口`,
                          `${syncDispatchText.split('\n').filter((l) => l.trim()).length} lines / ${runtimeStatuses.length} windows`
                        )}
                      </span>
                    </span>
                    <textarea
                      style={{ minHeight: '96px', fontFamily: 'Consolas, monospace', fontSize: '12px' }}
                      value={syncDispatchText}
                      onChange={(e) => setSyncDispatchText(e.target.value)}
                      placeholder={L('每行一条差异化文本，例如：\naccount1@example.com\naccount2@example.com\naccount3@example.com', 'One unique text line per window, e.g.:\naccount1@example.com\naccount2@example.com\naccount3@example.com')}
                    />
                  </div>
                  <div className="bit-field full">
                    <div className="bit-inline-row" style={{ justifyContent: 'space-between', flexWrap: 'wrap' }}>
                      <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 12 }}>
                        <span>{L('拟人逐字间隔', 'Typing Interval')}</span>
                        <input
                          type="number"
                          min={10}
                          max={250}
                          style={{ width: '74px' }}
                          value={syncDispatchDelay}
                          onChange={(e) => setSyncDispatchDelay(Math.max(10, Math.min(250, Number(e.target.value))))}
                        />
                        <span>{L('ms/字', 'ms/char')}</span>
                      </label>
                      <button
                        type="button"
                        className={`bit-btn-primary ${isBusy('sync-dispatch') ? 'is-loading' : ''}`}
                        disabled={isBusy('sync-dispatch') || runtimeStatuses.length === 0 || !syncDispatchText.trim()}
                        onClick={() =>
                          withBusy('sync-dispatch', L('正在向各运行窗口顺序拟人输入差异化文本...', 'Dispatching unique text lines to running windows...'), async () => {
                            const lines = syncDispatchText.split('\n').map((l) => l.trim()).filter(Boolean)
                            const targetIds = [
                              ...(syncMasterId ? [syncMasterId] : []),
                              ...syncSlaveIds.filter((id) => id !== syncMasterId)
                            ]
                            const idsToUse = targetIds.length > 0 ? targetIds : runtimeStatuses.map((r) => r.environmentId)
                            const count = await window.jiePower.dispatchSyncTexts(idsToUse, lines, syncDispatchDelay)
                            notify(L(`已向 ${count} 个运行中窗口顺序分发差异化文本`, `Dispatched text to ${count} running window(s)`), 'ok')
                          })
                        }
                      >
                        {isBusy('sync-dispatch') ? <span className="bit-spinner" /> : <Play size={13} />}
                        {isBusy('sync-dispatch') ? L('分发输入中...', 'Dispatching...') : L('开始顺序分发输入', 'Dispatch Lines')}
                      </button>
                    </div>
                  </div>
                </div>
              </div>
            </div>
          )}

          {activeNav === 'api' && (() => {
            const ep = openApiStatus?.endpoint || `http://127.0.0.1:${settings?.openApiPort || 54345}`
            const displaySnippetToken = showOpenApiToken
              ? (openApiStatus?.token || settings?.openApiToken || '<your-token>')
              : '<your-api-token>'
            const authHeaderLine = openApiStatus?.requireAuth
              ? `  headers: { 'Content-Type': 'application/json', 'x-api-key': '${displaySnippetToken}' },\n`
              : `  headers: { 'Content-Type': 'application/json' },\n`
            const pyHeaderLine = openApiStatus?.requireAuth
              ? `HEADERS = {'x-api-key': '${displaySnippetToken}'}\n`
              : `HEADERS = {}\n`
            const psHeaderArg = openApiStatus?.requireAuth
              ? ` -Headers @{'x-api-key'='${displaySnippetToken}'}`
              : ''
            const snippets = {
              py: `import concurrent.futures, requests\nfrom playwright.sync_api import sync_playwright\n\nAPI = '${ep}'\n${pyHeaderLine}\n# 每个并发任务独立代理 IP + 独立真实设备指纹\ndef run_worker(task):\n    # 1. 创建独立窗口（或复用已有 id 直接在 /browser/open 传 proxy/fingerprint 覆盖）\n    env = requests.post(f'{API}/browser/create', headers=HEADERS, json={\n        'name': task['name'],\n        'proxy': task['proxy'],  # 独立代理 IP（自动经系统默认前置入口中转）\n    }).json()['data']\n\n    # 2. 显式开启 enableCdp 启动窗口并获取隔离 ws:// CDP 端点\n    opened = requests.post(f'{API}/browser/open', headers=HEADERS, json={'id': env['id'], 'enableCdp': True}).json()['data']\n    try:\n        with sync_playwright() as p:\n            browser = p.chromium.connect_over_cdp(opened['ws'])\n            page = browser.contexts[0].pages[0]\n            page.goto('https://www.browserscan.net')\n            print(task['name'], 'Title:', page.title())\n    finally:\n        requests.post(f'{API}/browser/close', headers=HEADERS, json={'id': env['id']})\n\ntasks = [\n    {'name': 'HK-1', 'proxy': {'enabled': True, 'type': 'socks5', 'host': '203.0.113.10', 'port': 3000, 'username': 'u1', 'password': 'p1'}},\n    {'name': 'US-2', 'proxy': {'enabled': True, 'type': 'socks5', 'host': '198.51.100.20', 'port': 3000, 'username': 'u2', 'password': 'p2'}},\n]\nwith concurrent.futures.ThreadPoolExecutor(max_workers=5) as ex:\n    list(ex.map(run_worker, tasks))`,
              pw: `import { chromium } from 'playwright';\n\nconst API = '${ep}';\nasync function runEnv(id, proxyOverride) {\n  // 支持在 /browser/open 动态传入独立代理/指纹覆盖，显式传 enableCdp: true 开启 CDP\n  const res = await fetch(\`\${API}/browser/open\`, {\n    method: 'POST',\n${authHeaderLine}    body: JSON.stringify({ id, enableCdp: true, proxy: proxyOverride })\n  }).then(r => r.json());\n\n  const browser = await chromium.connectOverCDP(res.data.ws);\n  const page = browser.contexts()[0].pages()[0];\n  await page.goto('https://www.browserscan.net');\n  await fetch(\`\${API}/browser/close\`, { method: 'POST', ${authHeaderLine.trim()} body: JSON.stringify({ id }) });\n}\n\n// 并发同时控制多个独立指纹窗口\nawait Promise.all([runEnv('env_1', proxyA), runEnv('env_2', proxyB)]);`,
              ps: `# 1. 健康检查\nInvoke-RestMethod -Uri '${ep}/health'\n\n# 2. 并发打开窗口并获取 ws:// CDP 端点\nInvoke-RestMethod -Method Post -Uri '${ep}/browser/open'${psHeaderArg} -ContentType 'application/json' -Body '{"id":"<envId>","enableCdp":true}'\n\n# 3. 多窗口一键网格平铺排列\nInvoke-RestMethod -Method Post -Uri '${ep}/windowbounds'${psHeaderArg} -ContentType 'application/json' -Body '{}'`
            }

            async function applyAndRestartApi(): Promise<void> {
              if (!settings) return
              const portNum = Number(settings.openApiPort || 54345)
              if (!Number.isInteger(portNum) || portNum < 1024 || portNum > 65535) {
                notify(L('监听端口必须在 1024 ~ 65535 之间', 'Port must be between 1024 and 65535'), 'error')
                return
              }
              try {
                setApiBusy(true)
                notify(L('正在保存并应用 Open API 配置...', 'Saving & applying Open API settings...'), 'loading')
                const saved = await window.jiePower.updateSettings(settings)
                setSettings(saved)
                setSavedSettingsJson(JSON.stringify(saved))
                const st = await window.jiePower.startOpenApi()
                setOpenApiStatus(st)
                notify(L(`Local Open API 已就绪：${st.endpoint}（最大并发 ${st.maxConcurrent} 窗口）`, `Local Open API ready: ${st.endpoint} (max ${st.maxConcurrent} concurrent)`), 'ok')
              } catch (error) {
                notify(errMsg(error, '启动 Local Open API 失败', 'Failed to start Local Open API'), 'error')
              } finally {
                setApiBusy(false)
              }
            }

            async function toggleApiService(enable: boolean): Promise<void> {
              try {
                setApiBusy(true)
                notify(enable ? L('正在启动 Local Open API...', 'Starting Local Open API...') : L('正在停止 Local Open API...', 'Stopping Local Open API...'), 'loading')
                const st = enable ? await window.jiePower.startOpenApi() : await window.jiePower.stopOpenApi()
                setOpenApiStatus(st)
                notify(enable ? L(`Local Open API 已启动：${st.endpoint}`, `Local Open API started: ${st.endpoint}`) : L('Local Open API 已停止', 'Local Open API stopped'), 'ok')
              } catch (error) {
                notify(errMsg(error, '操作 Local Open API 失败', 'Local Open API operation failed'), 'error')
              } finally {
                setApiBusy(false)
              }
            }

            return (
              <div className="bit-page-scroll">
                <div>
                  <div className="bit-section-heading">{L('Local Open API 并发控制服务（兼容比特浏览器协议）', 'Local Open API Server (BitBrowser Protocol Compatible)')}</div>
                  <div className="bit-form-card">
                    <div className="bit-field">
                      <span className="bit-field-label">{L('服务状态', 'Service Status')}</span>
                      <div className="bit-inline-row">
                        <span className={`status-pill ${openApiStatus?.running ? 'ok' : 'neutral'}`}>
                          {openApiStatus?.running ? `${L('运行中', 'Running')} · ${ep}` : L('已停止', 'Stopped')}
                        </span>
                        <button
                          className={`${openApiStatus?.running ? 'bit-btn-outline danger' : 'bit-btn-primary'} ${apiBusy ? 'is-loading' : ''}`}
                          style={{ height: '30px' }}
                          disabled={apiBusy}
                          onClick={() => toggleApiService(!openApiStatus?.running)}
                        >
                          {apiBusy && <span className="bit-spinner" />}
                          {apiBusy ? L('处理中...', 'Working...') : openApiStatus?.running ? L('停止服务', 'Stop Service') : L('启动服务', 'Start Service')}
                        </button>
                      </div>
                    </div>
                    <div className="bit-field">
                      <span className="bit-field-label">{L('鉴权模式', 'Authentication Mode')}</span>
                      <div className="bit-segmented">
                        <button
                          type="button"
                          className={`bit-seg-btn ${!settings?.openApiRequireAuth ? 'active' : ''}`}
                          onClick={() => setSettings(settings ? { ...settings, openApiRequireAuth: false } : settings)}
                        >
                          {L('本机免密（兼容比特脚本）', 'Localhost No Auth')}
                        </button>
                        <button
                          type="button"
                          className={`bit-seg-btn ${settings?.openApiRequireAuth ? 'active' : ''}`}
                          onClick={() => setSettings(settings ? { ...settings, openApiRequireAuth: true } : settings)}
                        >
                          {L('API Key 鉴权', 'API Key Required')}
                        </button>
                      </div>
                    </div>
                    <div className="bit-field">
                      <span className="bit-field-label">{L('监听端口（仅 127.0.0.1 回环，1024~65535）', 'Listen Port (127.0.0.1 loopback only, 1024-65535)')}</span>
                      <input
                        type="number"
                        min={1024}
                        max={65535}
                        value={settings?.openApiPort || 54345}
                        onChange={(e) => setSettings(settings ? { ...settings, openApiPort: Number(e.target.value) } : settings)}
                      />
                    </div>
                    <div className="bit-field">
                      <span className="bit-field-label">{L('最大并发窗口上限', 'Max Concurrent Windows')}</span>
                      <input
                        type="number"
                        min={1}
                        max={200}
                        value={settings?.openApiMaxConcurrent || 20}
                        onChange={(e) => setSettings(settings ? { ...settings, openApiMaxConcurrent: Number(e.target.value) } : settings)}
                      />
                    </div>
                    {settings?.openApiRequireAuth && (
                      <div className="bit-field full">
                        <span className="bit-field-label">{L('API Token（请求头 x-api-key 或 Authorization: Bearer）', 'API Token (Header x-api-key or Authorization: Bearer)')}</span>
                        <div className="bit-inline-row is-wrap">
                          <input
                            type={showOpenApiToken ? 'text' : 'password'}
                            readOnly
                            value={openApiStatus?.token || settings?.openApiToken || L('保存启动后自动生成', 'Auto-generated after saving & starting')}
                          />
                          <button
                            type="button"
                            className="bit-btn-outline"
                            onClick={() => setShowOpenApiToken((v) => !v)}
                          >
                            {showOpenApiToken ? L('隐藏', 'Hide') : L('显示', 'Reveal')}
                          </button>
                          <button
                            className="bit-btn-outline"
                            onClick={() => {
                              const t = openApiStatus?.token || settings?.openApiToken || ''
                              if (t) void copySensitive(t)
                              notify(L('已复制 API Token（30 秒后自动清空剪贴板）', 'Copied API Token (auto-clears in 30s)'), 'ok')
                            }}
                          >
                            {L('复制', 'Copy')}
                          </button>
                          <button
                            className={`bit-btn-outline ${isBusy('api-regen') ? 'is-loading' : ''}`}
                            disabled={isBusy('api-regen')}
                            onClick={() =>
                              withBusy('api-regen', L('正在重置 API Token...', 'Regenerating API Token...'), async () => {
                                const st = await window.jiePower.regenerateOpenApiToken()
                                setOpenApiStatus(st)
                                notify(L('已重新生成 API Token', 'Regenerated API Token'), 'ok')
                              })
                            }
                          >
                            {isBusy('api-regen') && <span className="bit-spinner" />}
                            {isBusy('api-regen') ? L('重置中', 'Resetting') : L('重置 Token', 'Regenerate Token')}
                          </button>
                        </div>
                      </div>
                    )}
                    {openApiStatus?.lastError && (
                      <div className="bit-field full">
                        <div style={{ padding: '8px 12px', borderRadius: '8px', background: '#fffbeb', border: '1px solid #fde68a', color: '#92400e', fontSize: '12px', fontWeight: 600 }}>
                          {L('端口提示：', 'Port Notice: ')}{openApiStatus.lastError}
                        </div>
                      </div>
                    )}
                    <div className="bit-field full">
                      <div className="bit-inline-row">
                        <button className={`bit-btn-primary ${apiBusy ? 'is-loading' : ''}`} disabled={apiBusy} onClick={applyAndRestartApi}>
                          {apiBusy ? <span className="bit-spinner" /> : <Save size={14} />}
                          {apiBusy ? L('应用中...', 'Applying...') : L('保存并应用配置', 'Save & Apply')}
                        </button>
                        <button
                          className="bit-btn-outline"
                          onClick={() => {
                            navigator.clipboard?.writeText(ep)
                            notify(L(`已复制接口地址：${ep}`, `Copied API endpoint: ${ep}`), 'ok')
                          }}
                        >
                          <Copy size={13} /> {L('复制接口地址', 'Copy Endpoint')}
                        </button>
                        <button
                          className={`bit-btn-outline ${isBusy('api-health') ? 'is-loading' : ''}`}
                          disabled={isBusy('api-health')}
                          onClick={() =>
                            withBusy('api-health', L(`正在实测 HTTP GET ${ep}/health ...`, `Probing HTTP GET ${ep}/health ...`), async () => {
                              const probe = await window.jiePower.probeOpenApiHealth()
                              const nextLogs = await window.jiePower.getOpenApiLogs().catch(() => openApiLogs)
                              setOpenApiLogs(nextLogs)
                              if (probe.ok) {
                                notify(
                                  L(
                                    `HTTP ${probe.statusCode} 实测连通 · ${probe.endpoint}/health · ${probe.latencyMs}ms（运行中 ${probe.data?.runningCount ?? 0} / 上限 ${probe.data?.maxConcurrent ?? 20}）`,
                                    `HTTP ${probe.statusCode} OK · ${probe.endpoint}/health · ${probe.latencyMs}ms (${probe.data?.runningCount ?? 0} / ${probe.data?.maxConcurrent ?? 20} running)`
                                  ),
                                  'ok'
                                )
                              } else {
                                notify(L(`接口返回异常状态 HTTP ${probe.statusCode}`, `Unexpected HTTP status ${probe.statusCode}`), 'error')
                              }
                            })
                          }
                        >
                          {isBusy('api-health') && <span className="bit-spinner" />}
                          {isBusy('api-health') ? L('实测中...', 'Probing...') : L('实测 HTTP 连通性', 'Probe HTTP Health')}
                        </button>
                      </div>
                    </div>
                  </div>
                </div>

                <div>
                  <div className="bit-section-heading">{L('比特兼容接口速查表（多线程并发）', 'BitBrowser-Compatible Endpoints Reference')}</div>
                  <div className="bit-api-table">
                    <div className="bit-api-row head">
                      <span>{L('方法', 'Method')}</span>
                      <span>{L('接口路径', 'Endpoint')}</span>
                      <span>{L('功能说明', 'Description')}</span>
                    </div>
                    <div className="bit-api-row">
                      <span><span className="bit-method-pill get">GET</span></span>
                      <code>/health</code>
                      <span>{L('健康检查，返回运行中窗口数与最大并发上限', 'Health probe returning running count and concurrency limit')}</span>
                    </div>
                    <div className="bit-api-row">
                      <span><span className="bit-method-pill post">POST</span></span>
                      <code>/browser/list</code>
                      <span>{L('分页查询全部指纹窗口（支持 group / name 筛选）', 'Paginated profile query (supports group / name filters)')}</span>
                    </div>
                    <div className="bit-api-row">
                      <span><span className="bit-method-pill post">POST</span></span>
                      <code>/browser/create</code>
                      <span>{L('动态创建独立指纹窗口（自动真实画像 + 支持传独立 proxy / fingerprint / cookies）', 'Create isolated profile dynamically with optional proxy / fingerprint / cookies')}</span>
                    </div>
                    <div className="bit-api-row">
                      <span><span className="bit-method-pill post">POST</span></span>
                      <code>/browser/update</code>
                      <span>{L('动态更新指定窗口的代理 IP、Cookie、备注或指纹参数', 'Update proxy, cookies, notes, or fingerprint parameters for a profile')}</span>
                    </div>
                    <div className="bit-api-row">
                      <span><span className="bit-method-pill post">POST</span></span>
                      <code>/browser/open</code>
                      <span>{L('并发启动窗口（支持单次覆盖 proxy/fingerprint/cookies），返回 http 与 ws:// CDP 端点', 'Launch profile concurrently (with optional overrides) and return HTTP + ws:// CDP endpoints')}</span>
                    </div>
                    <div className="bit-api-row">
                      <span><span className="bit-method-pill post">POST</span></span>
                      <code>/browser/close</code>
                      <span>{L('关闭单个窗口并回收本地代理桥接端口（/browser/close/all 关闭全部）', 'Close a profile and release its local proxy bridge (/browser/close/all closes all)')}</span>
                    </div>
                    <div className="bit-api-row">
                      <span><span className="bit-method-pill post">POST</span></span>
                      <code>/browser/pids/alive</code>
                      <span>{L('批量心跳巡检一组窗口的实时存活状态与 PID', 'Batch liveness heartbeat check for profile PIDs')}</span>
                    </div>
                    <div className="bit-api-row">
                      <span><span className="bit-method-pill post">POST</span></span>
                      <code>/windowbounds</code>
                      <span>{L('一键网格平铺排列所有运行中的指纹浏览器窗口', 'Tile all running browser windows into a grid')}</span>
                    </div>
                  </div>
                </div>

                <div>
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: '8px', marginBottom: '10px' }}>
                    <div className="bit-section-heading" style={{ marginBottom: 0 }}>{L('多窗口并发控制实战代码（独立指纹 + 独立代理）', 'Concurrent Multi-Profile Automation Snippets')}</div>
                    <div className="bit-inline-row is-wrap">
                      <div className="bit-segmented">
                        <button type="button" className={`bit-seg-btn ${apiLang === 'py' ? 'active' : ''}`} onClick={() => setApiLang('py')}>{L('Python 并发', 'Python')}</button>
                        <button type="button" className={`bit-seg-btn ${apiLang === 'pw' ? 'active' : ''}`} onClick={() => setApiLang('pw')}>{L('Node.js 并发', 'Node.js')}</button>
                        <button type="button" className={`bit-seg-btn ${apiLang === 'ps' ? 'active' : ''}`} onClick={() => setApiLang('ps')}>PowerShell</button>
                      </div>
                      <button
                        className="bit-btn-outline"
                        style={{ height: '34px' }}
                        onClick={() => {
                          navigator.clipboard?.writeText(snippets[apiLang])
                          notify(L('已复制并发示例代码到剪贴板', 'Copied code snippet to clipboard'), 'ok')
                        }}
                      >
                        <Copy size={13} /> {L('复制代码', 'Copy Code')}
                      </button>
                    </div>
                  </div>
                  <pre className="bit-code-box">{snippets[apiLang]}</pre>
                </div>

                <div>
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '10px' }}>
                    <div className="bit-section-heading" style={{ marginBottom: 0 }}>{L(`Open API 实时调用监控（最近 ${openApiLogs.length} 条）`, `Open API Request Monitor (Last ${openApiLogs.length})`)}</div>
                    <div className="bit-inline-row">
                      <button
                        className={`bit-btn-outline ${isBusy('api-logs-refresh') ? 'is-loading' : ''}`}
                        style={{ height: '30px' }}
                        disabled={isBusy('api-logs-refresh')}
                        onClick={() =>
                          withBusy('api-logs-refresh', L('正在刷新 API 调用记录...', 'Refreshing API request logs...'), async () => {
                            const next = await window.jiePower.getOpenApiLogs()
                            setOpenApiLogs(next)
                            notify(L(`已刷新调用记录（${next.length} 条）`, `Refreshed (${next.length} log entries)`), 'ok')
                          })
                        }
                      >
                        <RefreshCw size={12} className={isBusy('api-logs-refresh') ? 'bit-spin' : ''} /> {L('刷新', 'Refresh')}
                      </button>
                      <button
                        className={`bit-btn-outline danger ${isBusy('api-logs-clear') ? 'is-loading' : ''}`}
                        style={{ height: '30px' }}
                        disabled={isBusy('api-logs-clear') || openApiLogs.length === 0}
                        onClick={() =>
                          withBusy('api-logs-clear', L('正在清空 API 调用记录...', 'Clearing API request logs...'), async () => {
                            await window.jiePower.clearOpenApiLogs()
                            setOpenApiLogs([])
                            notify(L('已清空 API 调用记录', 'Cleared API request logs'), 'ok')
                          })
                        }
                      >
                        {L('清空', 'Clear')}
                      </button>
                    </div>
                  </div>
                  <div className="bit-api-table">
                    <div className="bit-api-row head is-monitor">
                      <span>{L('时间', 'Time')}</span>
                      <span>{L('方法', 'Method')}</span>
                      <span>{L('路径', 'Path')}</span>
                      <span>{L('状态码', 'Status')}</span>
                      <span>{L('耗时', 'Latency')}</span>
                    </div>
                    {openApiLogs.length === 0 ? (
                      <div style={{ padding: '16px', fontSize: '12px', color: 'var(--muted)', textAlign: 'center' }}>
                        {L(`暂无外部脚本调用记录（向 ${ep} 发送请求后将实时显示在这里）`, `No API requests recorded yet (requests sent to ${ep} appear here live)`)}
                      </div>
                    ) : (
                      openApiLogs.slice(0, 30).map((r) => (
                        <div key={r.id} className="bit-api-row is-monitor">
                          <span style={{ color: 'var(--muted)', fontSize: '12px' }}>{formatShortTime(r.timestamp)}</span>
                          <span><span className={`bit-method-pill ${r.method === 'GET' ? 'get' : 'post'}`}>{r.method}</span></span>
                          <code title={r.path}>{r.path}</code>
                          <span><span className={`status-pill ${r.ok ? 'ok' : 'error'}`}>{r.status}</span></span>
                          <span style={{ color: 'var(--muted)', fontSize: '12px' }}>{r.durationMs} ms</span>
                        </div>
                      ))
                    )}
                  </div>
                </div>
              </div>
            )
          })()}

          {activeNav === 'settings' && (
            <div className="bit-page-scroll">
              {settingsDirty && (
                <div className="bit-dirty-bar">
                  <span>{L('您修改了系统设置但尚未保存（快捷键 Ctrl+S 可随时保存）', 'You have unsaved settings changes (press Ctrl+S to save)')}</span>
                  <div className="bit-inline-row">
                    <button
                      type="button"
                      className="bit-btn-outline bit-btn-sm"
                      onClick={() => {
                        if (savedSettingsJson) {
                          setSettings(JSON.parse(savedSettingsJson) as AppSettings)
                          notify(L('已还原未保存的更改', 'Reverted unsaved changes'), 'info')
                        }
                      }}
                    >
                      {L('还原更改', 'Revert')}
                    </button>
                    <button
                      type="button"
                      className={`bit-btn-primary bit-btn-sm ${isBusy('settings-save-top') ? 'is-loading' : ''}`}
                      disabled={isBusy('settings-save-top')}
                      onClick={() => saveSettings('settings-save-top')}
                    >
                      <Save size={12} /> {L('立即保存全部设置', 'Save All Settings')}
                    </button>
                  </div>
                </div>
              )}
              <div>
                <div className="bit-section-heading">{L('界面语言与 Windows 10 / 11 系统兼容', 'Interface Language & Windows 10 / 11 Compatibility')}</div>
                <div className="bit-form-card">
                  <div className="bit-field">
                    <span className="bit-field-label">{L('界面显示语言（同步切换顶部栏、全页面与系统托盘菜单）', 'UI Display Language (applies instantly to all views & tray menu)')}</span>
                    <div className="bit-segmented">
                      <button
                        type="button"
                        className={`bit-seg-btn ${uiLang === 'zh-CN' ? 'active' : ''}`}
                        onClick={() => void switchUiLang('zh-CN')}
                      >
                        简体中文
                      </button>
                      <button
                        type="button"
                        className={`bit-seg-btn ${uiLang === 'en-US' ? 'active' : ''}`}
                        onClick={() => void switchUiLang('en-US')}
                      >
                        English
                      </button>
                    </div>
                  </div>
                  <div className="bit-field">
                    <span className="bit-field-label">{L('当前宿主机运行环境', 'Host Runtime Environment')}</span>
                    <div className="bit-inline-row" style={{ flexWrap: 'wrap', gap: '8px' }}>
                      <span className="status-pill ok">
                        {systemMetrics?.osInfo?.label || 'Windows 10 / 11 x64'}
                      </span>
                      <span style={{ fontSize: '12px', color: 'var(--muted)' }}>
                        {L('已原生兼容 Windows 10 (1809–22H2) 与 Windows 11 (21H2–24H2)', 'Natively compatible with Windows 10 (1809–22H2) & Windows 11 (21H2–24H2)')}
                      </span>
                    </div>
                  </div>
                </div>
              </div>
              <div>
                <div className="bit-section-heading">{L('默认代理入口（全局前置中转 / 订阅地址）', 'Default Entry Relay Proxy (Global Upstream / Subscription)')}</div>
                <div className="bit-form-card">
                  <div className="bit-field">
                    <span className="bit-field-label">{L('启用前置代理入口（所有指纹目标代理均经此中转）', 'Enable Entry Relay Proxy (chains all profile proxies through this gateway)')}</span>
                    <div className="bit-segmented">
                      <button
                        type="button"
                        className={`bit-seg-btn ${settings?.defaultProxyEntryEnabled ? 'active' : ''}`}
                        onClick={() => setSettings(settings ? { ...settings, defaultProxyEntryEnabled: true } : settings)}
                      >
                        {L('开启全局中转', 'Enable Relay')}
                      </button>
                      <button
                        type="button"
                        className={`bit-seg-btn ${!settings?.defaultProxyEntryEnabled ? 'active' : ''}`}
                        onClick={() => setSettings(settings ? { ...settings, defaultProxyEntryEnabled: false } : settings)}
                      >
                        {L('关闭（直连目标代理）', 'Disabled (Direct)')}
                      </button>
                    </div>
                  </div>
                  <div className="bit-field">
                    <span className="bit-field-label">{L('快捷填充入口', 'Quick Actions')}</span>
                    <div className="bit-inline-row is-wrap">
                      <button
                        type="button"
                        className={`bit-btn-outline ${isBusy('settings-detect-entry') ? 'is-loading' : ''}`}
                        disabled={isBusy('settings-detect-entry')}
                        onClick={handleDetectLocalEntry}
                      >
                        {isBusy('settings-detect-entry') && <span className="bit-spinner" />}
                        {isBusy('settings-detect-entry') ? L('扫描中...', 'Scanning...') : L('检测本机入口 (7890/7891)', 'Detect Local (7890/7891)')}
                      </button>
                      <button
                        type="button"
                        className={`bit-btn-outline ${testingEntry ? 'is-loading' : ''}`}
                        disabled={testingEntry}
                        onClick={handleTestDefaultEntry}
                      >
                        {testingEntry && <span className="bit-spinner" />}
                        {testingEntry ? L('检测中...', 'Testing...') : L('测试入口连通性', 'Test Relay')}
                      </button>
                    </div>
                  </div>
                  <div className="bit-field full">
                    <span className="bit-field-label">{L('代理入口订阅地址（仅存于本机加密存储，明文备份与诊断导出均自动排除）', 'Subscription URL (stored locally encrypted; excluded from plaintext exports & diagnostics)')}</span>
                    <div className="bit-inline-row is-wrap">
                      <input
                        type={showSubUrl ? 'text' : 'password'}
                        value={settings?.defaultProxySubscriptionUrl || ''}
                        onChange={(e) => setSettings(settings ? { ...settings, defaultProxySubscriptionUrl: e.target.value } : settings)}
                        placeholder="https://example.com/sub?token=..."
                      />
                      <button
                        type="button"
                        className="bit-btn-outline"
                        onClick={() => setShowSubUrl((v) => !v)}
                      >
                        {showSubUrl ? L('隐藏', 'Hide') : L('显示', 'Reveal')}
                      </button>
                      <button
                        type="button"
                        className={`bit-btn-primary ${fetchingSub ? 'is-loading' : ''}`}
                        disabled={fetchingSub}
                        onClick={handleFetchSubscription}
                      >
                        {fetchingSub && <span className="bit-spinner" />}
                        {fetchingSub ? L('拉取中...', 'Fetching...') : L('拉取订阅', 'Fetch')}
                      </button>
                    </div>
                  </div>
                  {subNodes.length > 0 && (
                    <div className="bit-field full">
                      <span className="bit-field-label">{L(`从订阅解析出的入口节点（共 ${subNodes.length} 个，点击切换）`, `Parsed Relay Nodes (${subNodes.length} found — select to apply)`)}</span>
                      <select
                        value=""
                        onChange={(e) => {
                          const idx = Number(e.target.value)
                          const node = subNodes[idx]
                          if (!node || !settings) return
                          setSettings({
                            ...settings,
                            defaultProxyEntryEnabled: true,
                            defaultProxyEntryType: node.type,
                            defaultProxyEntryHost: node.host,
                            defaultProxyEntryPort: node.port,
                            defaultProxyEntryUsername: node.username,
                            defaultProxyEntryPassword: node.password
                          })
                        }}
                      >
                        <option value="">{L('选择订阅节点作为前置入口...', 'Select a node as relay gateway...')}</option>
                        {subNodes.map((n, i) => (
                          <option key={`${n.host}:${n.port}:${i}`} value={i}>
                            {n.name} ({n.type.toUpperCase()}://{n.host}:{n.port})
                          </option>
                        ))}
                      </select>
                    </div>
                  )}
                  <div className="bit-field">
                    <span className="bit-field-label">{L('入口协议', 'Relay Protocol')}</span>
                    <select
                      value={settings?.defaultProxyEntryType || 'http'}
                      onChange={(e) => setSettings(settings ? { ...settings, defaultProxyEntryType: e.target.value as ProxyConfig['type'] } : settings)}
                    >
                      <option value="http">{L('HTTP（如 Clash 7890）', 'HTTP (e.g. Clash 7890)')}</option>
                      <option value="socks5">{L('SOCKS5（如 Clash 7891 / v2rayN 10808）', 'SOCKS5 (e.g. Clash 7891 / v2rayN 10808)')}</option>
                      <option value="https">HTTPS</option>
                    </select>
                  </div>
                  <div className="bit-field">
                    <span className="bit-field-label">{L('入口主机 : 端口', 'Relay Host : Port')}</span>
                    <div className="bit-inline-row">
                      <input
                        value={settings?.defaultProxyEntryHost || ''}
                        onChange={(e) => setSettings(settings ? { ...settings, defaultProxyEntryHost: e.target.value } : settings)}
                        placeholder={L('127.0.0.1 或中转服务器 IP', '127.0.0.1 or relay host')}
                      />
                      <input
                        style={{ width: '96px' }}
                        type="number"
                        value={settings?.defaultProxyEntryPort || ''}
                        onChange={(e) => setSettings(settings ? { ...settings, defaultProxyEntryPort: Number(e.target.value) } : settings)}
                        placeholder="7890"
                      />
                    </div>
                  </div>
                  <div className="bit-field">
                    <span className="bit-field-label">{L('入口用户名（选填）', 'Relay Username (Optional)')}</span>
                    <input
                      value={settings?.defaultProxyEntryUsername || ''}
                      onChange={(e) => setSettings(settings ? { ...settings, defaultProxyEntryUsername: e.target.value } : settings)}
                      placeholder={L('无鉴权留空', 'Leave blank if none')}
                    />
                  </div>
                  <div className="bit-field">
                    <span className="bit-field-label">{L('入口密码（选填）', 'Relay Password (Optional)')}</span>
                    <input
                      type="password"
                      value={settings?.defaultProxyEntryPassword || ''}
                      onChange={(e) => setSettings(settings ? { ...settings, defaultProxyEntryPassword: e.target.value } : settings)}
                      placeholder={L('无鉴权留空', 'Leave blank if none')}
                    />
                  </div>
                  {entryTestMsg && (
                    <div className="bit-field full">
                      <div
                        style={{
                          padding: '8px 12px',
                          borderRadius: '8px',
                          fontSize: '12px',
                          fontWeight: 600,
                          background: entryTestMsg.ok ? '#ecfdf5' : '#fef2f2',
                          color: entryTestMsg.ok ? '#059669' : '#dc2626',
                          border: `1px solid ${entryTestMsg.ok ? '#a7f3d0' : '#fecaca'}`
                        }}
                      >
                        {entryTestMsg.text}
                      </div>
                    </div>
                  )}
                  <div className="bit-field full">
                    <div className="bit-inline-row">
                      <button
                        className={`bit-btn-primary ${isBusy('settings-save-entry') ? 'is-loading' : ''}`}
                        disabled={isBusy('settings-save-entry')}
                        onClick={() => saveSettings('settings-save-entry')}
                      >
                        {isBusy('settings-save-entry') ? <span className="bit-spinner" /> : <Save size={14} />}
                        {isBusy('settings-save-entry') ? L('保存中...', 'Saving...') : L('保存代理入口设置', 'Save Relay Settings')}
                      </button>
                      <span style={{ fontSize: '12px', color: 'var(--muted)' }}>
                        {L('链路：浏览器 → 本地桥接 → 默认代理入口 → 指纹目标代理 IP → 目标网站', 'Chain: Browser → Local Bridge → Relay Entry → Profile Proxy → Target Site')}
                      </span>
                    </div>
                  </div>
                </div>
              </div>

              <div>
                <div className="bit-section-heading">{L('隐私与默认启动策略', 'Privacy & Default Launch Policy')}</div>
                <div className="bit-form-card">
                  <div className="bit-field">
                    <span className="bit-field-label">{L('打开环境前强制检测代理与指纹一致性（防失效代理与硬件冲突）', 'Enforce Pre-Launch Proxy & Fingerprint Check')}</span>
                    <div className="bit-segmented">
                      <button
                        type="button"
                        className={`bit-seg-btn ${(settings?.verifyBeforeLaunch ?? true) ? 'active' : ''}`}
                        onClick={() => setSettings(settings ? { ...settings, verifyBeforeLaunch: true } : settings)}
                      >
                        {L('开启强制预检（推荐）', 'Enabled (Recommended)')}
                      </button>
                      <button
                        type="button"
                        className={`bit-seg-btn ${!(settings?.verifyBeforeLaunch ?? true) ? 'active' : ''}`}
                        onClick={() => setSettings(settings ? { ...settings, verifyBeforeLaunch: false } : settings)}
                      >
                        {L('关闭（仅按单窗口熔断）', 'Disabled')}
                      </button>
                    </div>
                  </div>
                  <div className="bit-field">
                    <span className="bit-field-label">{L('代理预检结果复用缓存（分钟，0 = 每次打开必实时重测）', 'Pre-Check Cache TTL (minutes, 0 = always probe live)')}</span>
                    <input
                      type="number"
                      min={0}
                      max={120}
                      value={settings?.verifyProxyCacheMinutes ?? 30}
                      onChange={(e) =>
                        setSettings(
                          settings
                            ? { ...settings, verifyProxyCacheMinutes: Math.max(0, Math.min(120, Number(e.target.value))) }
                            : settings
                        )
                      }
                    />
                  </div>
                  <div className="bit-field">
                    <span className="bit-field-label">{L('隐私启动模式（阻断后台同步与遥测流量）', 'Privacy Launch Mode (blocks background sync & telemetry)')}</span>
                    <div className="bit-segmented">
                      <button
                        type="button"
                        className={`bit-seg-btn ${(settings?.privacyMode ?? true) ? 'active' : ''}`}
                        onClick={() => setSettings(settings ? { ...settings, privacyMode: true } : settings)}
                      >
                        {L('开启（推荐）', 'On (Recommended)')}
                      </button>
                      <button
                        type="button"
                        className={`bit-seg-btn ${!(settings?.privacyMode ?? true) ? 'active' : ''}`}
                        onClick={() => setSettings(settings ? { ...settings, privacyMode: false } : settings)}
                      >
                        {L('关闭', 'Off')}
                      </button>
                    </div>
                  </div>
                  <div className="bit-field">
                    <span className="bit-field-label">{L('默认启动主页', 'Default Homepage')}</span>
                    <input
                      value={settings?.defaultHomepage || ''}
                      onChange={(e) => setSettings(settings ? { ...settings, defaultHomepage: e.target.value } : settings)}
                      placeholder="https://www.browserscan.net"
                    />
                  </div>
                  <div className="bit-field">
                    <span className="bit-field-label">{L('窗口启动内嵌环境信息页（首标签展示 IP/时区/硬件摘要）', 'Show Embedded Profile Info Start Page')}</span>
                    <div className="bit-segmented">
                      <button
                        type="button"
                        className={`bit-seg-btn ${settings?.showInfoStartPage ? 'active' : ''}`}
                        onClick={() => setSettings(settings ? { ...settings, showInfoStartPage: true } : settings)}
                      >
                        {L('开启信息首页', 'Show Start Page')}
                      </button>
                      <button
                        type="button"
                        className={`bit-seg-btn ${!settings?.showInfoStartPage ? 'active' : ''}`}
                        onClick={() => setSettings(settings ? { ...settings, showInfoStartPage: false } : settings)}
                      >
                        {L('关闭', 'Off')}
                      </button>
                    </div>
                  </div>
                  <div className="bit-field">
                    <span className="bit-field-label">{L('关闭主窗口时最小化到系统托盘（保持 Open API 后台常驻）', 'Minimize to System Tray on Close (keeps Open API running)')}</span>
                    <div className="bit-segmented">
                      <button
                        type="button"
                        className={`bit-seg-btn ${settings?.minimizeToTrayOnClose ? 'active' : ''}`}
                        onClick={() => setSettings(settings ? { ...settings, minimizeToTrayOnClose: true } : settings)}
                      >
                        {L('托盘驻留', 'Minimize to Tray')}
                      </button>
                      <button
                        type="button"
                        className={`bit-seg-btn ${!settings?.minimizeToTrayOnClose ? 'active' : ''}`}
                        onClick={() => setSettings(settings ? { ...settings, minimizeToTrayOnClose: false } : settings)}
                      >
                        {L('直接退出', 'Quit App')}
                      </button>
                    </div>
                  </div>
                  <div className="bit-field full">
                    <span className="bit-field-label">{L('默认浏览器路径（未注册真内核时的回退路径）', 'Fallback Browser Executable (when no native kernel is registered)')}</span>
                    <input
                      value={settings?.browserExecutable || ''}
                      onChange={(e) => setSettings(settings ? { ...settings, browserExecutable: e.target.value } : settings)}
                      placeholder={L('留空自动使用已注册的 C++ 反检测内核或系统 Chrome', 'Leave blank to auto-resolve registered C++ kernels or system Chrome')}
                    />
                  </div>
                  <div className="bit-field full">
                    <span className="bit-field-label">{L('外挂业务扩展目录（每行一个解压后的扩展目录路径）', 'External Unpacked Extension Paths (one folder per line)')}</span>
                    <textarea
                      value={(settings?.extensionPaths || []).join('\n')}
                      onChange={(e) =>
                        setSettings(
                          settings
                            ? { ...settings, extensionPaths: e.target.value.split('\n').map((s) => s.trim()).filter(Boolean) }
                            : settings
                        )
                      }
                      placeholder={L('例如：D:\\extensions\\my-helper', 'e.g. D:\\extensions\\my-helper')}
                    />
                  </div>
                  <div className="bit-field full">
                    <span className="bit-field-label">{L('便携加密保险箱密码（选填：填≥4位导出/恢复 ChaCha20-Poly1305 加密 .jpvault；留空则普通 JSON；备份含窗口配置与代理池）', 'Portable Vault Passphrase (optional, ≥4 chars encrypts/decrypts .jpvault with ChaCha20-Poly1305; blank = plain JSON)')}</span>
                    <div className="bit-inline-row" style={{ flexWrap: 'wrap' }}>
                      <input
                        type="password"
                        style={{ maxWidth: '240px' }}
                        value={vaultPassword}
                        onChange={(e) => setVaultPassword(e.target.value)}
                        placeholder={L('留空不加密，填 8 位以上密码启用 .jpvault v2 加密', 'Optional 8+ char passphrase for .jpvault v2')}
                      />
                      <button
                        className={`bit-btn-primary ${isBusy('settings-save') ? 'is-loading' : ''}`}
                        disabled={isBusy('settings-save')}
                        onClick={() => saveSettings('settings-save')}
                      >
                        {isBusy('settings-save') ? <span className="bit-spinner" /> : <Save size={14} />}
                        {isBusy('settings-save') ? L('保存中...', 'Saving...') : L('保存系统设置', 'Save Settings')}
                      </button>
                      <button
                        className={`bit-btn-outline ${isBusy('settings-export') ? 'is-loading' : ''}`}
                        disabled={isBusy('settings-export')}
                        onClick={exportBackup}
                      >
                        {isBusy('settings-export') ? <span className="bit-spinner" /> : <Download size={14} />}
                        {isBusy('settings-export') ? L('导出中...', 'Exporting...') : vaultPassword.trim() ? L('导出加密保险箱', 'Export Vault') : L('导出本地备份', 'Export Backup')}
                      </button>
                      <button
                        className={`bit-btn-outline ${isBusy('settings-import') ? 'is-loading' : ''}`}
                        disabled={isBusy('settings-import')}
                        onClick={importBackup}
                      >
                        {isBusy('settings-import') ? <span className="bit-spinner" /> : <Upload size={14} />}
                        {isBusy('settings-import') ? L('恢复中...', 'Restoring...') : L('恢复备份 / 保险箱', 'Restore Backup / Vault')}
                      </button>
                      <button
                        className={`bit-btn-outline ${isBusy('export-diag') ? 'is-loading' : ''}`}
                        disabled={isBusy('export-diag')}
                        onClick={handleExportDiagnostics}
                        title={L('一键导出零密码泄露的脱敏诊断支持包（含内存、内核与最近日志）', 'Export a redacted diagnostic bundle (zero passwords/tokens)')}
                      >
                        {isBusy('export-diag') ? <span className="bit-spinner" /> : <ShieldCheck size={14} />}
                        {isBusy('export-diag') ? L('生成中...', 'Generating...') : L('导出脱敏诊断包', 'Export Diagnostics')}
                      </button>
                    </div>
                  </div>
                </div>
              </div>

              <div>
                <div className="bit-section-heading">{L('全局页面翻译（所有环境窗口生效 · 快捷键 Ctrl+Shift+Y / Alt+T 或右键/悬浮球一键翻译）', 'Global Page Translation (All Profiles · Ctrl+Shift+Y / Alt+T)')}</div>
                <div className="bit-form-card">
                  <div className="bit-field">
                    <span className="bit-field-label">{L('全局页面翻译总开关', 'Enable Page Translation')}</span>
                    <div className="bit-segmented">
                      <button
                        type="button"
                        className={`bit-seg-btn ${(settings?.pageTranslateEnabled ?? true) ? 'active' : ''}`}
                        onClick={() => setSettings(settings ? { ...settings, pageTranslateEnabled: true } : settings)}
                      >
                        {L('开启', 'On')}
                      </button>
                      <button
                        type="button"
                        className={`bit-seg-btn ${!(settings?.pageTranslateEnabled ?? true) ? 'active' : ''}`}
                        onClick={() => setSettings(settings ? { ...settings, pageTranslateEnabled: false } : settings)}
                      >
                        {L('关闭', 'Off')}
                      </button>
                    </div>
                  </div>
                  <div className="bit-field">
                    <span className="bit-field-label">{L('打开外语网页时自动识别语言并翻译', 'Auto-Translate Foreign Pages')}</span>
                    <div className="bit-segmented">
                      <button
                        type="button"
                        className={`bit-seg-btn ${(settings?.pageTranslateAuto ?? true) ? 'active' : ''}`}
                        onClick={() => setSettings(settings ? { ...settings, pageTranslateAuto: true } : settings)}
                      >
                        {L('自动翻译', 'Auto')}
                      </button>
                      <button
                        type="button"
                        className={`bit-seg-btn ${!(settings?.pageTranslateAuto ?? true) ? 'active' : ''}`}
                        onClick={() => setSettings(settings ? { ...settings, pageTranslateAuto: false } : settings)}
                      >
                        {L('手动触发', 'Manual')}
                      </button>
                    </div>
                  </div>
                  <div className="bit-field">
                    <span className="bit-field-label">{L('默认显示模式', 'Display Mode')}</span>
                    <div className="bit-segmented">
                      <button
                        type="button"
                        className={`bit-seg-btn ${(settings?.pageTranslateMode || 'replace') === 'replace' ? 'active' : ''}`}
                        onClick={() => setSettings(settings ? { ...settings, pageTranslateMode: 'replace' } : settings)}
                      >
                        {L('整页替换', 'Replace')}
                      </button>
                      <button
                        type="button"
                        className={`bit-seg-btn ${settings?.pageTranslateMode === 'bilingual' ? 'active' : ''}`}
                        onClick={() => setSettings(settings ? { ...settings, pageTranslateMode: 'bilingual' } : settings)}
                      >
                        {L('双语对照', 'Bilingual')}
                      </button>
                    </div>
                  </div>
                  <div className="bit-field">
                    <span className="bit-field-label">{L('页面右下角悬浮翻译球（Shadow DOM 隔离）', 'Floating Translate Widget (Shadow DOM Isolated)')}</span>
                    <div className="bit-segmented">
                      <button
                        type="button"
                        className={`bit-seg-btn ${(settings?.pageTranslateShowFloating ?? true) ? 'active' : ''}`}
                        onClick={() => setSettings(settings ? { ...settings, pageTranslateShowFloating: true } : settings)}
                      >
                        {L('显示悬浮球', 'Show Widget')}
                      </button>
                      <button
                        type="button"
                        className={`bit-seg-btn ${!(settings?.pageTranslateShowFloating ?? true) ? 'active' : ''}`}
                        onClick={() => setSettings(settings ? { ...settings, pageTranslateShowFloating: false } : settings)}
                      >
                        {L('仅右键/快捷键', 'Shortcut Only')}
                      </button>
                    </div>
                  </div>
                  <div className="bit-field">
                    <span className="bit-field-label">{L('目标翻译语言', 'Target Language')}</span>
                    <select
                      value={settings?.pageTranslateTargetLang || 'zh-CN'}
                      onChange={(e) => setSettings(settings ? { ...settings, pageTranslateTargetLang: e.target.value } : settings)}
                    >
                      <option value="zh-CN">简体中文 (zh-CN)</option>
                      <option value="zh-TW">繁體中文 (zh-TW)</option>
                      <option value="en">English (en)</option>
                      <option value="ja">日本語 (ja)</option>
                      <option value="ko">한국어 (ko)</option>
                      <option value="de">Deutsch (de)</option>
                      <option value="fr">Français (fr)</option>
                      <option value="es">Español (es)</option>
                      <option value="ru">Русский (ru)</option>
                      <option value="pt">Português (pt)</option>
                      <option value="vi">Tiếng Việt (vi)</option>
                      <option value="th">ไทย (th)</option>
                    </select>
                  </div>
                  <div className="bit-field">
                    <span className="bit-field-label">{L('翻译引擎（Bing/Google 免费免 Key 且互相自动容灾）', 'Translation Engine (Bing / Google free with auto-failover)')}</span>
                    <select
                      value={settings?.pageTranslateEngine || 'bing'}
                      onChange={(e) =>
                        setSettings(
                          settings
                            ? { ...settings, pageTranslateEngine: e.target.value as 'google' | 'bing' | 'custom' }
                            : settings
                        )
                      }
                    >
                      <option value="bing">{L('Bing 翻译（推荐 · 免费稳定直连 + Google 兜底）', 'Bing Translate (Recommended · Free + Google Fallback)')}</option>
                      <option value="google">{L('Google 翻译（免费 · 优先走前置代理 + Bing 兜底）', 'Google Translate (Free · Relay-Aware + Bing Fallback)')}</option>
                      <option value="custom">{L('自定义 OpenAI 兼容 API（DeepSeek / OpenAI / Ollama）', 'Custom OpenAI-Compatible API (DeepSeek / OpenAI / Ollama)')}</option>
                    </select>
                  </div>
                  {settings?.pageTranslateEngine === 'custom' && (
                    <>
                      <div className="bit-field full">
                        <span className="bit-field-label">{L('自定义 Chat Completions API 地址', 'Custom Chat Completions API URL')}</span>
                        <input
                          value={settings?.pageTranslateCustomUrl || ''}
                          onChange={(e) => setSettings(settings ? { ...settings, pageTranslateCustomUrl: e.target.value } : settings)}
                          placeholder="https://api.openai.com/v1/chat/completions"
                        />
                      </div>
                      <div className="bit-field">
                        <span className="bit-field-label">{L('API Key（本地加密存储，不暴露给网页）', 'API Key (Encrypted locally, never exposed to pages)')}</span>
                        <input
                          type="password"
                          value={settings?.pageTranslateCustomKey || ''}
                          onChange={(e) => setSettings(settings ? { ...settings, pageTranslateCustomKey: e.target.value } : settings)}
                          placeholder="sk-..."
                        />
                      </div>
                      <div className="bit-field">
                        <span className="bit-field-label">{L('模型名称', 'Model Name')}</span>
                        <input
                          value={settings?.pageTranslateCustomModel || 'gpt-4o-mini'}
                          onChange={(e) => setSettings(settings ? { ...settings, pageTranslateCustomModel: e.target.value } : settings)}
                          placeholder="gpt-4o-mini / deepseek-chat"
                        />
                      </div>
                    </>
                  )}
                  <div className="bit-field full">
                    <div className="bit-inline-row" style={{ flexWrap: 'wrap' }}>
                      <button
                        type="button"
                        className={`bit-btn-primary ${isBusy('translate-save') ? 'is-loading' : ''}`}
                        disabled={isBusy('translate-save')}
                        onClick={() => saveSettings('translate-save')}
                      >
                        {isBusy('translate-save') ? <span className="bit-spinner" /> : <Save size={14} />}
                        {isBusy('translate-save') ? L('保存中...', 'Saving...') : L('保存翻译设置（已开窗口即时生效）', 'Save Translation Settings')}
                      </button>
                      <button
                        type="button"
                        className={`bit-btn-outline ${testingTranslate ? 'is-loading' : ''}`}
                        disabled={testingTranslate}
                        onClick={handleTestPageTranslate}
                      >
                        {testingTranslate ? <span className="bit-spinner" /> : <Globe2 size={14} />}
                        {testingTranslate ? L('测试中...', 'Testing...') : L('测试翻译引擎', 'Test Engine')}
                      </button>
                    </div>
                  </div>
                  {translateTestMsg && (
                    <div className="bit-field full">
                      <div
                        style={{
                          padding: '8px 12px',
                          borderRadius: '8px',
                          fontSize: '12px',
                          fontWeight: 600,
                          background: translateTestMsg.ok ? '#ecfdf5' : '#fef2f2',
                          color: translateTestMsg.ok ? '#059669' : '#dc2626',
                          border: `1px solid ${translateTestMsg.ok ? '#a7f3d0' : '#fecaca'}`
                        }}
                      >
                        {translateTestMsg.text}
                      </div>
                    </div>
                  )}
                </div>
              </div>

              <div>
                <div className="bit-section-heading">{L('全局书签栏管理（启动 Chromium 指纹窗口时自动同步到书签栏）', 'Global Bookmarks Bar (Auto-synced to Chromium Profiles)')}</div>
                <div className="bit-form-card">
                  <div className="bit-field full">
                    <div className="bit-inline-row">
                      <input
                        style={{ maxWidth: '200px' }}
                        value={newBmName}
                        onChange={(e) => setNewBmName(e.target.value)}
                        placeholder={L('书签名称（如 BrowserScan）', 'Bookmark title (e.g. BrowserScan)')}
                      />
                      <input
                        value={newBmUrl}
                        onChange={(e) => setNewBmUrl(e.target.value)}
                        placeholder="https://www.browserscan.net/"
                      />
                      <button
                        type="button"
                        className={`bit-btn-primary ${isBusy('bm-add') ? 'is-loading' : ''}`}
                        disabled={isBusy('bm-add')}
                        onClick={() =>
                          withBusy('bm-add', L('正在保存全局书签...', 'Saving bookmark...'), async () => {
                            if (!settings || !newBmName.trim() || !newBmUrl.trim()) {
                              notify(L('请填写书签名称和网址', 'Please enter bookmark title and URL'), 'error')
                              return
                            }
                            const normalizedUrl = /^https?:\/\//i.test(newBmUrl.trim())
                              ? newBmUrl.trim()
                              : `https://${newBmUrl.trim()}`
                            const nextBms: BookmarkItem[] = [
                              ...(settings.bookmarks || []),
                              { name: newBmName.trim(), url: normalizedUrl }
                            ]
                            const saved = await window.jiePower.updateSettings({ ...settings, bookmarks: nextBms })
                            setSettings(saved)
                            setSavedSettingsJson(JSON.stringify(saved))
                            setNewBmName('')
                            setNewBmUrl('')
                            notify(L('已添加全局书签并保存', 'Bookmark added'), 'ok')
                          })
                        }
                      >
                        <Plus size={14} /> {L('添加书签', 'Add Bookmark')}
                      </button>
                    </div>
                  </div>
                  {(settings?.bookmarks?.length ?? 0) > 0 && (
                    <div className="bit-field full">
                      <div className="bit-chip-row">
                        {(settings?.bookmarks || []).map((bm, idx) => (
                          <span key={`${bm.url}-${idx}`} className="bit-url-chip">
                            <strong>{bm.name}</strong>
                            <span className="bit-url-chip-url" title={bm.url}>{bm.url}</span>
                            <button
                              type="button"
                              className="bit-url-chip-del"
                              aria-label={L('删除书签', 'Remove bookmark')}
                              onClick={() =>
                                withBusy(`bm-del:${idx}`, L('正在删除书签...', 'Deleting bookmark...'), async () => {
                                  if (!settings) return
                                  const nextBms = (settings.bookmarks || []).filter((_, i) => i !== idx)
                                  const saved = await window.jiePower.updateSettings({ ...settings, bookmarks: nextBms })
                                  setSettings(saved)
                                  setSavedSettingsJson(JSON.stringify(saved))
                                  notify(L('已删除书签', 'Bookmark removed'), 'ok')
                                })
                              }
                            >
                              <X size={12} />
                            </button>
                          </span>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              </div>

              <div>
                <div className="bit-section-heading">{L('分组与标签预设管理', 'Group & Tag Presets')}</div>
                <div className="bit-form-card">
                  <div className="bit-field">
                    <span className="bit-field-label">{L('窗口分组选项', 'Profile Groups')}</span>
                    <div className="bit-inline-row">
                      <input
                        value={newSettingsGroup}
                        onChange={(e) => setNewSettingsGroup(e.target.value)}
                        placeholder={L('输入新分组名，如 跨境店铺', 'New group name, e.g. Storefront')}
                      />
                      <button
                        type="button"
                        className="bit-btn-outline"
                        disabled={!newSettingsGroup.trim() || isBusy('opt-group-add')}
                        onClick={() =>
                          withBusy('opt-group-add', L('正在新增分组...', 'Adding group...'), async () => {
                            if (!settings) return
                            const v = newSettingsGroup.trim()
                            const next = Array.from(new Set([...(settings.groupOptions || ['默认分组']), v]))
                            const saved = await window.jiePower.updateSettings({ ...settings, groupOptions: next })
                            setSettings(saved)
                            setSavedSettingsJson(JSON.stringify(saved))
                            setNewSettingsGroup('')
                            notify(L(`已新增分组：${v}`, `Added group: ${v}`), 'ok')
                          })
                        }
                      >
                        <Plus size={13} /> {L('添加', 'Add')}
                      </button>
                    </div>
                    <div style={{ display: 'flex', flexWrap: 'wrap', gap: '6px', marginTop: '6px' }}>
                      {(settings?.groupOptions || ['默认分组']).map((g) => (
                        <span key={g} className="bit-group-tag" style={{ display: 'inline-flex', alignItems: 'center', gap: '5px' }}>
                          {g}
                          {g !== '默认分组' && (
                            <button
                              type="button"
                              style={{ border: 0, background: 'transparent', color: '#dc2626', cursor: 'pointer', padding: 0, display: 'inline-flex' }}
                              onClick={() =>
                                withBusy(`opt-group-del:${g}`, L('正在移除分组选项...', 'Removing group...'), async () => {
                                  if (!settings) return
                                  const next = (settings.groupOptions || []).filter((x) => x !== g)
                                  const saved = await window.jiePower.updateSettings({
                                    ...settings,
                                    groupOptions: next.length ? next : ['默认分组']
                                  })
                                  setSettings(saved)
                                  setSavedSettingsJson(JSON.stringify(saved))
                                  notify(L(`已移除分组预设：${g}`, `Removed group preset: ${g}`), 'ok')
                                })
                              }
                            >
                              <X size={11} />
                            </button>
                          )}
                        </span>
                      ))}
                    </div>
                  </div>
                  <div className="bit-field">
                    <span className="bit-field-label">{L('快捷标签选项', 'Quick Tags')}</span>
                    <div className="bit-inline-row">
                      <input
                        value={newSettingsTag}
                        onChange={(e) => setNewSettingsTag(e.target.value)}
                        placeholder={L('输入新标签名，如 主号 / 高风控', 'New tag, e.g. Primary / QA')}
                      />
                      <button
                        type="button"
                        className="bit-btn-outline"
                        disabled={!newSettingsTag.trim() || isBusy('opt-tag-add')}
                        onClick={() =>
                          withBusy('opt-tag-add', L('正在新增标签...', 'Adding tag...'), async () => {
                            if (!settings) return
                            const v = newSettingsTag.trim()
                            const next = Array.from(new Set([...(settings.tagOptions || []), v]))
                            const saved = await window.jiePower.updateSettings({ ...settings, tagOptions: next })
                            setSettings(saved)
                            setSavedSettingsJson(JSON.stringify(saved))
                            setNewSettingsTag('')
                            notify(L(`已新增标签：${v}`, `Added tag: ${v}`), 'ok')
                          })
                        }
                      >
                        <Plus size={13} /> {L('添加', 'Add')}
                      </button>
                    </div>
                    <div style={{ display: 'flex', flexWrap: 'wrap', gap: '6px', marginTop: '6px' }}>
                      {(settings?.tagOptions || []).map((t) => (
                        <span key={t} className="bit-tag-mini" style={{ maxWidth: 'none', padding: '2px 7px', fontSize: '11px', gap: '4px' }}>
                          {t}
                          <button
                            type="button"
                            style={{ border: 0, background: 'transparent', color: '#dc2626', cursor: 'pointer', padding: 0, display: 'inline-flex' }}
                            onClick={() =>
                              withBusy(`opt-tag-del:${t}`, L('正在移除标签选项...', 'Removing tag...'), async () => {
                                if (!settings) return
                                const next = (settings.tagOptions || []).filter((x) => x !== t)
                                const saved = await window.jiePower.updateSettings({ ...settings, tagOptions: next })
                                setSettings(saved)
                                setSavedSettingsJson(JSON.stringify(saved))
                                notify(L(`已移除标签预设：${t}`, `Removed tag preset: ${t}`), 'ok')
                              })
                            }
                          >
                            <X size={11} />
                          </button>
                        </span>
                      ))}
                    </div>
                  </div>
                </div>
              </div>

              <div>
                <div className="bit-section-heading">{L('存储空间与孤儿目录清理（海量 Profile 磁盘管理）', 'Disk Storage & Orphan Profile Cleanup')}</div>
                <div className="bit-form-card">
                  <div className="bit-field">
                    <span className="bit-field-label">{L('本地数据根目录', 'Local Data Directory')}</span>
                    <span style={{ fontSize: '12px', color: '#475569', wordBreak: 'break-all' }}>
                      {storageStats?.dataDir || L('加载中...', 'Loading...')}
                    </span>
                  </div>
                  <div className="bit-field">
                    <span className="bit-field-label">{L('磁盘占用概览', 'Storage Overview')}</span>
                    <div className="bit-inline-row" style={{ flexWrap: 'wrap', gap: '10px', fontSize: '12px' }}>
                      <span>
                        {L('Profile 缓存：', 'Profiles: ')}<strong>{storageStats ? formatBytes(storageStats.profilesBytes) : '...'}</strong>{L(`（${storageStats?.profileFolderCount ?? 0} 个目录）`, ` (${storageStats?.profileFolderCount ?? 0} dirs)`)}
                      </span>
                      <span>
                        {L('反检测内核：', 'Kernels: ')}<strong>{storageStats ? formatBytes(storageStats.kernelsBytes) : '...'}</strong>
                      </span>
                      <span style={{ color: (storageStats?.orphanFolderCount ?? 0) > 0 ? '#d97706' : '#059669' }}>
                        {L('孤儿目录：', 'Orphans: ')}<strong>{L(`${storageStats?.orphanFolderCount ?? 0} 个`, `${storageStats?.orphanFolderCount ?? 0}`)}</strong>
                        {(storageStats?.orphanBytes ?? 0) > 0 ? L(`（可释放 ${formatBytes(storageStats!.orphanBytes)}）`, ` (${formatBytes(storageStats!.orphanBytes)} reclaimable)`) : ''}
                      </span>
                    </div>
                  </div>
                  <div className="bit-field full">
                    <div className="bit-inline-row" style={{ flexWrap: 'wrap' }}>
                      <button
                        type="button"
                        className={`bit-btn-outline ${isBusy('storage-refresh') ? 'is-loading' : ''}`}
                        disabled={isBusy('storage-refresh')}
                        onClick={() =>
                          withBusy('storage-refresh', L('正在统计磁盘占用...', 'Calculating disk usage...'), async () => {
                            const stats = await window.jiePower.getStorageStats()
                            setStorageStats(stats)
                            notify(L(`磁盘统计已更新：Profile 共占 ${formatBytes(stats.profilesBytes)}`, `Storage updated: Profiles use ${formatBytes(stats.profilesBytes)}`), 'ok')
                          })
                        }
                      >
                        <RefreshCw size={13} className={isBusy('storage-refresh') ? 'bit-spin' : ''} /> {L('刷新统计', 'Refresh')}
                      </button>
                      <button
                        type="button"
                        className="bit-btn-outline"
                        disabled={!storageStats?.dataDir}
                        onClick={() => {
                          if (!storageStats?.dataDir) return
                          window.jiePower.openPathInExplorer(storageStats.dataDir).catch((err) => {
                            notify(errMsg(err, '打开数据目录失败', 'Failed to open data directory'), 'error')
                          })
                        }}
                      >
                        <ExternalLink size={13} /> {L('打开数据目录', 'Open Data Folder')}
                      </button>
                      <button
                        type="button"
                        className={`bit-btn-outline ${(storageStats?.orphanFolderCount ?? 0) > 0 ? 'danger' : ''} ${isBusy('storage-clean') ? 'is-loading' : ''}`}
                        disabled={isBusy('storage-clean') || (storageStats?.orphanFolderCount ?? 0) === 0}
                        onClick={() => {
                          const cnt = storageStats?.orphanFolderCount ?? 0
                          const bytes = storageStats?.orphanBytes ?? 0
                          setConfirmState({
                            title: L(`清理 ${cnt} 个孤儿 Profile 目录`, `Clean ${cnt} Orphan Profile Folders`),
                            message: L(
                              `将永久删除 ${cnt} 个已不存在于窗口列表与回收站的残留目录，预计释放 ${formatBytes(bytes)} 磁盘空间（不会触碰任何正常窗口或回收站数据）。确定清理吗？`,
                              `Permanently delete ${cnt} orphaned folders not linked to any active or binned profile (frees ~${formatBytes(bytes)}). Continue?`
                            ),
                            confirmText: L('确认清理', 'Clean Up'),
                            danger: true,
                            onConfirm: async () => {
                              await withBusy('storage-clean', L('正在清理孤儿 Profile 目录...', 'Cleaning orphan directories...'), async () => {
                                const res = await window.jiePower.cleanOrphanProfiles()
                                const stats = await window.jiePower.getStorageStats().catch(() => storageStats)
                                setStorageStats(stats)
                                notify(L(`已清理 ${res.removedCount} 个孤儿目录，释放 ${formatBytes(res.freedBytes)}`, `Cleaned ${res.removedCount} orphan folder(s), freed ${formatBytes(res.freedBytes)}`), 'ok')
                              })
                            }
                          })
                        }}
                      >
                        {isBusy('storage-clean') ? <span className="bit-spinner" /> : <Eraser size={13} />}
                        {isBusy('storage-clean') ? L('清理中...', 'Cleaning...') : L('一键清理孤儿目录', 'Clean Orphan Folders')}
                      </button>
                    </div>
                  </div>
                </div>
              </div>

              <div>
                <div className="bit-section-heading">{L('授权管理', 'License')}</div>
                <div className="bit-form-card">
                  <div className="bit-field full">
                    <div className="bit-inline-row" style={{ justifyContent: 'space-between', flexWrap: 'wrap' }}>
                      <span style={{ fontSize: '13px', fontWeight: 600 }}>
                        {L('当前状态：', 'Status: ')}
                        {license?.licenseKey === 'PERSONAL-LOCAL'
                          ? L('本机无限个人授权', 'Unlimited Local Personal License')
                          : `${license?.plan?.toUpperCase() || 'TRIAL'} ${L('授权', 'License')}`}
                        {license?.expiresAt ? L(` · 有效期至 ${license.expiresAt.slice(0, 10)}`, ` · Expires ${license.expiresAt.slice(0, 10)}`) : ''}
                      </span>
                      <div className="bit-inline-row">
                        {license?.deviceId && (
                          <button
                            type="button"
                            className="bit-btn-outline"
                            style={{ height: '24px', padding: '0 8px', fontSize: '11px' }}
                            title={L('点击复制本机硬件绑定 ID', 'Click to copy hardware device ID')}
                            onClick={() => {
                              void navigator.clipboard?.writeText(license.deviceId)
                              notify(L(`已复制硬件设备 ID：${license.deviceId}`, `Copied Device ID: ${license.deviceId}`), 'ok')
                            }}
                          >
                            <Copy size={11} /> {L('设备', 'Device')} {license.deviceId.slice(0, 14)}
                          </button>
                        )}
                        <span className="status-pill ok">{L(`有效 · 额度 ${environmentLimitLabel(license, uiLang)}`, `Active · Limit ${environmentLimitLabel(license, uiLang)}`)}</span>
                      </div>
                    </div>
                  </div>
                  <div className="bit-field full">
                    <span className="bit-field-label">{L('授权服务器地址', 'License Server URL')}</span>
                    <input
                      value={settings?.licenseServerUrl || ''}
                      onChange={(e) => setSettings(settings ? { ...settings, licenseServerUrl: e.target.value } : settings)}
                      placeholder="http://localhost:8787"
                    />
                  </div>
                  <div className="bit-field">
                    <span className="bit-field-label">{L('商业授权码', 'License Key')}</span>
                    <input value={licenseKeyInput} onChange={(e) => setLicenseKeyInput(e.target.value)} placeholder={license?.licenseKey || 'PERSONAL-LOCAL'} />
                  </div>
                  <div className="bit-field">
                    <span className="bit-field-label">{L('绑定邮箱', 'Account Email')}</span>
                    <input value={licenseEmailInput} onChange={(e) => setLicenseEmailInput(e.target.value)} placeholder={license?.userEmail || 'personal@local'} />
                  </div>
                  <div className="bit-field full">
                    <div className="bit-inline-row">
                      <button
                        className={`bit-btn-primary ${isBusy('license-activate') ? 'is-loading' : ''}`}
                        disabled={isBusy('license-activate')}
                        onClick={activateLicense}
                      >
                        {isBusy('license-activate') ? <span className="bit-spinner" /> : <KeyRound size={14} />}
                        {isBusy('license-activate') ? L('激活中...', 'Activating...') : L('激活授权', 'Activate')}
                      </button>
                      <button
                        className={`bit-btn-outline ${isBusy('license-validate') ? 'is-loading' : ''}`}
                        disabled={isBusy('license-validate')}
                        onClick={validateLicense}
                      >
                        {isBusy('license-validate') && <span className="bit-spinner" />}
                        {isBusy('license-validate') ? L('校验中...', 'Validating...') : L('在线校验', 'Validate')}
                      </button>
                      <button
                        className={`bit-btn-outline ${isBusy('license-reset') ? 'is-loading' : ''}`}
                        disabled={isBusy('license-reset')}
                        onClick={resetLocalLicense}
                      >
                        {isBusy('license-reset') ? <span className="bit-spinner" /> : <RotateCcw size={13} />}
                        {isBusy('license-reset') ? L('切换中...', 'Switching...') : L('切回本机无限授权', 'Use Local Personal')}
                      </button>
                    </div>
                  </div>
                </div>
              </div>
            </div>
          )}

          {activeNav === 'logs' && (() => {
            const levelCounts = {
              all: logs.length,
              info: logs.filter((l) => l.level === 'info').length,
              warn: logs.filter((l) => l.level === 'warn').length,
              error: logs.filter((l) => l.level === 'error').length
            }
            const filteredLogs = logs.filter((entry) => {
              if (logLevelFilter !== 'all' && entry.level !== logLevelFilter) return false
              const kw = logQuery.trim().toLowerCase()
              if (!kw) return true
              return (entry.message + ' ' + JSON.stringify(entry.context || {})).toLowerCase().includes(kw)
            })
            return (
              <>
                <div className="bit-toolbar">
                  <div className="bit-toolbar-left">
                    <div className="bit-segmented">
                      {(['all', 'info', 'warn', 'error'] as const).map((lvl) => (
                        <button
                          key={lvl}
                          type="button"
                          className={`bit-seg-btn ${logLevelFilter === lvl ? 'active' : ''}`}
                          onClick={() => setLogLevelFilter(lvl)}
                        >
                          {lvl === 'all' ? L(`全部 (${levelCounts.all})`, `ALL (${levelCounts.all})`) : `${lvl.toUpperCase()} (${levelCounts[lvl]})`}
                        </button>
                      ))}
                    </div>
                    <button
                      className={`bit-btn-outline ${isBusy('logs-refresh') ? 'is-loading' : ''}`}
                      disabled={isBusy('logs-refresh')}
                      onClick={() =>
                        withBusy('logs-refresh', L('正在刷新运行日志...', 'Refreshing logs...'), async () => {
                          const nextLogs = await window.jiePower.getDiagnosticsLogs().catch(() => [] as AppLogEntry[])
                          setLogs(nextLogs)
                          notify(L(`已刷新运行日志（共 ${nextLogs.length} 条）`, `Refreshed logs (${nextLogs.length} entries)`), 'ok')
                        })
                      }
                    >
                      <RefreshCw size={13} className={isBusy('logs-refresh') ? 'bit-spin' : ''} /> {isBusy('logs-refresh') ? L('刷新中', 'Refreshing') : L('刷新', 'Refresh')}
                    </button>
                    <button
                      className={`bit-btn-outline ${isBusy('logs-open') ? 'is-loading' : ''}`}
                      disabled={isBusy('logs-open')}
                      onClick={openLogs}
                    >
                      {isBusy('logs-open') ? <span className="bit-spinner" /> : <ExternalLink size={13} />}
                      {isBusy('logs-open') ? L('打开中...', 'Opening...') : L('打开日志文件', 'Open Log File')}
                    </button>
                    <button
                      className={`bit-btn-outline ${isBusy('export-diag') ? 'is-loading' : ''}`}
                      disabled={isBusy('export-diag')}
                      onClick={handleExportDiagnostics}
                      title={L('导出脱敏诊断支持包（自动剔除密码与订阅链接）', 'Export redacted diagnostics (strips passwords & URLs)')}
                    >
                      {isBusy('export-diag') ? <span className="bit-spinner" /> : <ShieldCheck size={13} />}
                      {isBusy('export-diag') ? L('生成中...', 'Generating...') : L('导出脱敏诊断包', 'Export Diagnostics')}
                    </button>
                    <button
                      className={`bit-btn-outline danger ${isBusy('logs-clear') ? 'is-loading' : ''}`}
                      disabled={isBusy('logs-clear') || logs.length === 0}
                      onClick={() => {
                        setConfirmState({
                          title: L('清空运行日志', 'Clear Diagnostic Logs'),
                          message: L('确认清空本地全部运行诊断日志吗？', 'Clear all local diagnostic log entries?'),
                          confirmText: L('清空日志', 'Clear Logs'),
                          danger: true,
                          onConfirm: async () => {
                            await withBusy('logs-clear', L('正在清空日志...', 'Clearing logs...'), async () => {
                              await window.jiePower.clearDiagnosticsLogs()
                              setLogs([])
                              notify(L('已清空全部运行日志', 'Cleared all diagnostic logs'), 'ok')
                            })
                          }
                        })
                      }}
                    >
                      {isBusy('logs-clear') ? <span className="bit-spinner" /> : <Trash2 size={13} />} {L('清空日志', 'Clear Logs')}
                    </button>
                  </div>
                  <div className="bit-toolbar-right">
                    <div className="bit-combo-search">
                      <div className="bit-combo-input-wrap">
                        <input
                          value={logQuery}
                          onChange={(e) => setLogQuery(e.target.value)}
                          placeholder={L('搜索日志关键词...', 'Search log messages...')}
                        />
                        {logQuery ? (
                          <button type="button" aria-label={L('清空搜索', 'Clear search')} style={{ border: 0, background: 'transparent', padding: 0, display: 'inline-flex', alignItems: 'center', color: '#64748b' }} onClick={() => setLogQuery('')}>
                            <X size={13} />
                          </button>
                        ) : (
                          <Search size={14} style={{ flexShrink: 0 }} />
                        )}
                      </div>
                    </div>
                  </div>
                </div>

                <div className="bit-table-scroll">
                  <div className="bit-log-head">
                    <span>{L('时间', 'Time')}</span>
                    <span>{L('级别', 'Level')}</span>
                    <span>{L('日志内容', 'Message')}</span>
                    <span>{L('附加信息', 'Context')}</span>
                  </div>
                  {filteredLogs.length === 0 ? (
                    <div className="bit-empty-state">
                      <div className="bit-empty-icon">
                        <FileText size={26} />
                      </div>
                      <h3>{L('暂无诊断运行日志', 'No diagnostic logs')}</h3>
                      <p>{L('启动、关闭浏览器窗口或执行代理检测后，系统运行诊断记录会自动归档在此处。', 'Profile launch/close events and proxy checks are logged here automatically.')}</p>
                      <button className="bit-btn-outline" onClick={openLogs}>
                        <ExternalLink size={14} /> {L('打开本地日志文件', 'Open Local Log File')}
                      </button>
                    </div>
                  ) : (
                    filteredLogs.map((entry) => (
                      <div
                        key={entry.id}
                        className="bit-log-row"
                        style={{ cursor: 'pointer' }}
                        title={L('点击复制该条日志详情', 'Click to copy log entry')}
                        onClick={() => {
                          const line = `[${entry.createdAt}] [${entry.level.toUpperCase()}] ${entry.message}${entry.context ? ' ' + JSON.stringify(entry.context) : ''}`
                          void navigator.clipboard?.writeText(line)
                          notify(L('已复制该条日志内容到剪贴板', 'Copied log entry to clipboard'), 'ok')
                        }}
                      >
                        <span style={{ color: 'var(--muted)' }}>{formatShortTime(entry.createdAt)}</span>
                        <span><span className={`bit-log-level ${entry.level}`}>{entry.level}</span></span>
                        <span style={{ color: '#0f172a', wordBreak: 'break-word' }}>{entry.message}</span>
                        <span style={{ color: 'var(--muted)', fontFamily: 'Consolas, monospace', fontSize: '11px', wordBreak: 'break-all' }}>
                          {entry.context ? JSON.stringify(entry.context) : '-'}
                        </span>
                      </div>
                    ))
                  )}
                </div>
              </>
            )
          })()}
        </section>
      </main>

      {/* BitBrowser-Style Edit/Create Window Modal */}
      {draft && (
        <BitEditorModal
          uiLang={uiLang}
          draft={draft}
          setDraft={setDraft}
          seqNumber={draftIndex}
          cookieText={draftCookieText}
          setCookieText={setDraftCookieText}
          settings={settings}
          setSettings={(next) => {
            setSettings(next)
            if (next) setSavedSettingsJson(JSON.stringify(next))
          }}
          allGroups={allGroups}
          kernels={kernels}
          presets={presets}
          proxyPool={proxyPool}
          onClose={requestCloseDraft}
          onSave={saveDraft}
          saving={isBusy('save-draft')}
          regenerating={isBusy('regen-fp')}
          onRegenerate={() =>
            void withBusy('regen-fp', L('正在重新生成随机指纹...', 'Regenerating random fingerprint...'), async () => {
              const targetOs =
                draft.fingerprint?.os === 'macos'
                  ? 'macos'
                  : (draft.fingerprint?.platformVersion || '').startsWith('10.')
                    ? 'windows10'
                    : 'windows11'
              const fp = await window.jiePower.generateFingerprint(targetOs)
              setDraft({ ...draft, fingerprint: fp })
              notify(L('已生成新的随机设备指纹', 'Generated new random device fingerprint'), 'ok')
            })
          }
        />
      )}

      {/* Batch Import Proxy Modal */}
      {proxyImportOpen && (
        <div className="bit-modal-backdrop" onClick={() => setProxyImportOpen(false)}>
          <section role="dialog" aria-modal="true" className="bit-editor-modal bit-dialog-modal" style={{ width: 'min(620px, 94vw)', height: 'auto', maxHeight: '86vh' }} onClick={(e) => e.stopPropagation()}>
            <header className="bit-editor-header">
              <div className="bit-editor-title">{L('批量导入代理 IP', 'Batch Import Proxies')}</div>
              <button className="bit-more-btn" aria-label={L('关闭', 'Close')} onClick={() => setProxyImportOpen(false)}><X size={18} /></button>
            </header>
            <div style={{ padding: '18px 22px', display: 'flex', flexDirection: 'column', gap: '14px', overflowY: 'auto' }}>
              <div className="bit-field">
                <span className="bit-field-label">{L('无协议前缀时的默认协议', 'Default protocol when scheme is omitted')}</span>
                <div className="bit-segmented">
                  {(['socks5', 'http', 'https'] as const).map((proto) => (
                    <button
                      key={proto}
                      type="button"
                      className={`bit-seg-btn ${proxyImportType === proto ? 'active' : ''}`}
                      onClick={() => setProxyImportType(proto)}
                    >
                      {proto.toUpperCase()}
                    </button>
                  ))}
                </div>
              </div>
              <div className="bit-field">
                <span className="bit-field-label">
                  <span>{L('代理列表（每行一条）', 'Proxy List (one per line)')}</span>
                  <span className="bit-char-count">
                    {L(
                      `已输入 ${proxyImportText.split('\n').filter((l) => l.trim() && !l.trim().startsWith('#')).length} 条`,
                      `${proxyImportText.split('\n').filter((l) => l.trim() && !l.trim().startsWith('#')).length} lines`
                    )}
                  </span>
                </span>
                <textarea
                  style={{ minHeight: '180px', fontFamily: 'Consolas, monospace', fontSize: '12px' }}
                  value={proxyImportText}
                  onChange={(e) => setProxyImportText(e.target.value)}
                  placeholder={L(
                    '支持混合格式，每行一条：\nsocks5://user:pass@203.0.113.10:1080\nhttp://user:pass@198.51.100.20:8080\n203.0.113.10:1080:user:pass\n203.0.113.10:1080',
                    'Supports mixed formats, one per line:\nsocks5://user:pass@203.0.113.10:1080\nhttp://user:pass@198.51.100.20:8080\n203.0.113.10:1080:user:pass\n203.0.113.10:1080'
                  )}
                />
              </div>
            </div>
            <footer className="bit-editor-footer">
              <span style={{ fontSize: '12px', color: 'var(--muted)' }}>{L('自动去重已存在的相同网关与账号', 'Duplicates with identical host, port & user are skipped automatically')}</span>
              <div className="bit-inline-row">
                <button className="bit-btn-outline" style={{ height: '34px', padding: '0 16px' }} onClick={() => setProxyImportOpen(false)}>{L('取消', 'Cancel')}</button>
                <button
                  className={`bit-btn-primary ${isBusy('proxy-import') ? 'is-loading' : ''}`}
                  style={{ padding: '0 20px' }}
                  disabled={isBusy('proxy-import')}
                  onClick={handleImportProxyPool}
                >
                  {isBusy('proxy-import') && <span className="bit-spinner" />}
                  {isBusy('proxy-import') ? L('导入中...', 'Importing...') : L('确认导入', 'Import')}
                </button>
              </div>
            </footer>
          </section>
        </div>
      )}

      {/* Batch Create Environments Modal */}
      {batchCreateOpen && (
        <div className="bit-modal-backdrop" onClick={() => setBatchCreateOpen(false)}>
          <section role="dialog" aria-modal="true" className="bit-editor-modal bit-dialog-modal" style={{ width: 'min(560px, 94vw)', height: 'auto', maxHeight: '88vh' }} onClick={(e) => e.stopPropagation()}>
            <header className="bit-editor-header">
              <div className="bit-editor-title">{L('批量创建独立指纹窗口', 'Batch Create Fingerprint Profiles')}</div>
              <button className="bit-more-btn" aria-label={L('关闭', 'Close')} onClick={() => setBatchCreateOpen(false)}><X size={18} /></button>
            </header>
            <div style={{ padding: '18px 22px', display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '14px', overflowY: 'auto' }}>
              <div className="bit-field">
                <span className="bit-field-label">{L('创建数量（1~500）', 'Count (1–500)')}</span>
                <input type="number" min={1} max={500} value={batchCount} onChange={(e) => setBatchCount(Math.max(1, Math.min(500, Number(e.target.value) || 1)))} />
              </div>
              <div className="bit-field">
                <span className="bit-field-label">{L('窗口名称前缀', 'Profile Name Prefix')}</span>
                <input value={batchPrefix} onChange={(e) => setBatchPrefix(e.target.value)} placeholder={L('如 店铺 / TikTok', 'e.g. Shop / TikTok')} />
              </div>
              <div className="bit-field">
                <span className="bit-field-label">{L('所属分组', 'Group')}</span>
                <select value={batchGroup} onChange={(e) => setBatchGroup(e.target.value)}>
                  {allGroups.map((g) => <option key={g} value={g}>{g}</option>)}
                </select>
              </div>
              <div className="bit-field">
                <span className="bit-field-label">{L('操作系统画像', 'OS Persona')}</span>
                <select value={batchOs} onChange={(e) => setBatchOs(e.target.value as 'windows' | 'windows11' | 'windows10' | 'macos')}>
                  <option value="windows">{L('Windows 10 / 11 随机混配', 'Windows 10 / 11 (Mixed)')}</option>
                  <option value="windows11">Windows 11</option>
                  <option value="windows10">Windows 10</option>
                  <option value="macos">macOS Sonoma</option>
                </select>
              </div>
              <div className="bit-field">
                <span className="bit-field-label">{L('反检测内核引擎', 'Antidetect Engine')}</span>
                <select value={batchEngine} onChange={(e) => setBatchEngine(e.target.value as 'chromium' | 'firefox')}>
                  <option value="chromium">Fingerprint Chromium 148</option>
                  <option value="firefox">Camoufox 159 (Firefox)</option>
                </select>
              </div>
              {(() => {
                const usedSet = new Set(
                  environments
                    .filter((e) => e.proxy.enabled && e.proxy.host)
                    .map((e) => `${e.proxy.type}:${e.proxy.host}:${e.proxy.port}:${e.proxy.username || ''}`)
                )
                const unusedPoolCount = proxyPool.filter(
                  (p) => p.status !== 'error' && !usedSet.has(`${p.type}:${p.host}:${p.port}:${p.username || ''}`)
                ).length
                const willCollide = batchUseProxyPool && batchCount > unusedPoolCount
                return (
                  <>
                    <div className="bit-field">
                      <span className="bit-field-label">
                        {L(
                          `代理池分配（未用 ${unusedPoolCount} / 共 ${proxyPool.length} 条）`,
                          `Proxy Pool (${unusedPoolCount} unused / ${proxyPool.length} total)`
                        )}
                      </span>
                      <div className="bit-segmented">
                        <button type="button" className={`bit-seg-btn ${batchUseProxyPool ? 'active' : ''}`} onClick={() => setBatchUseProxyPool(true)}>{L('自动分配', 'Auto Assign')}</button>
                        <button type="button" className={`bit-seg-btn ${!batchUseProxyPool ? 'active' : ''}`} onClick={() => setBatchUseProxyPool(false)}>{L('直连', 'Direct')}</button>
                      </div>
                    </div>
                    {willCollide && (
                      <div className="bit-field full">
                        <div style={{ padding: '8px 12px', borderRadius: '8px', background: '#fffbeb', border: '1px solid #fde68a', color: '#92400e', fontSize: '12px', lineHeight: 1.5 }}>
                          {uiLang === 'en-US' ? (
                            <>IP Collision Warning: only <strong>{unusedPoolCount}</strong> unused healthy proxies are available; creating <strong>{batchCount}</strong> profiles will reuse existing IPs. Reduce the count or import more proxies first.</>
                          ) : (
                            <>防撞车提示：当前代理池仅有 <strong>{unusedPoolCount}</strong> 条未使用健康代理，本次创建 <strong>{batchCount}</strong> 个窗口将导致超出部分复用已有 IP。建议减少数量或先在「代理 IP」导入更多节点。</>
                          )}
                        </div>
                      </div>
                    )}
                  </>
                )
              })()}
            </div>
            <footer className="bit-editor-footer">
              <span style={{ fontSize: '12px', color: 'var(--muted)' }}>{L('每个窗口自动生成独立确定性 Seed 与硬件画像', 'Each profile receives a unique deterministic Seed & hardware persona')}</span>
              <div className="bit-inline-row">
                <button className="bit-btn-outline" style={{ height: '34px', padding: '0 16px' }} onClick={() => setBatchCreateOpen(false)}>{L('取消', 'Cancel')}</button>
                <button
                  className={`bit-btn-primary ${isBusy('batch-create') ? 'is-loading' : ''}`}
                  style={{ padding: '0 20px' }}
                  disabled={isBusy('batch-create')}
                  onClick={() =>
                    withBusy('batch-create', L(`正在批量生成 ${batchCount} 个独立指纹窗口...`, `Creating ${batchCount} profiles...`), async () => {
                      const n = await window.jiePower.batchCreateEnvironments({
                        count: batchCount,
                        prefix: batchPrefix,
                        group: batchGroup,
                        os: batchOs,
                        engineType: batchEngine,
                        useProxyPool: batchUseProxyPool
                      })
                      setBatchCreateOpen(false)
                      await refresh()
                      notify(L(`已批量创建 ${n} 个独立指纹窗口`, `Created ${n} fingerprint profiles`), 'ok')
                    })
                  }
                >
                  {isBusy('batch-create') && <span className="bit-spinner" />}
                  {isBusy('batch-create') ? L('创建中...', 'Creating...') : L(`立即创建 ${batchCount} 个`, `Create ${batchCount}`)}
                </button>
              </div>
            </footer>
          </section>
        </div>
      )}

      {/* CSV Import / Export Modal */}
      {csvModalOpen && (
        <div className="bit-modal-backdrop" onClick={() => setCsvModalOpen(false)}>
          <section role="dialog" aria-modal="true" className="bit-editor-modal bit-dialog-modal" style={{ width: 'min(680px, 94vw)', height: 'auto', maxHeight: '86vh' }} onClick={(e) => e.stopPropagation()}>
            <header className="bit-editor-header">
              <div className="bit-editor-title">{L('CSV 批量导入 / 导出窗口', 'CSV Batch Import / Export')}</div>
              <button className="bit-more-btn" aria-label={L('关闭', 'Close')} onClick={() => setCsvModalOpen(false)}><X size={18} /></button>
            </header>
            <div style={{ padding: '18px 22px', display: 'flex', flexDirection: 'column', gap: '12px', overflowY: 'auto' }}>
              <div className="bit-inline-row is-wrap" style={{ justifyContent: 'space-between' }}>
                <span style={{ fontSize: '12px', color: 'var(--muted)', flex: '1 1 260px' }}>
                  {L('表头支持：', 'Columns: ')}name, group, platform, homepage, proxyType, proxyHost, proxyPort, proxyUsername, proxyPassword, accountUsername, accountPassword, twoFactorSecret, notes
                </span>
                <div className="bit-inline-row" style={{ flexShrink: 0 }}>
                  <button
                    className="bit-btn-outline"
                    style={{ height: '30px' }}
                    onClick={() => {
                      setCsvText(
                        uiLang === 'en-US'
                          ? 'name,group,platform,homepage,proxyType,proxyHost,proxyPort,proxyUsername,proxyPassword,accountUsername,accountPassword,twoFactorSecret,notes\nSample-1,Default,Google,https://www.browserscan.net,socks5,203.0.113.10,1080,user1,pass1,user@example.com,pwd123,,Sample import'
                          : 'name,group,platform,homepage,proxyType,proxyHost,proxyPort,proxyUsername,proxyPassword,accountUsername,accountPassword,twoFactorSecret,notes\n示例窗口-1,默认分组,Google,https://www.browserscan.net,socks5,203.0.113.10,1080,user1,pass1,user@example.com,pwd123,,测试导入'
                      )
                    }}
                  >
                    {L('填入模板', 'Insert Template')}
                  </button>
                  <button
                    className={`bit-btn-outline ${isBusy('csv-export') ? 'is-loading' : ''}`}
                    style={{ height: '30px' }}
                    disabled={isBusy('csv-export')}
                    onClick={() =>
                      withBusy('csv-export', L('正在导出全部窗口 CSV...', 'Exporting profiles to CSV...'), async () => {
                        const csv = await window.jiePower.exportEnvironmentsCsv()
                        setCsvText(csv)
                        navigator.clipboard?.writeText(csv)
                        notify(L('已导出全部窗口 CSV 到下方并复制到剪贴板', 'Exported profiles CSV below & copied to clipboard'), 'ok')
                      })
                    }
                  >
                    <Download size={13} /> {L('导出当前窗口', 'Export Profiles')}
                  </button>
                </div>
              </div>
              <textarea
                style={{ minHeight: '220px', fontFamily: 'Consolas, monospace', fontSize: '12px' }}
                value={csvText}
                onChange={(e) => setCsvText(e.target.value)}
                placeholder={L('粘贴 CSV 内容（第一行为表头）后点击右下角「导入 CSV」...', 'Paste CSV content (first row must be headers), then click "Import CSV"...')}
              />
            </div>
            <footer className="bit-editor-footer">
              <span style={{ fontSize: '12px', color: 'var(--muted)' }}>{L('可直接粘贴 Excel 另存为 CSV 的文本内容', 'Compatible with CSV exported directly from Excel / Google Sheets')}</span>
              <div className="bit-inline-row">
                <button className="bit-btn-outline" style={{ height: '34px', padding: '0 16px' }} onClick={() => setCsvModalOpen(false)}>{L('关闭', 'Close')}</button>
                <button
                  className={`bit-btn-primary ${isBusy('csv-import') ? 'is-loading' : ''}`}
                  style={{ padding: '0 20px' }}
                  disabled={isBusy('csv-import') || !csvText.trim()}
                  onClick={() =>
                    withBusy('csv-import', L('正在解析并批量导入 CSV...', 'Parsing and importing CSV...'), async () => {
                      try {
                        const res = await window.jiePower.importEnvironmentsCsv(csvText)
                        setCsvModalOpen(false)
                        setCsvText('')
                        await refresh()
                        notify(L(`CSV 导入完成：成功 ${res.imported} 个，跳过 ${res.skipped} 个`, `CSV imported: ${res.imported} added, ${res.skipped} skipped`), 'ok')
                      } catch (err) {
                        notify(errMsg(err, 'CSV 导入失败', 'CSV import failed'), 'error')
                      }
                    })
                  }
                >
                  {isBusy('csv-import') && <span className="bit-spinner" />}
                  {isBusy('csv-import') ? L('导入中...', 'Importing...') : L('导入 CSV', 'Import CSV')}
                </button>
              </div>
            </footer>
          </section>
        </div>
      )}

      {/* Custom Confirm Dialog (replaces native window.confirm) */}
      {confirmState && (
        <div className="bit-modal-backdrop confirm-layer" onClick={() => setConfirmState(null)}>
          <section role="dialog" aria-modal="true" className="bit-editor-modal bit-dialog-modal" style={{ width: 'min(420px, 92vw)', height: 'auto' }} onClick={(e) => e.stopPropagation()}>
            <header className="bit-editor-header">
              <div className="bit-editor-title">{confirmState.title}</div>
              <button className="bit-more-btn" aria-label={L('关闭', 'Close')} onClick={() => setConfirmState(null)}><X size={16} /></button>
            </header>
            <div style={{ padding: '18px 22px', fontSize: '13px', lineHeight: 1.65, color: '#334155' }}>
              {confirmState.message}
            </div>
            <footer className="bit-editor-footer">
              <span />
              <div className="bit-inline-row">
                <button className="bit-btn-outline" style={{ padding: '0 16px' }} onClick={() => setConfirmState(null)}>{L('取消', 'Cancel')}</button>
                <button
                  className={confirmState.danger ? 'bit-btn-danger' : 'bit-btn-primary'}
                  style={{ padding: '0 18px' }}
                  onClick={async () => {
                    const fn = confirmState.onConfirm
                    setConfirmState(null)
                    await fn()
                  }}
                >
                  {confirmState.confirmText || L('确认', 'Confirm')}
                </button>
              </div>
            </footer>
          </section>
        </div>
      )}

      {/* Edit Pool Proxy Modal */}
      {editingProxy && (
        <div className="bit-modal-backdrop" onClick={() => setEditingProxy(null)}>
          <section role="dialog" aria-modal="true" className="bit-editor-modal bit-dialog-modal" style={{ width: 'min(520px, 94vw)', height: 'auto', maxHeight: '88vh' }} onClick={(e) => e.stopPropagation()}>
            <header className="bit-editor-header">
              <div className="bit-editor-title">{L('编辑代理池节点', 'Edit Pool Proxy')}</div>
              <button className="bit-more-btn" aria-label={L('关闭', 'Close')} onClick={() => setEditingProxy(null)}><X size={18} /></button>
            </header>
            <div style={{ padding: '18px 22px', display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '12px', overflowY: 'auto' }}>
              <div className="bit-field">
                <span className="bit-field-label">{L('代理协议', 'Protocol')}</span>
                <select
                  value={editingProxy.type}
                  onChange={(e) => setEditingProxy({ ...editingProxy, type: e.target.value as ProxyConfig['type'] })}
                >
                  <option value="socks5">SOCKS5</option>
                  <option value="http">HTTP</option>
                  <option value="https">HTTPS</option>
                </select>
              </div>
              <div className="bit-field">
                <span className="bit-field-label">{L('端口', 'Port')}</span>
                <input
                  type="number"
                  min={1}
                  max={65535}
                  value={editingProxy.port || ''}
                  onChange={(e) => setEditingProxy({ ...editingProxy, port: Number(e.target.value) })}
                />
              </div>
              <div className="bit-field full">
                <span className="bit-field-label">{L('代理主机（IP 或域名）', 'Host (IP or domain)')}</span>
                <input
                  value={editingProxy.host}
                  onChange={(e) => setEditingProxy({ ...editingProxy, host: e.target.value })}
                />
              </div>
              <div className="bit-field">
                <span className="bit-field-label">{L('代理账号（选填）', 'Username (optional)')}</span>
                <input
                  value={editingProxy.username || ''}
                  onChange={(e) => setEditingProxy({ ...editingProxy, username: e.target.value })}
                />
              </div>
              <div className="bit-field">
                <span className="bit-field-label">{L('代理密码（选填）', 'Password (optional)')}</span>
                <input
                  type="password"
                  value={editingProxy.password || ''}
                  onChange={(e) => setEditingProxy({ ...editingProxy, password: e.target.value })}
                />
              </div>
            </div>
            <footer className="bit-editor-footer">
              <span style={{ fontSize: '12px', color: 'var(--muted)' }}>{L('修改网关或账密后将重置旧出口缓存', 'Changing host, port, or credentials clears cached exit IP')}</span>
              <div className="bit-inline-row">
                <button className="bit-btn-outline" style={{ height: '34px', padding: '0 16px' }} onClick={() => setEditingProxy(null)}>{L('取消', 'Cancel')}</button>
                <button
                  className={`bit-btn-primary ${isBusy('proxy-edit-save') ? 'is-loading' : ''}`}
                  style={{ padding: '0 20px' }}
                  disabled={isBusy('proxy-edit-save')}
                  onClick={handleSaveEditedProxy}
                >
                  {isBusy('proxy-edit-save') && <span className="bit-spinner" />}
                  {isBusy('proxy-edit-save') ? L('保存中...', 'Saving...') : L('保存修改', 'Save Changes')}
                </button>
              </div>
            </footer>
          </section>
        </div>
      )}

      {/* Visual Preflight & Pre-Launch Block Modal */}
      {preflightModal && (() => {
        const isBlocked = Boolean(preflightModal.blockReason)
        const issueChecks = preflightModal.result.checks.filter((c) => c.status !== 'ok')
        const passedChecks = preflightModal.result.checks.filter((c) => c.status === 'ok')
        const modalTitle = isBlocked
          ? preflightModal.blockKind === 'proxy'
            ? L(`代理连接异常 · ${preflightModal.envName}`, `Proxy Connection Issue · ${preflightModal.envName}`)
            : preflightModal.blockKind === 'fingerprint'
              ? L(`指纹配置冲突 · ${preflightModal.envName}`, `Fingerprint Conflict · ${preflightModal.envName}`)
              : L(`暂无法打开 · ${preflightModal.envName}`, `Cannot Launch · ${preflightModal.envName}`)
          : L(`启动前体检 · ${preflightModal.envName}`, `Pre-Launch Check · ${preflightModal.envName}`)
        return (
        <div className="bit-modal-backdrop" onClick={() => setPreflightModal(null)}>
          <section className="bit-editor-modal" style={{ width: 'min(560px, 94vw)', height: 'auto', maxHeight: '84vh' }} onClick={(e) => e.stopPropagation()}>
            <header className="bit-editor-header">
              <div className="bit-editor-title">{modalTitle}</div>
              <button className="bit-more-btn" aria-label={L('关闭', 'Close')} onClick={() => setPreflightModal(null)}><X size={16} /></button>
            </header>
            <div style={{ padding: '16px 22px', display: 'grid', gap: '10px', overflowY: 'auto' }}>
              {isBlocked && (
                <div style={{ padding: '12px 14px', borderRadius: '10px', background: '#fef2f2', border: '1px solid #fecaca', color: '#991b1b', fontSize: '13px', lineHeight: 1.6 }}>
                  <div style={{ fontWeight: 700, marginBottom: '4px' }}>
                    {L('为防止断网或 IP / 时区错配，已暂停打开此窗口', 'Launch paused to prevent network failure or IP / timezone mismatch')}
                  </div>
                  <div style={{ color: '#7f1d1d' }}>{translateBackendText(preflightModal.blockReason || '', uiLang)}</div>
                </div>
              )}
              {issueChecks.map((c) => (
                <div key={c.key} className="kernel-card" style={{ padding: '10px 14px', borderColor: c.status === 'error' ? '#fecaca' : '#fde68a' }}>
                  <div style={{ minWidth: 0 }}>
                    <div style={{ fontWeight: 650, fontSize: '13px', color: '#0f172a' }}>{translateBackendText(c.title, uiLang)}</div>
                    <div style={{ fontSize: '12px', color: '#475569', marginTop: '2px', wordBreak: 'break-word' }}>{translateBackendText(c.detail, uiLang)}</div>
                  </div>
                  <span className={`status-pill ${c.status === 'warn' ? 'warn' : 'error'}`}>
                    {c.status === 'warn' ? L('警告', 'Warn') : L('异常', 'Error')}
                  </span>
                </div>
              ))}
              {isBlocked && passedChecks.length > 0 && (
                <button
                  type="button"
                  className="bit-btn-outline"
                  style={{ height: '32px', justifyContent: 'space-between', padding: '0 12px', color: '#475569' }}
                  onClick={() => setShowPassedChecks((v) => !v)}
                >
                  <span>{L(`其余 ${passedChecks.length} 项环境检查均已通过（内核、指纹、目录等）`, `${passedChecks.length} other checks passed (kernel, fingerprint, data dir...)`)}</span>
                  <span>{showPassedChecks ? L('收起 ▴', 'Hide ▴') : L('展开查看 ▾', 'Show ▾')}</span>
                </button>
              )}
              {(!isBlocked || showPassedChecks) && passedChecks.map((c) => (
                <div key={c.key} className="kernel-card" style={{ padding: '10px 14px' }}>
                  <div style={{ minWidth: 0 }}>
                    <div style={{ fontWeight: 650, fontSize: '13px', color: '#0f172a' }}>{translateBackendText(c.title, uiLang)}</div>
                    <div style={{ fontSize: '12px', color: '#64748b', marginTop: '2px', wordBreak: 'break-word' }}>{translateBackendText(c.detail, uiLang)}</div>
                  </div>
                  <span className="status-pill ok">{L('通过', 'Pass')}</span>
                </div>
              ))}
            </div>
            <footer className="bit-editor-footer">
              <span style={{ fontSize: '12px', color: 'var(--muted)' }}>
                {issueChecks.length > 0
                  ? L(`${issueChecks.length} 项需处理 · ${passedChecks.length} 项通过`, `${issueChecks.length} issue(s) · ${passedChecks.length} passed`)
                  : L(`全部 ${passedChecks.length} 项检查通过`, `All ${passedChecks.length} checks passed`)}
              </span>
              <div className="bit-inline-row" style={{ flexWrap: 'wrap' }}>
                <button
                  className="bit-btn-outline"
                  style={{ height: '32px' }}
                  onClick={() => {
                    const targetEnv = preflightModal.env
                    setPreflightModal(null)
                    void editEnvironment(targetEnv, environments.findIndex((x) => x.id === targetEnv.id) + 1)
                  }}
                >
                  {L('更换/编辑代理', 'Edit Proxy')}
                </button>
                {preflightModal.env.proxy.enabled && (
                  <button
                    className="bit-btn-outline"
                    style={{ height: '32px' }}
                    onClick={() => {
                      const targetEnv = preflightModal.env
                      setPreflightModal(null)
                      void checkIp(targetEnv)
                    }}
                  >
                    {L('重试检测', 'Retry Check')}
                  </button>
                )}
                {isBlocked && (
                  <button
                    className="bit-btn-outline danger"
                    style={{ height: '32px' }}
                    title={L('忽略本次代理异常，直接打开浏览器', 'Bypass pre-launch block and open browser anyway')}
                    onClick={() => {
                      const targetEnv = preflightModal.env
                      setPreflightModal(null)
                      void launch(targetEnv, true)
                    }}
                  >
                    {L('仍要强制打开', 'Force Open')}
                  </button>
                )}
                <button className="bit-btn-primary" style={{ height: '32px', padding: '0 16px' }} onClick={() => setPreflightModal(null)}>{L('知道了', 'Got It')}</button>
              </div>
            </footer>
          </section>
        </div>
        )
      })()}

      {/* Ctrl+K Quick Command Palette */}
      {cmdkOpen && (() => {
        const kw = cmdkQuery.trim().toLowerCase()
        const quickActions: Array<{ id: string; title: string; subtitle: string; run: () => void }> = [
          {
            id: 'act-new',
            title: L('新建独立指纹窗口', 'New Fingerprint Profile'),
            subtitle: L('生成真实设备一致性画像并打开编辑器', 'Generate a consistent hardware persona and open editor'),
            run: () => { setCmdkOpen(false); void startCreate() }
          },
          {
            id: 'act-lang',
            title: uiLang === 'zh-CN' ? 'Switch UI Language to English' : '切换界面语言为简体中文',
            subtitle: L('即时切换客户端界面与系统托盘语言（无需重启）', 'Switch UI & Windows system tray language instantly'),
            run: () => { setCmdkOpen(false); void switchUiLang(uiLang === 'zh-CN' ? 'en-US' : 'zh-CN') }
          },
          {
            id: 'act-tile',
            title: L('一键网格排列运行中窗口', 'Tile Running Windows'),
            subtitle: L(`当前运行中 ${runtimeStatuses.length} 个窗口（原生 Win32 瞬时平铺）`, `${runtimeStatuses.length} running window(s) — native Win32 instant grid layout`),
            run: () => { setCmdkOpen(false); void handleArrangeWindows() }
          },
          ...(syncStatus.active
            ? [{
                id: 'act-stop-sync',
                title: L(`停止群控同步（1 → ${syncStatus.slaveCount}）`, `Stop Window Sync (1 → ${syncStatus.slaveCount})`),
                subtitle: L('立即解除主控与受控窗口的键鼠广播', 'Stop broadcasting keyboard & mouse events to followers'),
                run: () => {
                  setCmdkOpen(false)
                  void window.jiePower.stopWindowSync().then(() => {
                    void refresh()
                    notify(L('已停止群控同步', 'Window sync stopped'), 'ok')
                  })
                }
              }]
            : []),
          {
            id: 'act-diag',
            title: L('导出脱敏诊断支持包', 'Export Redacted Diagnostics'),
            subtitle: L('自动剔除密码与订阅地址，便于排查问题', 'Automatically strips passwords & subscription URLs'),
            run: () => { setCmdkOpen(false); void handleExportDiagnostics() }
          },
          { id: 'nav-windows', title: L('切换到：浏览器窗口', 'Go to: Profiles'), subtitle: L(`共 ${environments.length} 个环境`, `${environments.length} profiles`), run: () => { setCmdkOpen(false); setActiveNav('windows') } },
          { id: 'nav-proxies', title: L('切换到：代理 IP 池', 'Go to: Proxies'), subtitle: L(`共 ${proxyPool.length} 条节点`, `${proxyPool.length} nodes`), run: () => { setCmdkOpen(false); setActiveNav('proxies') } },
          { id: 'nav-kernels', title: L('切换到：内核管理', 'Go to: Kernels'), subtitle: L(`已安装 ${antidetectKernels.length} 个真反检测内核`, `${antidetectKernels.length} antidetect kernels installed`), run: () => { setCmdkOpen(false); setActiveNav('kernels') } },
          { id: 'nav-sync', title: L('切换到：群控同步', 'Go to: Window Sync'), subtitle: L('主控/受控拟人化同步配置', 'Leader/follower humanized sync settings'), run: () => { setCmdkOpen(false); setActiveNav('sync') } },
          { id: 'nav-api', title: L('切换到：RPA / Open API', 'Go to: RPA / Open API'), subtitle: L(`本地端口 ${openApiStatus?.port || 54345}`, `Local port ${openApiStatus?.port || 54345}`), run: () => { setCmdkOpen(false); setActiveNav('api') } },
          { id: 'nav-settings', title: L('切换到：系统设置', 'Go to: Settings'), subtitle: L('语言、Win10/11 兼容、代理入口、.jpvault 备份', 'Language, Win10/11 compat, relay, .jpvault backup'), run: () => { setCmdkOpen(false); setActiveNav('settings') } }
        ].filter((a) => !kw || `${a.title} ${a.subtitle}`.toLowerCase().includes(kw))

        const matchedEnvs = environments
          .map((env, idx) => ({ env, seq: idx + 1 }))
          .filter(({ env, seq }) => {
            if (!kw) return true
            const hay = `${seq} ${env.name} ${env.group} ${env.platform || ''} ${env.proxy.host || ''} ${env.proxyCheck?.ip || ''} ${(env.tags || []).join(' ')} ${env.notes || ''}`.toLowerCase()
            return hay.includes(kw)
          })
          .slice(0, 12)

        const totalCmdkItems = matchedEnvs.length + quickActions.length
        const safeCmdkIdx = totalCmdkItems > 0 ? Math.min(cmdkActiveIdx, totalCmdkItems - 1) : 0

        return (
          <div className="bit-cmdk-backdrop" onClick={() => setCmdkOpen(false)}>
            <section role="dialog" aria-modal="true" className="bit-cmdk-panel" onClick={(e) => e.stopPropagation()}>
              <div className="bit-cmdk-input-wrap">
                <Search size={16} color="#64748b" />
                <input
                  autoFocus
                  value={cmdkQuery}
                  onChange={(e) => { setCmdkQuery(e.target.value); setCmdkActiveIdx(0) }}
                  placeholder={L('输入窗口名 / 分组 / IP，或搜索快捷命令... (↑↓ 选择 · Enter 执行 · Esc 关闭)', 'Search profiles, groups, IPs, or commands... (↑↓ navigate · Enter run · Esc close)')}
                  onKeyDown={(e) => {
                    if (e.key === 'ArrowDown' && totalCmdkItems > 0) {
                      e.preventDefault()
                      setCmdkActiveIdx((prev) => (prev + 1) % totalCmdkItems)
                    } else if (e.key === 'ArrowUp' && totalCmdkItems > 0) {
                      e.preventDefault()
                      setCmdkActiveIdx((prev) => (prev - 1 + totalCmdkItems) % totalCmdkItems)
                    } else if (e.key === 'Enter' && totalCmdkItems > 0) {
                      e.preventDefault()
                      if (safeCmdkIdx < matchedEnvs.length) {
                        const target = matchedEnvs[safeCmdkIdx].env
                        const rt = runtimeByEnvironment.get(target.id)
                        setCmdkOpen(false)
                        if (rt) void closeRunning(target)
                        else void launch(target)
                      } else {
                        const act = quickActions[safeCmdkIdx - matchedEnvs.length]
                        if (act) act.run()
                      }
                    }
                  }}
                />
                <span className="bit-kbd">ESC</span>
              </div>
              <div className="bit-cmdk-list">
                {matchedEnvs.length > 0 && (
                  <>
                    <div className="bit-cmdk-group">{L('浏览器窗口（↑↓ 选择，Enter 快速打开/关闭）', 'Profiles (↑↓ select, Enter to open/close)')}</div>
                    {matchedEnvs.map(({ env, seq }, itemIdx) => {
                      const rt = runtimeByEnvironment.get(env.id)
                      const ipKey = env.proxy.enabled ? (env.proxyCheck?.ip || `${env.proxy.host}:${env.proxy.port}`).trim() : ''
                      const sharedCount = ipKey ? ipCollisionMap.get(ipKey) || 0 : 0
                      const score = computeStealthScore(env, antidetectKernels.length > 0, sharedCount, uiLang)
                      return (
                        <div
                          key={env.id}
                          className={`bit-cmdk-item ${safeCmdkIdx === itemIdx ? 'is-active' : ''}`}
                          onMouseEnter={() => setCmdkActiveIdx(itemIdx)}
                          onClick={() => {
                            setCmdkOpen(false)
                            if (rt) void closeRunning(env)
                            else void launch(env)
                          }}
                        >
                          <div className="bit-cmdk-item-main">
                            <span style={{ fontWeight: 700, color: '#64748b', fontSize: '12px' }}>#{seq}</span>
                            <span className="bit-cmdk-item-title">{env.name}</span>
                            <span className={`bit-score-pill ${score.tier}`}>{L(`${score.score}分`, `${score.score}`)}</span>
                            <span className="bit-cmdk-item-sub">
                              {env.group} · {env.proxy.enabled ? (env.proxyCheck?.ip || `${env.proxy.host}:${env.proxy.port}`) : L('本地直连', 'Direct')}
                            </span>
                          </div>
                          <div className="bit-inline-row" onClick={(e) => e.stopPropagation()}>
                            {env.twoFaSecret?.trim() && (
                              <button
                                type="button"
                                className="bit-btn-outline bit-btn-xs"
                                onClick={() => { setCmdkOpen(false); void copy2faCode(env) }}
                              >
                                2FA
                              </button>
                            )}
                            <button
                              type="button"
                              className="bit-btn-outline bit-btn-xs"
                              onClick={() => { setCmdkOpen(false); void editEnvironment(env, seq) }}
                            >
                              {L('编辑', 'Edit')}
                            </button>
                            <button
                              type="button"
                              className={rt ? 'bit-btn-outline bit-btn-xs danger' : 'bit-btn-primary bit-btn-xs'}
                              onClick={() => {
                                setCmdkOpen(false)
                                if (rt) void closeRunning(env)
                                else void launch(env)
                              }}
                            >
                              {rt ? L('关闭', 'Close') : L('打开', 'Open')}
                            </button>
                          </div>
                        </div>
                      )
                    })}
                  </>
                )}
                {quickActions.length > 0 && (
                  <>
                    <div className="bit-cmdk-group">{L('快捷命令与导航', 'Quick Actions & Navigation')}</div>
                    {quickActions.map((act, actIdx) => {
                      const flatIdx = matchedEnvs.length + actIdx
                      return (
                        <div
                          key={act.id}
                          className={`bit-cmdk-item ${safeCmdkIdx === flatIdx ? 'is-active' : ''}`}
                          onMouseEnter={() => setCmdkActiveIdx(flatIdx)}
                          onClick={act.run}
                        >
                          <div className="bit-cmdk-item-main">
                            <span className="bit-cmdk-item-title">{act.title}</span>
                            <span className="bit-cmdk-item-sub">{act.subtitle}</span>
                          </div>
                          <span className="bit-kbd">↵</span>
                        </div>
                      )
                    })}
                  </>
                )}
                {matchedEnvs.length === 0 && quickActions.length === 0 && (
                  <div style={{ padding: '24px', textAlign: 'center', color: 'var(--muted)', fontSize: '13px' }}>
                    {L('未找到匹配的窗口或命令', 'No matching profiles or commands')}
                  </div>
                )}
              </div>
            </section>
          </div>
        )
      })()}

      {/* Floating Global Toast Feedback */}
      {toast && (
        <div className={`bit-toast ${toast.kind}`} role="status" aria-live="polite">
          {toast.kind === 'loading' ? <span className="bit-spinner" /> : <span className="bit-toast-dot" />}
          <span>{toast.text}</span>
        </div>
      )}
    </div>
  )
}

interface BitEditorProps {
  uiLang: UiLang
  draft: Partial<BrowserEnvironment>
  setDraft: (draft: Partial<BrowserEnvironment>) => void
  seqNumber: number | null
  cookieText: string
  setCookieText: (value: string) => void
  settings: AppSettings | null
  setSettings: (settings: AppSettings | null) => void
  allGroups: string[]
  kernels: KernelInfo[]
  presets: PersonaPreset[]
  proxyPool: PoolProxy[]
  onClose: () => void
  onSave: () => void
  onRegenerate: () => void
  saving?: boolean
  regenerating?: boolean
}

function BitEditorModal({
  uiLang,
  draft,
  setDraft,
  seqNumber,
  cookieText,
  setCookieText,
  settings,
  setSettings,
  allGroups,
  kernels,
  presets,
  proxyPool,
  onClose,
  onSave,
  onRegenerate,
  saving = false,
  regenerating = false
}: BitEditorProps): React.JSX.Element {
  const L = (zh: string, en: string): string => tr(uiLang, zh, en)
  const fp = draft.fingerprint
  const proxy = { ...emptyProxy, ...draft.proxy }
  const [activeAnchor, setActiveAnchor] = useState<'basic' | 'cookie' | 'proxy' | 'kernel' | 'fingerprint'>('basic')
  const [showAddGroup, setShowAddGroup] = useState(false)
  const [showAddTag, setShowAddTag] = useState(false)
  const [newGroup, setNewGroup] = useState('')
  const [newTag, setNewTag] = useState('')
  const [urlInput, setUrlInput] = useState('')
  const [detectingProxy, setDetectingProxy] = useState(false)
  const [testingProxy, setTestingProxy] = useState(false)
  const [proxyTestMsg, setProxyTestMsg] = useState<{ ok: boolean; text: string } | null>(null)
  const [totpPreview, setTotpPreview] = useState('')
  const [showTwoFaSecret, setShowTwoFaSecret] = useState(false)
  const [cookieHint, setCookieHint] = useState('')
  const [idCopied, setIdCopied] = useState(false)

  const scrollRef = useRef<HTMLDivElement>(null)
  const secBasic = useRef<HTMLDivElement>(null)
  const secCookie = useRef<HTMLDivElement>(null)
  const secProxy = useRef<HTMLDivElement>(null)
  const secKernel = useRef<HTMLDivElement>(null)
  const secFp = useRef<HTMLDivElement>(null)

  useEffect(() => {
    const rootEl = scrollRef.current
    const entries: Array<['basic' | 'cookie' | 'proxy' | 'kernel' | 'fingerprint', HTMLDivElement | null]> = [
      ['basic', secBasic.current],
      ['cookie', secCookie.current],
      ['proxy', secProxy.current],
      ['kernel', secKernel.current],
      ['fingerprint', secFp.current]
    ]
    const obs = new IntersectionObserver(
      (list) => {
        const visible = list.find((x) => x.isIntersecting)
        if (!visible) return
        const found = entries.find(([, el]) => el === visible.target)
        if (found) setActiveAnchor(found[0])
      },
      { root: rootEl, rootMargin: '-12% 0px -65% 0px', threshold: 0 }
    )
    entries.forEach(([, el]) => { if (el) obs.observe(el) })
    return () => obs.disconnect()
  }, [])

  if (!fp) return <></>

  const groupOptions = Array.from(
    new Set([
      ...(allGroups || []),
      ...(settings?.groupOptions || []),
      ...(draft.group ? [draft.group] : []),
      '默认分组'
    ].filter(Boolean))
  )
  const tagOptions = Array.from(
    new Set([...(settings?.tagOptions || []), ...(draft.tags || [])].filter(Boolean))
  )

  const currentOsKey =
    fp.os === 'macos'
      ? 'macos'
      : (fp.platformVersion || '').startsWith('10.')
        ? 'windows10'
        : 'windows11'

  function jumpTo(key: 'basic' | 'cookie' | 'proxy' | 'kernel' | 'fingerprint'): void {
    setActiveAnchor(key)
    const map = { basic: secBasic, cookie: secCookie, proxy: secProxy, kernel: secKernel, fingerprint: secFp }
    map[key].current?.scrollIntoView({ behavior: 'smooth', block: 'start' })
  }

  async function addGroup(): Promise<void> {
    const v = newGroup.trim()
    if (!v || !settings) return
    const updated = await window.jiePower.updateSettings({
      ...settings,
      groupOptions: Array.from(new Set([...settings.groupOptions, v]))
    })
    setSettings(updated)
    setDraft({ ...draft, group: v })
    setNewGroup('')
  }

  async function addTag(): Promise<void> {
    const v = newTag.trim()
    if (!v || !settings) return
    const updated = await window.jiePower.updateSettings({
      ...settings,
      tagOptions: Array.from(new Set([...settings.tagOptions, v]))
    })
    setSettings(updated)
    setDraft({ ...draft, tags: Array.from(new Set([...(draft.tags || []), v])) })
    setNewTag('')
  }

  function toggleTag(tag: string): void {
    const current = draft.tags || []
    setDraft({
      ...draft,
      tags: current.includes(tag) ? current.filter((t) => t !== tag) : [...current, tag]
    })
  }

  async function detectLocalProxy(): Promise<void> {
    try {
      setDetectingProxy(true)
      const detected = await window.jiePower.detectProxy()
      if (!detected) {
        setProxyTestMsg({ ok: false, text: L('未检测到本机代理（如 Clash / v2rayN 7890/7891）', 'No local proxy detected (e.g. Clash / v2rayN 7890/7891)') })
        return
      }
      setDraft({ ...draft, proxy: { ...proxy, ...detected, enabled: true } })
      setProxyTestMsg({
        ok: true,
        text: L(
          `已检测到本机代理 ${detected.type.toUpperCase()}://${detected.host}:${detected.port}`,
          `Detected local proxy ${detected.type.toUpperCase()}://${detected.host}:${detected.port}`
        )
      })
    } finally {
      setDetectingProxy(false)
    }
  }

  async function handleTestProxy(): Promise<void> {
    try {
      setTestingProxy(true)
      setProxyTestMsg(null)
      const res: ProxyTestResult = await window.jiePower.testProxyConfig(proxy)
      setProxyTestMsg({
        ok: true,
        text: L(
          `连通正常 · ${res.ip} · ${res.country} ${res.city} · ${res.timezone} · ${res.latencyMs}ms`,
          `Connected · ${res.ip} · ${res.country} ${res.city} · ${res.timezone} · ${res.latencyMs}ms`
        )
      })
      const nextProxyCheck = {
        ip: res.ip,
        country: res.country,
        countryCode: res.countryCode,
        region: '',
        city: res.city,
        timezone: res.timezone,
        language: res.language,
        org: res.org,
        ipType: res.ipType,
        proxyKey: res.proxyKey,
        checkedAt: res.checkedAt || new Date().toISOString()
      }
      if ((fp?.autoGeoSync ?? true) && fp) {
        setDraft({
          ...draft,
          proxyCheck: nextProxyCheck,
          fingerprint: {
            ...fp,
            timezone: res.timezone || fp.timezone,
            language: res.language || fp.language
          }
        })
      } else {
        setDraft({
          ...draft,
          proxyCheck: nextProxyCheck
        })
      }
    } catch (error) {
      setProxyTestMsg({
        ok: false,
        text: userErrorMessage(error, L('代理检测失败，请检查主机/端口/账密', 'Proxy check failed — verify host, port & credentials'), uiLang)
      })
    } finally {
      setTestingProxy(false)
    }
  }

  function addExtraUrls(): void {
    const lines = urlInput
      .split('\n')
      .map((s) => s.trim())
      .filter(Boolean)
      .map((s) => (/^https?:\/\//i.test(s) ? s : `https://${s}`))
    if (!lines.length) return
    const existing = [draft.homepage, ...(draft.extraUrls || [])].filter(Boolean) as string[]
    const merged = Array.from(new Set([...existing, ...lines]))
    setDraft({
      ...draft,
      homepage: merged[0] || '',
      extraUrls: merged.slice(1)
    })
    setUrlInput('')
  }

  function removeSavedUrl(url: string): void {
    const all = [draft.homepage, ...(draft.extraUrls || [])].filter((u): u is string => Boolean(u && u !== url))
    setDraft({
      ...draft,
      homepage: all[0] || '',
      extraUrls: all.slice(1)
    })
  }

  async function pasteCookies(): Promise<void> {
    try {
      const text = await navigator.clipboard.readText()
      if (text) {
        setCookieText(text)
        setCookieHint(L('已从剪贴板粘贴 Cookie', 'Pasted cookies from clipboard'))
      }
    } catch {
      setCookieHint(L('请直接在下方文本框按 Ctrl+V 粘贴 Cookie', 'Press Ctrl+V directly inside the box below'))
    }
  }

  return (
    <div className="bit-modal-backdrop" onClick={onClose}>
      <section role="dialog" aria-modal="true" className="bit-editor-modal" onClick={(e) => e.stopPropagation()}>
        {/* Header */}
        <header className="bit-editor-header">
          <div className="bit-editor-title">
            <span>
              {draft.id
                ? L(`编辑窗口（序号：${seqNumber ?? '-'}）`, `Edit Profile (#${seqNumber ?? '-'})`)
                : L('创建窗口', 'New Profile')}
            </span>
            {draft.id && (
              <button
                type="button"
                className="bit-copy-id"
                onClick={() => {
                  void navigator.clipboard?.writeText(draft.id || '')
                  setIdCopied(true)
                  window.setTimeout(() => setIdCopied(false), 1600)
                }}
              >
                {idCopied ? L('已复制 ✓', 'Copied ✓') : L('复制ID', 'Copy ID')}
              </button>
            )}
          </div>
          <button type="button" className="bit-more-btn" aria-label={L('关闭', 'Close')} onClick={onClose}><X size={18} /></button>
        </header>

        {/* Body: Left 5-Anchor Icon Rail + Right Form Sections */}
        <div className="bit-editor-body">
          <aside className="bit-anchor-rail">
            <button type="button" className={`bit-anchor-btn c-blue ${activeAnchor === 'basic' ? 'active' : ''}`} onClick={() => jumpTo('basic')}>
              <Monitor size={17} />
              <span>{L('基础', 'Basic')}</span>
            </button>
            <button type="button" className={`bit-anchor-btn c-purple ${activeAnchor === 'cookie' ? 'active' : ''}`} onClick={() => jumpTo('cookie')}>
              <Cookie size={17} />
              <span>Cookie</span>
            </button>
            <button type="button" className={`bit-anchor-btn c-orange ${activeAnchor === 'proxy' ? 'active' : ''}`} onClick={() => jumpTo('proxy')}>
              <MapPin size={17} />
              <span>{L('代理', 'Proxy')}</span>
            </button>
            <button type="button" className={`bit-anchor-btn c-green ${activeAnchor === 'kernel' ? 'active' : ''}`} onClick={() => jumpTo('kernel')}>
              <Layers size={17} />
              <span>{L('内核', 'Kernel')}</span>
            </button>
            <button type="button" className={`bit-anchor-btn c-red ${activeAnchor === 'fingerprint' ? 'active' : ''}`} onClick={() => jumpTo('fingerprint')}>
              <Fingerprint size={17} />
              <span>{L('指纹', 'FP')}</span>
            </button>
          </aside>

          <div ref={scrollRef} className="bit-editor-scroll">
            {/* 1. Basic Settings */}
            <div ref={secBasic}>
              <div className="bit-section-heading">{L('基础设置', 'Basic Settings')}</div>
              <div className="bit-form-card">
                <div className="bit-field">
                  <span className="bit-field-label">{L('窗口名称', 'Profile Name')}</span>
                  <div className="bit-input-box">
                    <input
                      maxLength={100}
                      value={draft.name || ''}
                      onChange={(e) => setDraft({ ...draft, name: e.target.value })}
                      placeholder={L('如 ISP-01 / 账号邮箱', 'e.g. ISP-01 / account email')}
                    />
                    <span className="bit-input-suffix">{(draft.name || '').length}/100</span>
                  </div>
                </div>
                <div className="bit-field">
                  <span className="bit-field-label">{L('选择分组', 'Group')}</span>
                  <div className="bit-inline-row">
                    <select value={draft.group || groupOptions[0]} onChange={(e) => setDraft({ ...draft, group: e.target.value })}>
                      {groupOptions.map((g) => <option key={g} value={g}>{g}</option>)}
                    </select>
                    <button
                      type="button"
                      className="bit-add-inline-btn"
                      title={L('新增分组', 'Add Group')}
                      onClick={() => setShowAddGroup((v) => !v)}
                    >
                      <Plus size={15} />
                    </button>
                  </div>
                  {showAddGroup && (
                    <div className="bit-inline-row" style={{ marginTop: '4px' }}>
                      <input value={newGroup} onChange={(e) => setNewGroup(e.target.value)} placeholder={L('输入新分组名称', 'New group name')} />
                      <button type="button" className="bit-btn-primary" style={{ height: '34px', padding: '0 12px' }} onClick={async () => { await addGroup(); setShowAddGroup(false) }}>{L('确定', 'OK')}</button>
                    </div>
                  )}
                </div>
                <div className="bit-field">
                  <span className="bit-field-label">{L('账号平台', 'Platform')}</span>
                  <select value={draft.platform || ''} onChange={(e) => setDraft({ ...draft, platform: e.target.value })}>
                    <option value="">{L('请选择平台', 'Select platform')}</option>
                    {platformOptions.filter(Boolean).map((p) => (
                      <option key={p} value={p}>{p === '其他平台' ? L('其他平台', 'Other') : p}</option>
                    ))}
                  </select>
                </div>
                <div className="bit-field">
                  <span className="bit-field-label">{L('多开设置', 'Multi-Open')}</span>
                  <div className="bit-segmented">
                    <button
                      type="button"
                      className={`bit-seg-btn ${draft.allowMultiOpen ? 'active' : ''}`}
                      onClick={() => setDraft({ ...draft, allowMultiOpen: true })}
                    >
                      {L('允许', 'Allow')}
                    </button>
                    <button
                      type="button"
                      className={`bit-seg-btn ${!draft.allowMultiOpen ? 'active' : ''}`}
                      onClick={() => setDraft({ ...draft, allowMultiOpen: false })}
                    >
                      {L('不允许', 'Disallow')}
                    </button>
                  </div>
                </div>
                <div className="bit-field">
                  <span className="bit-field-label">{L('用户名', 'Username')}</span>
                  <input
                    value={draft.accountUsername || ''}
                    onChange={(e) => setDraft({ ...draft, accountUsername: e.target.value })}
                    placeholder={L('设置平台登录用户名', 'Account login username')}
                  />
                </div>
                <div className="bit-field">
                  <span className="bit-field-label">{L('密码', 'Password')}</span>
                  <input
                    type="password"
                    value={draft.accountPassword || ''}
                    onChange={(e) => setDraft({ ...draft, accountPassword: e.target.value })}
                    placeholder={L('设置平台登录密码', 'Account login password')}
                  />
                </div>
                <div className="bit-field full">
                  <span className="bit-field-label">
                    <span>{L('2FA 秘钥（TOTP）', '2FA Secret (TOTP)')}</span>
                    {totpPreview && <span style={{ color: '#059669', fontWeight: 700 }}>{totpPreview}</span>}
                  </span>
                  <div className="bit-inline-row is-wrap">
                    <input
                      type={showTwoFaSecret ? 'text' : 'password'}
                      value={draft.twoFaSecret || ''}
                      onChange={(e) => setDraft({ ...draft, twoFaSecret: e.target.value })}
                      placeholder={L('请输入 Base32 格式 2FA 秘钥（可选）', 'Base32 TOTP secret (optional)')}
                    />
                    <button
                      type="button"
                      className="bit-btn-outline"
                      onClick={() => setShowTwoFaSecret((v) => !v)}
                    >
                      {showTwoFaSecret ? L('隐藏', 'Hide') : L('显示', 'Reveal')}
                    </button>
                    <button
                      type="button"
                      className="bit-btn-outline"
                      disabled={!draft.twoFaSecret?.trim()}
                      onClick={async () => {
                        try {
                          const { code, remainingSec } = await generateTotp(draft.twoFaSecret || '')
                          await navigator.clipboard?.writeText(code)
                          window.setTimeout(async () => {
                            try {
                              if ((await navigator.clipboard.readText()) === code) {
                                await navigator.clipboard.writeText('')
                              }
                            } catch {}
                          }, 30000)
                          setTotpPreview(L(`已复制：${code}（${remainingSec}s，30s 后清空）`, `Copied: ${code} (${remainingSec}s, clears in 30s)`))
                        } catch {
                          setTotpPreview(L('秘钥格式无效', 'Invalid 2FA secret'))
                        }
                      }}
                    >
                      <KeyRound size={13} /> {L('生成并复制验证码', 'Generate & Copy Code')}
                    </button>
                  </div>
                </div>
                <div className="bit-field full">
                  <span className="bit-field-label">
                    <span>{L('标签', 'Tags')}</span>
                    <button type="button" className="bit-link-btn" onClick={() => setShowAddTag((v) => !v)}>
                      {showAddTag ? L('收起', 'Hide') : L('+ 新增标签', '+ Add Tag')}
                    </button>
                  </span>
                  {tagOptions.length > 0 && (
                    <div className="bit-tag-cloud">
                      {tagOptions.map((tag) => (
                        <button
                          key={tag}
                          type="button"
                          className={`bit-tag-chip ${(draft.tags || []).includes(tag) ? 'selected' : ''}`}
                          onClick={() => toggleTag(tag)}
                        >
                          {tag}
                        </button>
                      ))}
                    </div>
                  )}
                  {showAddTag && (
                    <div className="bit-inline-row" style={{ marginTop: '4px', maxWidth: '300px' }}>
                      <input value={newTag} onChange={(e) => setNewTag(e.target.value)} placeholder={L('输入新标签名称', 'New tag name')} />
                      <button type="button" className="bit-btn-primary" style={{ height: '34px', padding: '0 12px' }} onClick={async () => { await addTag(); setShowAddTag(false) }}>{L('添加', 'Add')}</button>
                    </div>
                  )}
                </div>
                <div className="bit-field full">
                  <span className="bit-field-label">{L('备注', 'Notes')}</span>
                  <div className="bit-input-box">
                    <input
                      maxLength={500}
                      value={draft.notes || ''}
                      onChange={(e) => setDraft({ ...draft, notes: e.target.value })}
                      placeholder={L('填写账号备注、代理说明等信息', 'Account remarks, proxy notes, etc.')}
                    />
                    <span className="bit-input-suffix">{(draft.notes || '').length}/500</span>
                  </div>
                </div>
                <div className="bit-field full">
                  <span className="bit-field-label">
                    <span>{L('打开指定网址（支持多行添加多个启动页）', 'Startup URLs (one per line for multiple tabs)')}</span>
                    {([draft.homepage, ...(draft.extraUrls || [])].filter(Boolean).length > 0) && (
                      <button
                        type="button"
                        className="bit-link-btn danger"
                        onClick={() => setDraft({ ...draft, homepage: '', extraUrls: [] })}
                      >
                        {L('清空网址', 'Clear URLs')}
                      </button>
                    )}
                  </span>
                  <div className="bit-inline-row" style={{ alignItems: 'flex-start' }}>
                    <textarea
                      style={{ minHeight: '64px' }}
                      value={urlInput}
                      onChange={(e) => setUrlInput(e.target.value)}
                      placeholder={L('每行填写一条以 http:// 或 https:// 开头的网址，填写后点击右侧「添加」', 'Enter one URL per line (http:// or https://), then click Add')}
                    />
                    <button type="button" className="bit-btn-outline" style={{ height: '36px' }} onClick={addExtraUrls}>
                      <Plus size={14} /> {L('添加', 'Add')}
                    </button>
                  </div>
                  <div className="bit-chip-row" style={{ marginTop: '4px' }}>
                    {[draft.homepage, ...(draft.extraUrls || [])].filter(Boolean).map((url) => (
                      <span key={url} className="bit-url-chip">
                        <span className="bit-url-chip-url" title={url}>{url}</span>
                        <button
                          type="button"
                          className="bit-url-chip-del"
                          aria-label={L('移除网址', 'Remove URL')}
                          onClick={() => removeSavedUrl(url!)}
                        >
                          <X size={12} />
                        </button>
                      </span>
                    ))}
                  </div>
                </div>
              </div>
            </div>

            {/* 2. Cookie */}
            <div ref={secCookie}>
              <div className="bit-section-heading">Cookie</div>
              <div className="bit-form-card">
                <div className="bit-field full">
                  <span className="bit-field-label">
                    <span>{L('Cookie（支持 JSON 数组 / Netscape 格式）', 'Cookies (JSON array or Netscape format)')}</span>
                    <span className="bit-field-actions">
                      {cookieHint && <span style={{ fontSize: 11, color: '#2563eb' }}>{cookieHint}</span>}
                      <button type="button" className="bit-link-btn" onClick={pasteCookies}>{L('粘贴', 'Paste')}</button>
                      <button type="button" className="bit-link-btn" onClick={() => { if (cookieText) { navigator.clipboard?.writeText(cookieText); setCookieHint(L('已复制 Cookie', 'Copied cookies')) } }}>{L('备份', 'Copy')}</button>
                      <button type="button" className="bit-link-btn danger" onClick={() => { setCookieText(''); setCookieHint('') }}>{L('清空', 'Clear')}</button>
                    </span>
                  </span>
                  <textarea
                    style={{ fontFamily: 'Consolas, monospace', fontSize: '12px', minHeight: '104px' }}
                    value={cookieText}
                    onChange={(e) => setCookieText(e.target.value)}
                    placeholder='[{"name":"SID","value":"...","domain":".example.com","path":"/"}]'
                  />
                </div>
              </div>
            </div>

            {/* 3. Proxy Settings */}
            <div ref={secProxy}>
              <div className="bit-section-heading">{L('代理设置', 'Proxy Settings')}</div>
              <div className="bit-form-card">
                <div className="bit-field">
                  <span className="bit-field-label">{L('代理方式', 'Connection Mode')}</span>
                  <div className="bit-segmented">
                    <button
                      type="button"
                      className={`bit-seg-btn ${!proxy.enabled ? 'active' : ''}`}
                      onClick={() => setDraft({ ...draft, proxy: { ...proxy, enabled: false } })}
                    >
                      {L('本地直连', 'Direct')}
                    </button>
                    <button
                      type="button"
                      className={`bit-seg-btn ${proxy.enabled ? 'active' : ''}`}
                      onClick={() => setDraft({ ...draft, proxy: { ...proxy, enabled: true } })}
                    >
                      {L('自定义代理', 'Custom Proxy')}
                    </button>
                  </div>
                </div>
                <div className="bit-field">
                  <span className="bit-field-label">{L('快捷填充', 'Quick Fill')}</span>
                  <div className="bit-inline-row">
                    <SearchableProxySelect
                      lang={uiLang}
                      proxies={proxyPool}
                      placeholder={L('从独立代理池搜索选取...', 'Search & pick from proxy pool...')}
                      onSelect={(found) => {
                        setDraft({
                          ...draft,
                          proxy: {
                            enabled: true,
                            type: found.type,
                            host: found.host,
                            port: found.port,
                            username: found.username,
                            password: found.password
                          }
                        })
                      }}
                    />
                    <button
                      type="button"
                      className={`bit-btn-outline ${detectingProxy ? 'is-loading' : ''}`}
                      disabled={detectingProxy}
                      onClick={detectLocalProxy}
                    >
                      {detectingProxy && <span className="bit-spinner" />}
                      {detectingProxy ? L('扫描中...', 'Scanning...') : L('检测本机', 'Detect Local')}
                    </button>
                  </div>
                </div>
                {proxy.enabled && (
                  <>
                    <div className="bit-field">
                      <span className="bit-field-label">{L('代理协议', 'Protocol')}</span>
                      <select value={proxy.type} onChange={(e) => setDraft({ ...draft, proxy: { ...proxy, type: e.target.value as ProxyConfig['type'] } })}>
                        <option value="socks5">SOCKS5</option>
                        <option value="http">HTTP</option>
                        <option value="https">HTTPS</option>
                      </select>
                    </div>
                    <div className="bit-field">
                      <span className="bit-field-label">{L('代理主机 : 端口', 'Host : Port')}</span>
                      <div className="bit-inline-row">
                        <input value={proxy.host} onChange={(e) => setDraft({ ...draft, proxy: { ...proxy, host: e.target.value } })} placeholder={L('主机 IP / 域名', 'Host IP / domain')} />
                        <input style={{ width: '96px' }} type="number" value={proxy.port || ''} onChange={(e) => setDraft({ ...draft, proxy: { ...proxy, port: Number(e.target.value) } })} placeholder={L('端口', 'Port')} />
                      </div>
                    </div>
                    <div className="bit-field">
                      <span className="bit-field-label">{L('代理账号', 'Username')}</span>
                      <input value={proxy.username || ''} onChange={(e) => setDraft({ ...draft, proxy: { ...proxy, username: e.target.value } })} placeholder={L('选填', 'Optional')} />
                    </div>
                    <div className="bit-field">
                      <span className="bit-field-label">{L('代理密码', 'Password')}</span>
                      <input type="password" value={proxy.password || ''} onChange={(e) => setDraft({ ...draft, proxy: { ...proxy, password: e.target.value } })} placeholder={L('选填', 'Optional')} />
                    </div>
                    <div className="bit-field full">
                      <span className="bit-field-label">{L('启动前网络与 IP 安全熔断（防跨境账号 IP 漂移风控）', 'Pre-Launch IP Safety Circuit Breakers')}</span>
                      <div style={{ display: 'flex', flexWrap: 'wrap', gap: '8px' }}>
                        <button
                          type="button"
                          className={`bit-toggle-chip ${proxy.blockOnFail ? 'active' : ''}`}
                          onClick={() => setDraft({ ...draft, proxy: { ...proxy, blockOnFail: !proxy.blockOnFail } })}
                        >
                          <span className="bit-toggle-dot" /> {L('代理异常阻断打开', 'Block on Proxy Failure')}
                        </button>
                        <button
                          type="button"
                          className={`bit-toggle-chip ${proxy.stopWhileIpChange ? 'active' : ''}`}
                          onClick={() => setDraft({ ...draft, proxy: { ...proxy, stopWhileIpChange: !proxy.stopWhileIpChange } })}
                        >
                          <span className="bit-toggle-dot" /> {L('出口 IP 变更阻断', 'Block on Exit IP Change')}
                        </button>
                        <button
                          type="button"
                          className={`bit-toggle-chip ${proxy.stopWhileCountryChange ? 'active' : ''}`}
                          onClick={() => setDraft({ ...draft, proxy: { ...proxy, stopWhileCountryChange: !proxy.stopWhileCountryChange } })}
                        >
                          <span className="bit-toggle-dot" /> {L('国家/地区漂移阻断', 'Block on Country Drift')}
                        </button>
                      </div>
                    </div>
                    <div className="bit-field">
                      <span className="bit-field-label">{L('代理分流白名单（不走代理的域名）', 'Proxy Bypass List (direct domains)')}</span>
                      <input
                        value={proxy.bypassList || ''}
                        onChange={(e) => setDraft({ ...draft, proxy: { ...proxy, bypassList: e.target.value } })}
                        placeholder={L('如：localhost,127.0.0.1,*.internal', 'e.g. localhost,127.0.0.1,*.internal')}
                      />
                    </div>
                    <div className="bit-field">
                      <span className="bit-field-label">{L('连通性校验', 'Connectivity Test')}</span>
                      <div className="bit-inline-row">
                        <button type="button" className={`bit-btn-primary ${testingProxy ? 'is-loading' : ''}`} style={{ height: '34px' }} onClick={handleTestProxy} disabled={testingProxy}>
                          {testingProxy ? <span className="bit-spinner" /> : <Globe2 size={14} />} {testingProxy ? L('正在检测出口...', 'Testing exit IP...') : L('检测代理', 'Test Proxy')}
                        </button>
                      </div>
                    </div>
                    {proxyTestMsg && (
                      <div className="bit-field full">
                        <div
                          style={{
                            padding: '8px 12px',
                            borderRadius: '8px',
                            fontSize: '12px',
                            fontWeight: 600,
                            background: proxyTestMsg.ok ? '#ecfdf5' : '#fef2f2',
                            color: proxyTestMsg.ok ? '#059669' : '#dc2626',
                            border: `1px solid ${proxyTestMsg.ok ? '#a7f3d0' : '#fecaca'}`
                          }}
                        >
                          {proxyTestMsg.text}
                        </div>
                      </div>
                    )}
                  </>
                )}
              </div>
            </div>

            {/* 4. Kernel & Stealth Security */}
            <div ref={secKernel}>
              <div className="bit-section-heading">{L('内核与隐匿安全', 'Kernel & Stealth Security')}</div>
              <div className="bit-form-card">
                <div className="bit-field">
                  <span className="bit-field-label">{L('内核引擎', 'Engine Type')}</span>
                  <select value={fp.engineType || 'chromium'} onChange={(e) => setDraft({ ...draft, fingerprint: { ...fp, engineType: e.target.value as 'chromium' | 'firefox' } })}>
                    <option value="chromium">{L('Chromium（JiePower / fingerprint-chromium）', 'Chromium (JiePower / fingerprint-chromium)')}</option>
                    <option value="firefox">{L('Firefox（Camoufox 深度隐匿）', 'Firefox (Camoufox Stealth)')}</option>
                  </select>
                </div>
                <div className="bit-field">
                  <span className="bit-field-label">{L('指定内核版本', 'Specific Kernel')}</span>
                  <select value={fp.kernelId || ''} onChange={(e) => setDraft({ ...draft, fingerprint: { ...fp, kernelId: e.target.value } })}>
                    <option value="">{L('自动优先最新 C++ 真反检测内核', 'Auto-select newest native C++ antidetect kernel')}</option>
                    {kernels.map((k) => <option key={k.id} value={k.id}>{k.name} ({k.isAntidetect ? L('真内核', 'Native') : L('回退', 'Fallback')})</option>)}
                  </select>
                </div>
                <div className="bit-field">
                  <span className="bit-field-label">{L('基于 IP 自动同步时区/语言/经纬度', 'Auto-Sync Timezone / Language / Geo by IP')}</span>
                  <div className="bit-segmented">
                    <button
                      type="button"
                      className={`bit-seg-btn ${(fp.autoGeoSync ?? true) ? 'active' : ''}`}
                      onClick={() => setDraft({ ...draft, fingerprint: { ...fp, autoGeoSync: true } })}
                    >
                      {L('开启（推荐）', 'Auto (Rec.)')}
                    </button>
                    <button
                      type="button"
                      className={`bit-seg-btn ${!(fp.autoGeoSync ?? true) ? 'active' : ''}`}
                      onClick={() => setDraft({ ...draft, fingerprint: { ...fp, autoGeoSync: false } })}
                    >
                      {L('手动指定', 'Manual')}
                    </button>
                  </div>
                </div>
                <div className="bit-field">
                  <span className="bit-field-label">{L('端口扫描保护（防 127.0.0.1 探针）', 'Port Scan Protection (block 127.0.0.1 probes)')}</span>
                  <div className="bit-segmented">
                    <button
                      type="button"
                      className={`bit-seg-btn ${(fp.portScanProtection ?? true) ? 'active' : ''}`}
                      onClick={() => setDraft({ ...draft, fingerprint: { ...fp, portScanProtection: true } })}
                    >
                      {L('开启保护', 'Enabled')}
                    </button>
                    <button
                      type="button"
                      className={`bit-seg-btn ${!(fp.portScanProtection ?? true) ? 'active' : ''}`}
                      onClick={() => setDraft({ ...draft, fingerprint: { ...fp, portScanProtection: false } })}
                    >
                      {L('关闭', 'Off')}
                    </button>
                  </div>
                </div>
                <div className="bit-field full">
                  <span className="bit-field-label">{L('端口扫描白名单（多个端口用英文逗号隔开，留空拦截全部）', 'Allowed Local Ports (comma-separated; empty blocks all)')}</span>
                  <input
                    value={fp.portScanWhitelist || ''}
                    onChange={(e) => setDraft({ ...draft, fingerprint: { ...fp, portScanWhitelist: e.target.value } })}
                    placeholder={L('例如：3000,8080', 'e.g. 3000,8080')}
                  />
                </div>
                <div className="bit-field full">
                  <span className="bit-field-label">{L('WebRTC 策略', 'WebRTC Policy')}</span>
                  <div className="bit-segmented">
                    {([
                      ['replace', L('替换（推荐·最拟真）', 'Replace (Recommended)')],
                      ['proxy', L('跟随代理', 'Proxy Only')],
                      ['disable', L('禁用非代理 UDP', 'Disable UDP')],
                      ['real', L('真实网络', 'Real IP')]
                    ] as const).map(([val, label]) => (
                      <button
                        key={val}
                        type="button"
                        className={`bit-seg-btn ${fp.webRtcMode === val ? 'active' : ''}`}
                        onClick={() => setDraft({ ...draft, fingerprint: { ...fp, webRtcMode: val } })}
                      >
                        {label}
                      </button>
                    ))}
                  </div>
                </div>
                <div className="bit-field">
                  <span className="bit-field-label">{L('默认打开窗口宽高（px）', 'Initial Window Size (px)')}</span>
                  <div className="bit-inline-row">
                    <input
                      type="number"
                      min={360}
                      max={3840}
                      value={fp.openWidth ?? 1280}
                      onChange={(e) => setDraft({ ...draft, fingerprint: { ...fp, openWidth: Number(e.target.value) } })}
                      placeholder={L('宽 1280', 'W 1280')}
                    />
                    <input
                      type="number"
                      min={300}
                      max={2160}
                      value={fp.openHeight ?? 800}
                      onChange={(e) => setDraft({ ...draft, fingerprint: { ...fp, openHeight: Number(e.target.value) } })}
                      placeholder={L('高 800', 'H 800')}
                    />
                  </div>
                </div>
                <div className="bit-field">
                  <span className="bit-field-label">{L('大图省流量拦截阈值（KB，0 为关闭）', 'Block Large Images Threshold (KB, 0 = Off)')}</span>
                  <input
                    type="number"
                    min={0}
                    max={50000}
                    value={fp.abortImageMaxSizeKb ?? 0}
                    onChange={(e) => setDraft({ ...draft, fingerprint: { ...fp, abortImageMaxSizeKb: Math.max(0, Number(e.target.value)) } })}
                    placeholder={L('例如：500（超过 500KB 跳过）', 'e.g. 500 (skip > 500KB)')}
                  />
                </div>
                <div className="bit-field full">
                  <span className="bit-field-label">{L('窗口启动行为、启动前清理与内置助手开关', 'Launch Behavior, Auto-Clean & Built-in Helper')}</span>
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: '8px' }}>
                    <button
                      type="button"
                      className={`bit-toggle-chip ${(fp.hardwareAcceleration ?? true) ? 'active' : ''}`}
                      onClick={() => setDraft({ ...draft, fingerprint: { ...fp, hardwareAcceleration: !(fp.hardwareAcceleration ?? true) } })}
                    >
                      <span className="bit-toggle-dot" /> {L('硬件加速', 'Hardware Acceleration')}
                    </button>
                    <button
                      type="button"
                      className={`bit-toggle-chip ${fp.startMaximized ? 'active' : ''}`}
                      onClick={() => setDraft({ ...draft, fingerprint: { ...fp, startMaximized: !fp.startMaximized } })}
                    >
                      <span className="bit-toggle-dot" /> {L('启动最大化', 'Start Maximized')}
                    </button>
                    <button
                      type="button"
                      className={`bit-toggle-chip ${(fp.rememberWindowBounds ?? true) ? 'active' : ''}`}
                      onClick={() => setDraft({ ...draft, fingerprint: { ...fp, rememberWindowBounds: !(fp.rememberWindowBounds ?? true) } })}
                    >
                      <span className="bit-toggle-dot" /> {L('记住上次窗口位置', 'Remember Window Bounds')}
                    </button>
                    <button
                      type="button"
                      className={`bit-toggle-chip ${fp.clearCacheOnLaunch ? 'active' : ''}`}
                      onClick={() => setDraft({ ...draft, fingerprint: { ...fp, clearCacheOnLaunch: !fp.clearCacheOnLaunch } })}
                    >
                      <span className="bit-toggle-dot" /> {L('启动前清缓存（保留扩展）', 'Clear Cache on Launch')}
                    </button>
                    <button
                      type="button"
                      className={`bit-toggle-chip ${fp.clearCookiesOnLaunch ? 'active' : ''}`}
                      onClick={() => setDraft({ ...draft, fingerprint: { ...fp, clearCookiesOnLaunch: !fp.clearCookiesOnLaunch } })}
                    >
                      <span className="bit-toggle-dot" /> {L('启动前清 Cookie', 'Clear Cookies on Launch')}
                    </button>
                    <button
                      type="button"
                      className={`bit-toggle-chip ${fp.clearHistoryOnLaunch ? 'active' : ''}`}
                      onClick={() => setDraft({ ...draft, fingerprint: { ...fp, clearHistoryOnLaunch: !fp.clearHistoryOnLaunch } })}
                    >
                      <span className="bit-toggle-dot" /> {L('启动前清历史', 'Clear History on Launch')}
                    </button>
                    <button
                      type="button"
                      className={`bit-toggle-chip ${fp.muteAudio ? 'active' : ''}`}
                      onClick={() => setDraft({ ...draft, fingerprint: { ...fp, muteAudio: !fp.muteAudio } })}
                    >
                      <span className="bit-toggle-dot" /> {L('静音启动', 'Mute Audio')}
                    </button>
                    <button
                      type="button"
                      className={`bit-toggle-chip ${fp.disableImages ? 'active' : ''}`}
                      onClick={() => setDraft({ ...draft, fingerprint: { ...fp, disableImages: !fp.disableImages } })}
                    >
                      <span className="bit-toggle-dot" /> {L('全量禁图', 'Block All Images')}
                    </button>
                    <button
                      type="button"
                      className={`bit-toggle-chip ${fp.disableAutoplay ? 'active' : ''}`}
                      onClick={() => setDraft({ ...draft, fingerprint: { ...fp, disableAutoplay: !fp.disableAutoplay } })}
                    >
                      <span className="bit-toggle-dot" /> {L('禁止媒体自动播放', 'Disable Autoplay')}
                    </button>
                    <button
                      type="button"
                      className={`bit-toggle-chip ${Boolean(fp.disableNotifications) ? 'active' : ''}`}
                      onClick={() => setDraft({ ...draft, fingerprint: { ...fp, disableNotifications: !Boolean(fp.disableNotifications) } })}
                    >
                      <span className="bit-toggle-dot" /> {L('禁用网页通知（默认保留原生提示态）', 'Disable Web Notifications')}
                    </button>
                    <button
                      type="button"
                      className={`bit-toggle-chip ${(fp.enableHelperExtension ?? true) ? 'active' : ''}`}
                      onClick={() => setDraft({ ...draft, fingerprint: { ...fp, enableHelperExtension: !(fp.enableHelperExtension ?? true) } })}
                    >
                      <span className="bit-toggle-dot" /> {L('JiePower 助手（仿真输入 Ctrl+Shift+E）', 'JiePower Helper (Human Typing Ctrl+Shift+E)')}
                    </button>
                    <button
                      type="button"
                      className={`bit-toggle-chip ${(fp.enableAutoFill ?? true) ? 'active' : ''}`}
                      onClick={() => setDraft({ ...draft, fingerprint: { ...fp, enableAutoFill: !(fp.enableAutoFill ?? true) } })}
                    >
                      <span className="bit-toggle-dot" /> {L('平台一键仿真填表', '1-Click Human AutoFill')}
                    </button>
                  </div>
                </div>
                <div className="bit-field full">
                  <span className="bit-field-label">{L('窗口级外挂扩展策略（防止带 debugger 权限的自动化插件污染高风控主号）', 'Per-Profile Extension Policy')}</span>
                  <div className="bit-segmented">
                    {([
                      ['global', L('跟随全局扩展', 'Follow Global')],
                      ['none', L('纯净零外挂（高风控推荐）', 'Clean / Zero Extensions')],
                      ['custom', L('仅启用下方勾选扩展', 'Custom Selection')]
                    ] as const).map(([mode, label]) => (
                      <button
                        key={mode}
                        type="button"
                        className={`bit-seg-btn ${(draft.extensionMode || 'global') === mode ? 'active' : ''}`}
                        onClick={() => setDraft({ ...draft, extensionMode: mode })}
                      >
                        {label}
                      </button>
                    ))}
                  </div>
                  {draft.extensionMode === 'custom' && (() => {
                    const allExts: { path: string; name: string }[] = []
                    for (const item of settings?.extensionItems || []) {
                      if (item.path && !allExts.some((x) => x.path === item.path)) {
                        allExts.push({ path: item.path, name: item.name || item.path })
                      }
                    }
                    for (const p of settings?.extensionPaths || []) {
                      if (p && !allExts.some((x) => x.path === p)) {
                        const base = p.split(/[\\/]/).filter(Boolean).pop() || p
                        allExts.push({ path: p, name: base })
                      }
                    }
                    const selected = draft.enabledExtensions || []
                    return allExts.length === 0 ? (
                      <div style={{ fontSize: 12, color: 'var(--muted)', marginTop: 6 }}>
                        {L('暂未配置全局外挂扩展（可在「扩展中心」或「系统设置」添加）。', 'No global extensions configured yet (add them in Extensions).')}
                      </div>
                    ) : (
                      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, marginTop: 8 }}>
                        {allExts.map((ext) => {
                          const on = selected.includes(ext.path)
                          return (
                            <button
                              key={ext.path}
                              type="button"
                              className={`bit-toggle-chip ${on ? 'active' : ''}`}
                              title={ext.path}
                              onClick={() => {
                                const next = on ? selected.filter((x) => x !== ext.path) : [...selected, ext.path]
                                setDraft({ ...draft, enabledExtensions: next })
                              }}
                            >
                              <span className="bit-toggle-dot" /> {ext.name}
                            </button>
                          )
                        })}
                      </div>
                    )
                  })()}
                </div>
                <div className="bit-field">
                  <span className="bit-field-label">
                    <span>{L('TLS / SSL 加密套件黑名单（JA3 指纹微调）', 'TLS/SSL Cipher Blacklist (JA3 Tuning)')}</span>
                    <button
                      type="button"
                      className="bit-link-btn"
                      onClick={() =>
                        setDraft({
                          ...draft,
                          fingerprint: {
                            ...fp,
                            disableSslCipherSuites: fp.disableSslCipherSuites ? '' : '0x002f,0x0035,0x009c'
                          }
                        })
                      }
                    >
                      {fp.disableSslCipherSuites ? L('清空', 'Clear') : L('填入常用预设', 'Insert Preset')}
                    </button>
                  </span>
                  <input
                    value={fp.disableSslCipherSuites || ''}
                    onChange={(e) => setDraft({ ...draft, fingerprint: { ...fp, disableSslCipherSuites: e.target.value } })}
                    placeholder={L('如：0x002f,0x0035（英文逗号隔开）', 'e.g. 0x002f,0x0035 (comma-separated)')}
                  />
                </div>
                <div className="bit-field">
                  <span className="bit-field-label">{L('自定义 Chromium 启动参数（高级）', 'Custom Chromium Launch Flags (Advanced)')}</span>
                  <input
                    value={fp.customLaunchArgs || ''}
                    onChange={(e) => setDraft({ ...draft, fingerprint: { ...fp, customLaunchArgs: e.target.value } })}
                    placeholder={L('如：--force-dark-mode', 'e.g. --force-dark-mode')}
                  />
                </div>
              </div>
            </div>

            {/* 5. Device Fingerprint */}
            <div ref={secFp}>
              <div className="bit-section-heading">{L('指纹配置（真实设备一致性画像）', 'Device Fingerprint (Consistent Hardware Persona)')}</div>
              <div className="bit-form-card">
                <div className="bit-field full">
                  <span className="bit-field-label">{L('终端形态仿真（PC 桌面 / Android / iOS 移动端）', 'Device Form Factor (PC / Android / iOS)')}</span>
                  <div className="bit-segmented">
                    {([
                      ['pc', L('PC 电脑端', 'Desktop PC')],
                      ['android', L('Android 手机仿真', 'Android Mobile')],
                      ['ios', L('iOS 手机仿真', 'iOS Mobile')]
                    ] as const).map(([mode, label]) => (
                      <button
                        key={mode}
                        type="button"
                        className={`bit-seg-btn ${(fp.osType || 'pc') === mode ? 'active' : ''}`}
                        onClick={() => {
                          if (mode === 'pc') {
                            setDraft({
                              ...draft,
                              fingerprint: {
                                ...fp,
                                osType: 'pc',
                                mobileModel: '',
                                maxTouchPoints: 0,
                                deviceScaleFactor: 1,
                                openWidth: 1280,
                                openHeight: 800,
                                viewport: { width: 1920, height: 1080 }
                              }
                            })
                          } else if (mode === 'android') {
                            setDraft({
                              ...draft,
                              fingerprint: {
                                ...fp,
                                osType: 'android',
                                mobileModel: fp.mobileModel || 'Pixel 8 Pro',
                                maxTouchPoints: 5,
                                deviceScaleFactor: 3,
                                openWidth: 430,
                                openHeight: 900,
                                viewport: { width: 412, height: 915 }
                              }
                            })
                          } else {
                            setDraft({
                              ...draft,
                              fingerprint: {
                                ...fp,
                                osType: 'ios',
                                mobileModel: fp.mobileModel || 'iPhone 15 Pro',
                                maxTouchPoints: 5,
                                deviceScaleFactor: 3,
                                openWidth: 420,
                                openHeight: 880,
                                viewport: { width: 393, height: 852 }
                              }
                            })
                          }
                        }}
                      >
                        {label}
                      </button>
                    ))}
                  </div>
                </div>
                {(fp.osType === 'android' || fp.osType === 'ios') && (
                  <>
                    <div className="bit-field">
                      <span className="bit-field-label">{L('仿真手机型号（Client Hints Model）', 'Mobile Device Model (Client Hints)')}</span>
                      <input
                        value={fp.mobileModel || ''}
                        onChange={(e) => setDraft({ ...draft, fingerprint: { ...fp, mobileModel: e.target.value } })}
                        placeholder={fp.osType === 'ios' ? 'iPhone 15 Pro' : 'Pixel 8 Pro'}
                      />
                    </div>
                    <div className="bit-field">
                      <span className="bit-field-label">{L('屏幕像素比 (DPR) / 触控点数', 'Pixel Ratio (DPR) / Touch Points')}</span>
                      <div className="bit-inline-row">
                        <input
                          type="number"
                          step="0.5"
                          min={1}
                          max={4}
                          value={fp.deviceScaleFactor ?? 3}
                          onChange={(e) => setDraft({ ...draft, fingerprint: { ...fp, deviceScaleFactor: Number(e.target.value) } })}
                        />
                        <input
                          type="number"
                          min={1}
                          max={10}
                          value={fp.maxTouchPoints ?? 5}
                          onChange={(e) => setDraft({ ...draft, fingerprint: { ...fp, maxTouchPoints: Number(e.target.value) } })}
                        />
                      </div>
                    </div>
                    {fp.osType === 'ios' && (
                      <div className="bit-field full">
                        <div style={{ fontSize: '11.5px', color: '#92400e', background: '#fffbeb', border: '1px solid #fde68a', borderRadius: '8px', padding: '7px 10px' }}>
                          {L(
                            '提示：iOS 仿真基于 Chromium/Blink 引擎适配移动端页面布局与 UA，高风控移动端业务建议优先选择「Android 手机仿真」（Blink 引擎与 Android Chrome 原生一致）。',
                            'Note: iOS simulation adapts layout & UA on Chromium/Blink. For high-risk mobile targets, Android simulation is recommended (native Blink parity).'
                          )}
                        </div>
                      </div>
                    )}
                  </>
                )}
                <div className="bit-field full">
                  <span className="bit-field-label">{L('真实设备画像预设（OS · 显卡 · 分辨率 · CPU 强一致）', 'Hardware Persona Preset (OS · GPU · Screen · CPU)')}</span>
                  <select
                    value={fp.personaId || ''}
                    onChange={(e) => {
                      const preset = presets.find((p) => p.id === e.target.value)
                      if (!preset) return
                      setDraft({
                        ...draft,
                        fingerprint: {
                          ...fp,
                          personaId: preset.id,
                          os: preset.os,
                          platform: preset.platform,
                          platformVersion: preset.platformVersion,
                          brand: preset.brand,
                          webglVendor: preset.gpuVendor,
                          webglRenderer: preset.gpuRenderer,
                          hardwareConcurrency: preset.hardwareConcurrency,
                          deviceMemory: preset.deviceMemory,
                          viewport: { ...preset.viewport },
                          deviceScaleFactor: preset.deviceScaleFactor
                        }
                      })
                    }}
                  >
                    <option value="">{L('保持当前画像', 'Keep current persona')}</option>
                    {presets.map((p) => (
                      <option key={p.id} value={p.id}>
                        {p.label} ({p.hardwareConcurrency}{L('核', 'C')} / {p.deviceMemory}GB)
                      </option>
                    ))}
                  </select>
                </div>
                <div className="bit-field">
                  <span className="bit-field-label">{L('确定性指纹 Seed', 'Deterministic Seed')}</span>
                  <input type="number" value={fp.seed || 0} onChange={(e) => setDraft({ ...draft, fingerprint: { ...fp, seed: Number(e.target.value) } })} />
                </div>
                <div className="bit-field">
                  <span className="bit-field-label">{L('浏览器品牌 / 操作系统', 'Browser Brand / OS')}</span>
                  <div className="bit-inline-row">
                    <select value={fp.brand || 'Chrome'} onChange={(e) => setDraft({ ...draft, fingerprint: { ...fp, brand: e.target.value } })}>
                      <option value="Chrome">Chrome</option>
                      <option value="Edge">Edge</option>
                    </select>
                    <select
                      value={currentOsKey}
                      onChange={(e) => {
                        const nextOsKey = e.target.value
                        const matchedPreset =
                          nextOsKey === 'windows10'
                            ? presets.find((p) => p.os === 'windows' && p.platformVersion.startsWith('10.'))
                            : nextOsKey === 'windows11'
                              ? presets.find((p) => p.os === 'windows' && p.platformVersion.startsWith('15.'))
                              : presets.find((p) => p.os === 'macos')
                        if (matchedPreset) {
                          setDraft({
                            ...draft,
                            fingerprint: {
                              ...fp,
                              personaId: matchedPreset.id,
                              os: matchedPreset.os,
                              platform: matchedPreset.platform,
                              platformVersion: matchedPreset.platformVersion,
                              brand: matchedPreset.brand,
                              webglVendor: matchedPreset.gpuVendor,
                              webglRenderer: matchedPreset.gpuRenderer,
                              hardwareConcurrency: matchedPreset.hardwareConcurrency,
                              deviceMemory: matchedPreset.deviceMemory,
                              viewport: { ...matchedPreset.viewport },
                              deviceScaleFactor: matchedPreset.deviceScaleFactor
                            }
                          })
                        } else {
                          setDraft({
                            ...draft,
                            fingerprint: {
                              ...fp,
                              os: nextOsKey === 'macos' ? 'macos' : 'windows',
                              platform: nextOsKey === 'macos' ? 'MacIntel' : 'Win32',
                              platformVersion: nextOsKey === 'macos' ? '14.5.0' : nextOsKey === 'windows10' ? '10.0.0' : '15.0.0'
                            }
                          })
                        }
                      }}
                    >
                      <option value="windows11">Windows 11</option>
                      <option value="windows10">Windows 10</option>
                      <option value="macos">macOS</option>
                    </select>
                  </div>
                </div>
                <div className="bit-field">
                  <span className="bit-field-label">{L('语言', 'Language')}</span>
                  <select value={fp.language} onChange={(e) => setDraft({ ...draft, fingerprint: { ...fp, language: e.target.value } })}>
                    {fp.language && !languageOptions.some(([v]) => v === fp.language) && (
                      <option value={fp.language}>{fp.language}{L('（IP 自动同步）', ' (IP Auto-Sync)')}</option>
                    )}
                    {languageOptions.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
                  </select>
                </div>
                <div className="bit-field">
                  <span className="bit-field-label">{L('时区', 'Timezone')}</span>
                  <select value={fp.timezone} onChange={(e) => setDraft({ ...draft, fingerprint: { ...fp, timezone: e.target.value } })}>
                    {fp.timezone && !timezoneOptions.some(([v]) => v === fp.timezone) && (
                      <option value={fp.timezone}>{fp.timezone}{L('（IP 自动同步）', ' (IP Auto-Sync)')}</option>
                    )}
                    {timezoneOptions.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
                  </select>
                </div>
                <div className="bit-field">
                  <span className="bit-field-label">{L('CPU 核心数 / 内存', 'CPU Cores / Memory')}</span>
                  <div className="bit-inline-row">
                    <select value={fp.hardwareConcurrency || 8} onChange={(e) => setDraft({ ...draft, fingerprint: { ...fp, hardwareConcurrency: Number(e.target.value) } })}>
                      {[4, 6, 8, 12, 16].map((n) => <option key={n} value={n}>{L(`${n} 核`, `${n} Cores`)}</option>)}
                    </select>
                    <select value={fp.deviceMemory || 8} onChange={(e) => setDraft({ ...draft, fingerprint: { ...fp, deviceMemory: Number(e.target.value) } })}>
                      {[4, 8].map((n) => <option key={n} value={n}>{n} GB</option>)}
                    </select>
                  </div>
                </div>
                <div className="bit-field">
                  <span className="bit-field-label">{L('分辨率（宽 × 高）', 'Resolution (W × H)')}</span>
                  <div className="bit-inline-row">
                    <input type="number" value={fp.viewport.width} onChange={(e) => setDraft({ ...draft, fingerprint: { ...fp, viewport: { ...fp.viewport, width: Number(e.target.value) } } })} />
                    <input type="number" value={fp.viewport.height} onChange={(e) => setDraft({ ...draft, fingerprint: { ...fp, viewport: { ...fp.viewport, height: Number(e.target.value) } } })} />
                  </div>
                </div>
                <div className="bit-field">
                  <span className="bit-field-label">WebGL Vendor</span>
                  <input value={fp.webglVendor} onChange={(e) => setDraft({ ...draft, fingerprint: { ...fp, webglVendor: e.target.value } })} />
                </div>
                <div className="bit-field">
                  <span className="bit-field-label">WebGL Renderer</span>
                  <input value={fp.webglRenderer} onChange={(e) => setDraft({ ...draft, fingerprint: { ...fp, webglRenderer: e.target.value } })} />
                </div>
                <div className="bit-field">
                  <span className="bit-field-label">WebGPU</span>
                  <div className="bit-segmented">
                    {([
                      ['match-webgl', L('匹配 WebGL', 'Match WebGL')],
                      ['real', L('真实', 'Real')],
                      ['disable', L('禁用', 'Disable')]
                    ] as const).map(([val, label]) => (
                      <button
                        key={val}
                        type="button"
                        className={`bit-seg-btn ${(fp.webGpuMode || 'match-webgl') === val ? 'active' : ''}`}
                        onClick={() => setDraft({ ...draft, fingerprint: { ...fp, webGpuMode: val } })}
                      >
                        {label}
                      </button>
                    ))}
                  </div>
                </div>
                <div className="bit-field">
                  <span className="bit-field-label">{L('Speech Voices（语音列表）', 'Speech Voices')}</span>
                  <div className="bit-segmented">
                    <button
                      type="button"
                      className={`bit-seg-btn ${(fp.speechVoicesMode || 'auto') === 'auto' ? 'active' : ''}`}
                      onClick={() => setDraft({ ...draft, fingerprint: { ...fp, speechVoicesMode: 'auto' } })}
                    >
                      {L('匹配环境语言', 'Match Language')}
                    </button>
                    <button
                      type="button"
                      className={`bit-seg-btn ${fp.speechVoicesMode === 'real' ? 'active' : ''}`}
                      onClick={() => setDraft({ ...draft, fingerprint: { ...fp, speechVoicesMode: 'real' } })}
                    >
                      {L('本机真实', 'Host Real')}
                    </button>
                  </div>
                </div>
                <div className="bit-field full">
                  <span className="bit-field-label">{L('地理位置（Geolocation）', 'Geolocation')}</span>
                  <div className="bit-segmented">
                    {([
                      ['auto', L('基于 IP 自动生成', 'Auto by IP')],
                      ['custom', L('自定义经纬度', 'Custom Coords')],
                      ['block', L('禁止获取', 'Block')]
                    ] as const).map(([val, label]) => (
                      <button
                        key={val}
                        type="button"
                        className={`bit-seg-btn ${(fp.geolocationMode || 'auto') === val ? 'active' : ''}`}
                        onClick={() => setDraft({ ...draft, fingerprint: { ...fp, geolocationMode: val } })}
                      >
                        {label}
                      </button>
                    ))}
                  </div>
                  {fp.geolocationMode === 'custom' && (
                    <div className="bit-inline-row" style={{ marginTop: '8px' }}>
                      <input
                        type="number"
                        step="0.0001"
                        value={fp.geolocationLat ?? ''}
                        onChange={(e) => setDraft({ ...draft, fingerprint: { ...fp, geolocationLat: Number(e.target.value) } })}
                        placeholder={L('纬度 Latitude (如 34.0522)', 'Latitude (e.g. 34.0522)')}
                      />
                      <input
                        type="number"
                        step="0.0001"
                        value={fp.geolocationLng ?? ''}
                        onChange={(e) => setDraft({ ...draft, fingerprint: { ...fp, geolocationLng: Number(e.target.value) } })}
                        placeholder={L('经度 Longitude (如 -118.2437)', 'Longitude (e.g. -118.2437)')}
                      />
                      <input
                        style={{ width: '110px' }}
                        type="number"
                        value={fp.geolocationAccuracy ?? 35}
                        onChange={(e) => setDraft({ ...draft, fingerprint: { ...fp, geolocationAccuracy: Number(e.target.value) } })}
                        placeholder={L('精度(m)', 'Acc (m)')}
                      />
                    </div>
                  )}
                </div>
                <div className="bit-field full">
                  <span className="bit-field-label">{L('媒体设备（Media Devices：麦克风 / 扬声器 / 摄像头）', 'Media Devices (Mic / Speaker / Camera)')}</span>
                  <div className="bit-inline-row" style={{ flexWrap: 'wrap' }}>
                    <div className="bit-segmented">
                      <button
                        type="button"
                        className={`bit-seg-btn ${(fp.mediaDevicesMode || 'noise') === 'noise' ? 'active' : ''}`}
                        onClick={() => setDraft({ ...draft, fingerprint: { ...fp, mediaDevicesMode: 'noise' } })}
                      >
                        {L('按 Seed 模拟', 'Simulate by Seed')}
                      </button>
                      <button
                        type="button"
                        className={`bit-seg-btn ${fp.mediaDevicesMode === 'real' ? 'active' : ''}`}
                        onClick={() => setDraft({ ...draft, fingerprint: { ...fp, mediaDevicesMode: 'real' } })}
                      >
                        {L('真实设备', 'Real Devices')}
                      </button>
                    </div>
                    {(fp.mediaDevicesMode || 'noise') === 'noise' && (
                      <>
                        <select style={{ width: '112px' }} value={fp.audioInputs ?? 1} onChange={(e) => setDraft({ ...draft, fingerprint: { ...fp, audioInputs: Number(e.target.value) } })}>
                          {[0, 1, 2, 3].map((n) => <option key={n} value={n}>{L(`麦克风 ${n}`, `Mic ${n}`)}</option>)}
                        </select>
                        <select style={{ width: '112px' }} value={fp.audioOutputs ?? 1} onChange={(e) => setDraft({ ...draft, fingerprint: { ...fp, audioOutputs: Number(e.target.value) } })}>
                          {[0, 1, 2, 3].map((n) => <option key={n} value={n}>{L(`扬声器 ${n}`, `Spk ${n}`)}</option>)}
                        </select>
                        <select style={{ width: '112px' }} value={fp.videoInputs ?? 1} onChange={(e) => setDraft({ ...draft, fingerprint: { ...fp, videoInputs: Number(e.target.value) } })}>
                          {[0, 1, 2].map((n) => <option key={n} value={n}>{L(`摄像头 ${n}`, `Cam ${n}`)}</option>)}
                        </select>
                      </>
                    )}
                  </div>
                </div>
                <div className="bit-field">
                  <span className="bit-field-label">{L('设备名称（Device Name）', 'Device Name')}</span>
                  <input value={fp.deviceName || ''} onChange={(e) => setDraft({ ...draft, fingerprint: { ...fp, deviceName: e.target.value } })} placeholder="DESKTOP-XXXXXXX" />
                </div>
                <div className="bit-field">
                  <span className="bit-field-label">{L('MAC 地址', 'MAC Address')}</span>
                  <input value={fp.macAddress || ''} onChange={(e) => setDraft({ ...draft, fingerprint: { ...fp, macAddress: e.target.value } })} placeholder="D8-BB-C1-XX-XX-XX" />
                </div>
                <div className="bit-field full">
                  <span className="bit-field-label">{L('C++ 级确定性噪声与隔离开关', 'Native C++ Noise & Isolation Switches')}</span>
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: '8px' }}>
                    <button
                      type="button"
                      className={`bit-toggle-chip ${fp.canvasMode === 'noise' ? 'active' : ''}`}
                      onClick={() => {
                        const nextMode = fp.canvasMode === 'noise' ? 'safe' : 'noise'
                        setDraft({ ...draft, fingerprint: { ...fp, canvasMode: nextMode, canvasNoise: nextMode === 'noise' } })
                      }}
                    >
                      <span className="bit-toggle-dot" /> {L('Canvas 像素噪声（高风控站建议关闭）', 'Canvas Pixel Noise (off for strict sites)')}
                    </button>
                    <button
                      type="button"
                      className={`bit-toggle-chip ${fp.audioNoise ? 'active' : ''}`}
                      onClick={() => setDraft({ ...draft, fingerprint: { ...fp, audioNoise: !fp.audioNoise } })}
                    >
                      <span className="bit-toggle-dot" /> {L('Audio 噪声', 'Audio Noise')}
                    </button>
                    <button
                      type="button"
                      className={`bit-toggle-chip ${(fp.clientRectsNoise ?? true) ? 'active' : ''}`}
                      onClick={() => setDraft({ ...draft, fingerprint: { ...fp, clientRectsNoise: !(fp.clientRectsNoise ?? true) } })}
                    >
                      <span className="bit-toggle-dot" /> {L('ClientRects 噪声', 'ClientRects Noise')}
                    </button>
                    <button
                      type="button"
                      className={`bit-toggle-chip ${(fp.fontProtection ?? true) ? 'active' : ''}`}
                      onClick={() => setDraft({ ...draft, fingerprint: { ...fp, fontProtection: !(fp.fontProtection ?? true) } })}
                    >
                      <span className="bit-toggle-dot" /> {L('字体白名单隔离', 'Font Whitelist Isolation')}
                    </button>
                    <button
                      type="button"
                      className={`bit-toggle-chip ${fp.doNotTrack ? 'active' : ''}`}
                      onClick={() => setDraft({ ...draft, fingerprint: { ...fp, doNotTrack: !fp.doNotTrack } })}
                    >
                      <span className="bit-toggle-dot" /> Do Not Track
                    </button>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </div>

        {/* Fixed Bottom Footer */}
        <footer className="bit-editor-footer">
          <button
            type="button"
            className={`bit-btn-primary ${regenerating ? 'is-loading' : ''}`}
            disabled={regenerating || saving}
            onClick={onRegenerate}
          >
            {regenerating ? <span className="bit-spinner" /> : <Shuffle size={15} />}
            {regenerating ? L('生成中...', 'Generating...') : L('一键随机生成指纹配置', 'Randomize Fingerprint')}
          </button>
          <div className="bit-inline-row">
            <button type="button" className="bit-btn-outline" style={{ height: '34px', padding: '0 18px' }} disabled={saving} onClick={onClose}>{L('取消', 'Cancel')}</button>
            <button
              type="button"
              className={`bit-btn-primary ${saving ? 'is-loading' : ''}`}
              style={{ padding: '0 22px' }}
              disabled={saving}
              onClick={onSave}
            >
              {saving && <span className="bit-spinner" />}
              {saving ? L('保存中...', 'Saving...') : L('确定', 'Save')}
            </button>
          </div>
        </footer>
      </section>
    </div>
  )
}

class AppErrorBoundary extends React.Component<
  { children: React.ReactNode },
  { error: Error | null }
> {
  constructor(props: { children: React.ReactNode }) {
    super(props)
    this.state = { error: null }
  }

  static getDerivedStateFromError(error: Error): { error: Error } {
    return { error }
  }

  render(): React.ReactNode {
    if (this.state.error) {
      const lang = detectInitialLang()
      return (
        <main style={{ display: 'grid', placeContent: 'center', height: '100vh', overflow: 'auto', padding: 24, textAlign: 'center', gap: 12, fontFamily: 'system-ui, sans-serif' }}>
          <h2 style={{ margin: 0, color: '#0f172a' }}>{tr(lang, 'JiePower Browser 界面渲染异常', 'JiePower Browser Render Error')}</h2>
          <pre style={{ margin: 0, padding: 12, borderRadius: 8, background: '#fef2f2', color: '#b91c1c', fontSize: 12, maxWidth: 640, overflow: 'auto', textAlign: 'left' }}>
            {this.state.error.message}
          </pre>
          <div style={{ display: 'flex', justifyContent: 'center', gap: 10 }}>
            <button
              onClick={() => window.location.reload()}
              style={{ padding: '8px 18px', borderRadius: 8, border: 'none', background: '#2563eb', color: '#fff', cursor: 'pointer', fontSize: 13 }}
            >
              {tr(lang, '重新加载界面', 'Reload Interface')}
            </button>
            <button
              onClick={() => { window.jiePower?.windowClose().catch(() => {}) }}
              style={{ padding: '8px 18px', borderRadius: 8, border: '1px solid #cbd5e1', background: '#fff', color: '#334155', cursor: 'pointer', fontSize: 13 }}
            >
              {tr(lang, '关闭窗口', 'Close Window')}
            </button>
          </div>
        </main>
      )
    }
    return this.props.children
  }
}

const rootElement = document.getElementById('root')
if (rootElement) {
  if (!window.jiePower) {
    const lang = detectInitialLang()
    ReactDOM.createRoot(rootElement).render(
      <main style={{ display: 'grid', placeContent: 'center', minHeight: '100vh', textAlign: 'center', gap: '8px' }}>
        <h1>JiePower Browser</h1>
        <p>{tr(lang, '本地客户端桥接未加载，请通过 Tauri 客户端启动。', 'Native desktop bridge not loaded — please launch via the JiePower desktop client.')}</p>
      </main>
    )
  } else {
    ReactDOM.createRoot(rootElement).render(
      <React.StrictMode>
        <AppErrorBoundary>
          <App />
        </AppErrorBoundary>
      </React.StrictMode>
    )
  }
}
