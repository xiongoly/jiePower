export type ProxyType = 'http' | 'https' | 'socks5'
export type KernelKind = 'jiepower-chromium' | 'fingerprint-chromium' | 'camoufox' | 'system-chrome'

export interface KernelInfo {
  id: string
  name: string
  kind: KernelKind
  version: string
  executable: string
  isAntidetect: boolean
  source: string
}

export interface PersonaPreset {
  id: string
  label: string
  os: 'windows' | 'macos' | 'linux'
  platform: string
  platformVersion: string
  brand: string
  gpuVendor: string
  gpuRenderer: string
  hardwareConcurrency: number
  deviceMemory: number
  viewport: {
    width: number
    height: number
  }
  deviceScaleFactor: number
}

export interface WindowBounds {
  left: number
  top: number
  width: number
  height: number
}

export interface FingerprintProfile {
  seed?: number
  personaId?: string
  engineType?: 'chromium' | 'firefox'
  kernelId?: string
  osType?: 'pc' | 'android' | 'ios'
  mobileModel?: string
  maxTouchPoints?: number
  brand?: string
  brandVersion?: string
  os?: string
  userAgent: string
  platform: string
  platformVersion?: string
  language: string
  timezone: string
  autoGeoSync?: boolean
  hardwareConcurrency?: number
  deviceMemory?: number
  viewport: {
    width: number
    height: number
  }
  deviceScaleFactor?: number
  webglVendor: string
  webglRenderer: string
  webglParams?: {
    maxTextureSize?: number
    maxRenderbufferSize?: number
    maxVertexAttribs?: number
    maxCombinedTextureImageUnits?: number
  }
  canvasNoise: boolean
  canvasMode?: 'safe' | 'noise'
  audioNoise: boolean
  clientRectsNoise?: boolean
  fontProtection?: boolean
  webRtcMode: 'replace' | 'disable' | 'proxy' | 'real'
  portScanProtection?: boolean
  portScanWhitelist?: string
  geolocationMode?: 'auto' | 'custom' | 'block'
  geolocationLat?: number
  geolocationLng?: number
  geolocationAccuracy?: number
  webGpuMode?: 'match-webgl' | 'real' | 'disable'
  speechVoicesMode?: 'auto' | 'real'
  mediaDevicesMode?: 'noise' | 'real'
  audioInputs?: number
  audioOutputs?: number
  videoInputs?: number
  deviceName?: string
  macAddress?: string
  hardwareAcceleration?: boolean
  clearCacheOnLaunch?: boolean
  clearCookiesOnLaunch?: boolean
  clearHistoryOnLaunch?: boolean
  muteAudio?: boolean
  disableImages?: boolean
  abortImageMaxSizeKb?: number
  disableAutoplay?: boolean
  disableNotifications?: boolean
  openWidth?: number
  openHeight?: number
  startMaximized?: boolean
  rememberWindowBounds?: boolean
  lastWindowBounds?: WindowBounds | null
  disableSslCipherSuites?: string
  customLaunchArgs?: string
  enableHelperExtension?: boolean
  enableAutoFill?: boolean
  doNotTrack: boolean
  disableSpoofing?: string[]
}

export interface ProxyConfig {
  enabled: boolean
  type: ProxyType
  host: string
  port: number
  username?: string
  password?: string
  blockOnFail?: boolean
  stopWhileIpChange?: boolean
  stopWhileCountryChange?: boolean
  bypassList?: string
}

export interface ProxyTestResult {
  ok: boolean
  ip: string
  country: string
  countryCode: string
  city: string
  timezone: string
  language: string
  latencyMs: number
  org: string
  ipType?: 'residential' | 'datacenter' | 'unknown'
  proxyKey?: string
  checkedAt?: string
}

export interface PoolProxy {
  id: string
  name: string
  type: ProxyType
  host: string
  port: number
  username: string
  password: string
  country: string
  countryCode?: string
  city: string
  exitIp: string
  timezone: string
  language?: string
  org?: string
  ipType?: 'residential' | 'datacenter' | 'unknown' | ''
  latencyMs?: number | null
  status?: 'untested' | 'ok' | 'error' | ''
  lastError?: string
  checkedAt: string
  createdAt: string
}

export interface ProxyCheckResult {
  ip: string
  country: string
  countryCode?: string
  region: string
  city: string
  timezone?: string
  language?: string
  latitude?: number
  longitude?: number
  org: string
  ipType?: 'residential' | 'datacenter' | 'unknown'
  proxyKey?: string
  checkedAt: string
}

export type HealthCheckStatus = 'ok' | 'warn' | 'error'

export interface HealthCheckItem {
  key: string
  title: string
  status: HealthCheckStatus
  detail: string
}

export interface BrowserEnvironment {
  id: string
  name: string
  group: string
  tags: string[]
  notes: string
  homepage: string
  extraUrls?: string[]
  platform?: string
  accountUsername?: string
  accountPassword?: string
  twoFaSecret?: string
  allowMultiOpen?: boolean
  extensionMode?: 'global' | 'custom' | 'none'
  enabledExtensions?: string[]
  fingerprint: FingerprintProfile
  proxy: ProxyConfig
  proxyCheck?: ProxyCheckResult
  createdAt: string
  updatedAt: string
  lastOpenedAt?: string
  deletedAt?: string
}

export interface LaunchResult {
  environmentId: string
  pid: number
  executable: string
  extensionPaths: string[]
  startedAt: string
  alreadyRunning: boolean
  preflight?: PreflightResult
  /** Ephemeral loopback DevTools port, present only for debugging launches. */
  cdpPort?: number
  /** ``http://127.0.0.1:<cdpPort>`` for attaching a CDP/Playwright controller. */
  cdpEndpoint?: string
  /** How a page controller can drive this runtime: ``cdp`` or ``none``. */
  controlChannel?: 'cdp' | 'none'
}

export interface RuntimeStatus {
  environmentId: string
  pid: number
  executable: string
  extensionPaths: string[]
  startedAt: string
  running: boolean
  cdpPort?: number
  cdpEndpoint?: string
  /** How a page controller can drive this runtime: ``cdp`` or ``none``. */
  controlChannel?: 'cdp' | 'none'
}

export interface AppLogEntry {
  id: string
  level: 'info' | 'warn' | 'error'
  message: string
  context?: Record<string, string | number | boolean | null>
  createdAt: string
}

export interface AppSettings {
  browserExecutable: string
  defaultHomepage: string
  licenseServerUrl: string
  privacyMode: boolean
  groupOptions: string[]
  tagOptions: string[]
  defaultProxyEntryEnabled?: boolean
  defaultProxyEntryType?: ProxyType
  defaultProxyEntryHost?: string
  defaultProxyEntryPort?: number
  defaultProxyEntryUsername?: string
  defaultProxyEntryPassword?: string
  defaultProxySubscriptionUrl?: string
  openApiEnabled?: boolean
  openApiPort?: number
  openApiMaxConcurrent?: number
  openApiRequireAuth?: boolean
  openApiToken?: string
  minimizeToTrayOnClose?: boolean
  showInfoStartPage?: boolean
  verifyBeforeLaunch?: boolean
  verifyProxyCacheMinutes?: number
  uiLanguage?: 'zh-CN' | 'en-US'
  pageTranslateEnabled?: boolean
  pageTranslateAuto?: boolean
  pageTranslateTargetLang?: string
  pageTranslateMode?: 'bilingual' | 'replace'
  pageTranslateEngine?: 'google' | 'bing' | 'custom'
  pageTranslateShowFloating?: boolean
  pageTranslateCustomUrl?: string
  pageTranslateCustomKey?: string
  pageTranslateCustomModel?: string
  bookmarks?: BookmarkItem[]
  extensionItems?: ExtensionItem[]
  extensionPaths: string[]
}

export interface BookmarkItem {
  name: string
  url: string
}

export interface ExtensionItem {
  id: string
  name: string
  path: string
  enabled: boolean
  addedAt?: string
}

export interface OpenApiRequestLog {
  id: string
  timestamp: string
  method: string
  path: string
  status: number
  durationMs: number
  ok: boolean
}

export interface WindowSyncStatus {
  active: boolean
  masterId: string
  masterPid: number
  slaveIds: string[]
  slaveCount: number
  syncMouse: boolean
  syncKeyboard: boolean
  humanizeDelayMs?: number
  humanizeOffsetPx?: number
}

export interface OpenApiStatus {
  running: boolean
  port: number
  maxConcurrent: number
  requireAuth: boolean
  token: string
  endpoint: string
  lastError: string
}

export interface SubscriptionProxyNode {
  name: string
  type: ProxyType
  host: string
  port: number
  username: string
  password: string
}

export type LicensePlan = 'trial' | 'starter' | 'pro' | 'team'
export type LicenseStatus = 'unused' | 'active' | 'disabled'

export interface LicenseState {
  activated: boolean
  licenseKey: string
  plan: LicensePlan
  userEmail: string
  environmentLimit: number
  expiresAt: string
  deviceId: string
  updatedAt: string
  lastValidatedAt?: string
  activatedAt?: string
  status?: LicenseStatus
  validationMode?: 'online' | 'offline-grace'
  lastValidationError?: string
}

export function isUnlimitedEnvironmentLicense(license: Pick<LicenseState, 'licenseKey'>): boolean {
  return license.licenseKey === 'PERSONAL-LOCAL'
}

export interface ActivationInput {
  licenseKey: string
  userEmail: string
}

export interface WindowsOsInfo {
  osName: string
  displayVersion: string
  build: number
  label: string
  supported: boolean
}

export interface SystemMetrics {
  totalMemoryMb: number
  usedMemoryMb: number
  freeMemoryMb: number
  memoryPercent: number
  processMemoryMb: Record<string, number>
  osInfo?: WindowsOsInfo
}

export interface PageTranslateTestResult {
  ok: boolean
  original: string
  translated: string
  engine: string
  targetLang: string
  latencyMs: number
}

export interface BackupResult {
  path: string
  environmentCount: number
  proxyCount?: number
  encrypted?: boolean
  exportedAt: string
}

export interface RestoreResult {
  path: string
  environmentCount: number
  proxyCount?: number
  encrypted?: boolean
  restoredAt: string
}

export interface DiagnosticBundleResult {
  path: string
  logCount: number
  generatedAt: string
}

export interface OpenApiHealthProbe {
  ok: boolean
  statusCode: number
  latencyMs: number
  endpoint: string
  data?: {
    service?: string
    version?: string
    runningCount?: number
    maxConcurrent?: number
  }
}

export interface PreflightResult {
  environmentId: string
  canLaunch: boolean
  checkedAt: string
  checks: HealthCheckItem[]
}

export interface RuntimeOverview {
  runtimes: RuntimeStatus[]
  metrics: SystemMetrics
}

export interface StorageStats {
  dataDir: string
  profilesDir: string
  profilesBytes: number
  kernelsBytes: number
  profileFolderCount: number
  orphanFolderCount: number
  orphanBytes: number
}

export interface OrphanCleanResult {
  removedCount: number
  freedBytes: number
}
