import { open, save } from '@tauri-apps/plugin-dialog'
import { openUrl, revealItemInDir } from '@tauri-apps/plugin-opener'
import { detectInitialLang, tr } from './i18n'
import type {
  ActivationInput,
  AppLogEntry,
  AppSettings,
  BackupResult,
  BrowserEnvironment,
  DiagnosticBundleResult,
  ExtensionItem,
  FingerprintProfile,
  KernelInfo,
  KernelKind,
  LaunchResult,
  LicenseState,
  OpenApiHealthProbe,
  OpenApiRequestLog,
  OpenApiStatus,
  OrphanCleanResult,
  PageTranslateTestResult,
  PersonaPreset,
  PoolProxy,
  PreflightResult,
  ProxyConfig,
  ProxyTestResult,
  RestoreResult,
  RuntimeOverview,
  RuntimeStatus,
  StorageStats,
  SubscriptionProxyNode,
  SystemMetrics,
  WindowSyncStatus
} from '../../shared/types'

type TauriInvoke = <T>(command: string, args?: Record<string, unknown>) => Promise<T>

function isTauriRuntime(): boolean {
  return '__TAURI_INTERNALS__' in window
}

async function invoke<T>(command: string, args?: Record<string, unknown>): Promise<T> {
  const tauri = await import('@tauri-apps/api/core')
  return (tauri.invoke as TauriInvoke)<T>(command, args)
}

const fallbackSettings: AppSettings = {
  browserExecutable: '',
  defaultHomepage: 'https://www.browserscan.net',
  licenseServerUrl: 'http://localhost:8787',
  privacyMode: true,
  groupOptions: ['默认分组'],
  tagOptions: ['常用', '测试'],
  extensionPaths: []
}

const fallbackLicense: LicenseState = {
  activated: true,
  licenseKey: 'PERSONAL-LOCAL',
  plan: 'team',
  userEmail: 'personal@local',
  environmentLimit: 999,
  expiresAt: '2099-12-31T23:59:59.000Z',
  deviceId: 'jiepower-local',
  updatedAt: new Date().toISOString(),
  status: 'active'
}

function createTauriApi() {
  return {
    listEnvironments: (): Promise<BrowserEnvironment[]> => invoke('list_environments'),
    saveEnvironment: (environment: Partial<BrowserEnvironment>): Promise<BrowserEnvironment> =>
      invoke('save_environment', { input: environment }),
    duplicateEnvironment: (id: string): Promise<BrowserEnvironment> => invoke('duplicate_environment', { id }),
    deleteEnvironment: (id: string): Promise<void> => invoke('delete_environment', { id }),
    preflightEnvironment: (id: string): Promise<PreflightResult> => invoke('preflight_environment', { id }),
    launchEnvironment: (id: string, force = false): Promise<LaunchResult> =>
      invoke('launch_environment', force ? { id, force: true } : { id }),
    closeEnvironment: (id: string): Promise<RuntimeStatus | null> => invoke('close_environment', { id }),
    listRuntimeStatuses: (): Promise<RuntimeStatus[]> => invoke('list_runtime_statuses'),
    detectProxy: (): Promise<ProxyConfig | null> => invoke('detect_proxy'),
    testProxyConfig: (proxy: ProxyConfig, bypassEntry = false): Promise<ProxyTestResult> =>
      invoke('test_proxy_config', { proxy, bypassEntry }),
    fetchProxySubscription: (url: string): Promise<SubscriptionProxyNode[]> =>
      invoke('fetch_proxy_subscription', { url }),
    checkProxyIp: (id: string): Promise<BrowserEnvironment> => invoke('check_proxy_ip', { id }),
    generateFingerprint: (os?: string): Promise<FingerprintProfile> => invoke('generate_fingerprint', os ? { os } : undefined),
    listPersonaPresets: (): Promise<PersonaPreset[]> => invoke('list_persona_presets'),
    listKernels: (): Promise<KernelInfo[]> => invoke('list_kernels'),
    registerKernel: (input: { name: string; kind: KernelKind; version: string; executable: string }): Promise<KernelInfo> =>
      invoke('register_kernel', input),
    removeKernel: (id: string): Promise<void> => invoke('remove_kernel', { id }),
    installKernelFromGithub: (kind: KernelKind): Promise<KernelInfo> =>
      invoke('install_kernel_from_github', { kind }),
    batchLaunchEnvironments: (ids: string[]): Promise<Array<{ id: string; ok: boolean; error?: string }>> =>
      invoke('batch_launch_environments', { ids }),
    batchCloseEnvironments: (ids: string[]): Promise<Array<{ id: string; ok: boolean; error?: string }>> =>
      invoke('batch_close_environments', { ids }),
    batchUpdateGroup: (ids: string[], group: string): Promise<number> =>
      invoke('batch_update_group', { ids, group }),
    batchDeleteEnvironments: (ids: string[], removeProfiles = false): Promise<number> =>
      invoke('batch_delete_environments', { ids, removeProfiles }),
    batchRegenerateFingerprints: (ids: string[]): Promise<number> =>
      invoke('batch_regenerate_fingerprints', { ids }),
    batchClearCaches: (ids: string[]): Promise<{ environments: number; items: number }> =>
      invoke('batch_clear_caches', { ids }),
    listProxyPool: (): Promise<PoolProxy[]> => invoke('list_proxy_pool'),
    importProxyPool: (rawText: string, defaultType = 'http'): Promise<{ added: number; skipped: number; total: number; items: PoolProxy[] }> =>
      invoke('import_proxy_pool', { rawText, defaultType }),
    deletePoolProxy: (id: string): Promise<PoolProxy[]> => invoke('delete_pool_proxy', { id }),
    batchDeletePoolProxies: (ids: string[]): Promise<PoolProxy[]> =>
      invoke('batch_delete_pool_proxies', { ids }),
    updatePoolProxy: (
      id: string,
      input: { proxyType: string; host: string; port: number; username: string; password: string }
    ): Promise<PoolProxy> =>
      invoke('update_pool_proxy', {
        id,
        proxyType: input.proxyType,
        host: input.host,
        port: input.port,
        username: input.username,
        password: input.password
      }),
    checkPoolProxy: (id: string): Promise<PoolProxy> => invoke('check_pool_proxy', { id }),
    assignProxyToEnvironments: (proxyId: string, environmentIds: string[]): Promise<number> =>
      invoke('assign_proxy_to_environments', { proxyId, environmentIds }),
    autoAssignUnusedProxies: (environmentIds: string[]): Promise<{ assigned: number; requested: number; remainingUnused: number }> =>
      invoke('auto_assign_unused_proxies', { environmentIds }),
    importEnvironmentCookies: (id: string, rawText: string): Promise<{ count: number; path: string }> =>
      invoke('import_environment_cookies', { id, rawText }),
    exportEnvironmentCookies: (id: string): Promise<{ count: number; cookies: unknown[] }> =>
      invoke('export_environment_cookies', { id }),
    clearEnvironmentCookies: (id: string): Promise<number> =>
      invoke('clear_environment_cookies', { id }),
    clearEnvironmentCache: (id: string): Promise<{ cleared: string[]; count: number }> =>
      invoke('clear_environment_cache', { id }),
    getSystemMetrics: (): Promise<SystemMetrics> => invoke('get_system_metrics'),
    getRuntimeOverview: (): Promise<RuntimeOverview> => invoke('get_runtime_overview'),
    getStorageStats: (): Promise<StorageStats> => invoke('get_storage_stats'),
    cleanOrphanProfiles: (): Promise<OrphanCleanResult> => invoke('clean_orphan_profiles'),
    arrangeWindows: (): Promise<number> => invoke('arrange_windows'),
    batchCreateEnvironments: (opts: { count: number; prefix: string; group: string; os: string; engineType: string; useProxyPool: boolean }): Promise<number> =>
      invoke('batch_create_environments', {
        count: opts.count,
        prefix: opts.prefix,
        group: opts.group,
        os: opts.os,
        engineType: opts.engineType,
        useProxyPool: opts.useProxyPool
      }),
    importEnvironmentsCsv: (csvText: string): Promise<{ imported: number; skipped: number }> =>
      invoke('import_environments_csv', { csvText }),
    exportEnvironmentsCsv: (): Promise<string> => invoke('export_environments_csv'),
    listTrashEnvironments: (): Promise<BrowserEnvironment[]> => invoke('list_trash_environments'),
    restoreTrashEnvironments: (ids: string[]): Promise<number> => invoke('restore_trash_environments', { ids }),
    purgeTrashEnvironments: (ids: string[]): Promise<number> => invoke('purge_trash_environments', { ids }),
    deleteFailedPoolProxies: (): Promise<PoolProxy[]> => invoke('delete_failed_pool_proxies'),
    clearDiagnosticsLogs: (): Promise<void> => invoke('clear_diagnostics_logs'),
    installExtensionItem: (sourcePath: string): Promise<ExtensionItem> => invoke('install_extension_item', { sourcePath }),
    pickExtensionSource: async (directory = true): Promise<string | null> => {
      const lang = detectInitialLang()
      const path = await open({
        title: directory
          ? tr(lang, '选择解压后的扩展目录', 'Select unpacked extension folder')
          : tr(lang, '选择扩展压缩包 (.zip)', 'Select extension archive (.zip)'),
        multiple: false,
        directory,
        filters: directory ? undefined : [{ name: 'Extension Archive', extensions: ['zip'] }]
      })
      return typeof path === 'string' ? path : null
    },
    getOpenApiStatus: (): Promise<OpenApiStatus> => invoke('get_open_api_status'),
    probeOpenApiHealth: (): Promise<OpenApiHealthProbe> => invoke('probe_open_api_health'),
    openPathInExplorer: (path: string): Promise<void> => invoke('open_path_in_explorer', { path }),
    checkExtensionsHealth: (): Promise<Record<string, boolean>> => invoke('check_extensions_health'),
    startOpenApi: (): Promise<OpenApiStatus> => invoke('start_open_api'),
    stopOpenApi: (): Promise<OpenApiStatus> => invoke('stop_open_api'),
    regenerateOpenApiToken: (): Promise<OpenApiStatus> => invoke('regenerate_open_api_token'),
    getOpenApiLogs: (): Promise<OpenApiRequestLog[]> => invoke('get_open_api_logs'),
    clearOpenApiLogs: (): Promise<void> => invoke('clear_open_api_logs'),
    getWindowSyncStatus: (): Promise<WindowSyncStatus> => invoke('get_window_sync_status'),
    startWindowSync: (
      masterId: string,
      slaveIds: string[],
      syncMouse = true,
      syncKeyboard = true,
      humanizeDelayMs = 45,
      humanizeOffsetPx = 3
    ): Promise<WindowSyncStatus> =>
      invoke('start_window_sync', { masterId, slaveIds, syncMouse, syncKeyboard, humanizeDelayMs, humanizeOffsetPx }),
    stopWindowSync: (): Promise<WindowSyncStatus> => invoke('stop_window_sync'),
    dispatchSyncTexts: (ids: string[], lines: string[], charDelayMs = 45): Promise<number> =>
      invoke('dispatch_sync_texts', { ids, lines, charDelayMs }),
    warmupEnvironment: (id: string): Promise<LaunchResult> => invoke('warmup_environment', { id }),
    pickExecutableFile: async (): Promise<string | null> => {
      const lang = detectInitialLang()
      const path = await open({
        title: tr(lang, '选择浏览器内核可执行文件', 'Select browser kernel executable'),
        multiple: false,
        directory: false,
        filters: [{ name: 'Browser Kernel', extensions: ['exe'] }]
      })
      return typeof path === 'string' ? path : null
    },
    pickKernelZipFile: async (): Promise<string | null> => {
      const lang = detectInitialLang()
      const path = await open({
        title: tr(lang, '选择自研 JiePower-Chromium 内核压缩包 (.zip)', 'Select JiePower-Chromium kernel archive (.zip)'),
        multiple: false,
        directory: false,
        filters: [{ name: 'JiePower Kernel Archive', extensions: ['zip'] }]
      })
      return typeof path === 'string' ? path : null
    },
    importJiepowerKernelZip: (zipPath: string): Promise<KernelInfo> =>
      invoke('import_jiepower_kernel_zip', { zipPath }),
    getLicense: (): Promise<LicenseState> => invoke<LicenseState>('get_license').catch(() => fallbackLicense),
    activateLicense: (input: ActivationInput): Promise<LicenseState> => invoke('activate_license', { input }),
    validateLicense: (): Promise<LicenseState> => invoke('validate_license'),
    resetLicense: (): Promise<LicenseState> => invoke('reset_license'),
    getSettings: (): Promise<AppSettings> => invoke<AppSettings>('get_settings').catch(() => fallbackSettings),
    updateSettings: (settings: Partial<AppSettings>): Promise<AppSettings> => invoke('update_settings', { input: settings }),
    testPageTranslate: (opts: {
      sampleText?: string
      targetLang?: string
      engine?: string
      customUrl?: string
      customKey?: string
      customModel?: string
    }): Promise<PageTranslateTestResult> =>
      invoke('test_page_translate', {
        sampleText: opts.sampleText || '',
        targetLang: opts.targetLang,
        engine: opts.engine,
        customUrl: opts.customUrl,
        customKey: opts.customKey,
        customModel: opts.customModel
      }),
    exportBackup: async (password?: string): Promise<BackupResult | null> => {
      const lang = detectInitialLang()
      const ext = password ? 'jpvault' : 'json'
      const path = await save({
        title: password
          ? tr(lang, '导出加密保险箱备份 (.jpvault)', 'Export Encrypted Vault (.jpvault)')
          : tr(lang, '导出本地 JSON 备份', 'Export Local JSON Backup'),
        defaultPath: `jiepower-backup-${new Date().toISOString().slice(0, 10)}.${ext}`,
        filters: password
          ? [{ name: 'JiePower Encrypted Vault', extensions: ['jpvault', 'json'] }]
          : [{ name: 'JiePower Backup', extensions: ['json', 'jpvault'] }]
      })
      return path ? invoke('export_backup', { path, password: password || null }) : null
    },
    importBackup: async (password?: string): Promise<RestoreResult | null> => {
      const lang = detectInitialLang()
      const path = await open({
        title: tr(lang, '选择备份或加密保险箱文件 (.jpvault / .json)', 'Select Backup or Encrypted Vault (.jpvault / .json)'),
        multiple: false,
        directory: false,
        filters: [{ name: 'JiePower Backup / Vault', extensions: ['jpvault', 'json'] }]
      })
      return typeof path === 'string' ? invoke('import_backup', { path, password: password || null }) : null
    },
    exportDiagnosticBundle: async (): Promise<DiagnosticBundleResult | null> => {
      const lang = detectInitialLang()
      const path = await save({
        title: tr(lang, '导出脱敏诊断支持包', 'Export Redacted Diagnostic Bundle'),
        defaultPath: `jiepower-diagnostics-${new Date().toISOString().slice(0, 10)}.json`,
        filters: [{ name: 'JiePower Diagnostics', extensions: ['json'] }]
      })
      return path ? invoke('export_diagnostic_bundle', { path }) : null
    },
    getDiagnosticsLogs: (): Promise<AppLogEntry[]> => invoke('get_diagnostics_logs'),
    openDiagnosticsLog: async (): Promise<string> => {
      const path = await invoke<string>('open_diagnostics_log')
      await revealItemInDir(path)
      return path
    },
    openExternal: (url: string): Promise<void> => openUrl(url),
    windowMinimize: async (): Promise<void> => {
      const { getCurrentWindow } = await import('@tauri-apps/api/window')
      await getCurrentWindow().minimize()
    },
    windowToggleMaximize: async (): Promise<boolean> => {
      const { getCurrentWindow } = await import('@tauri-apps/api/window')
      const win = getCurrentWindow()
      await win.toggleMaximize()
      return win.isMaximized()
    },
    windowClose: async (): Promise<void> => {
      const { getCurrentWindow } = await import('@tauri-apps/api/window')
      await getCurrentWindow().close()
    },
    windowIsMaximized: async (): Promise<boolean> => {
      const { getCurrentWindow } = await import('@tauri-apps/api/window')
      return getCurrentWindow().isMaximized()
    }
  }
}

export type JiePowerApi = ReturnType<typeof createTauriApi>

declare global {
  interface Window {
    jiePower: JiePowerApi
  }
}

export function installTauriBridge(): void {
  if (!isTauriRuntime()) return
  window.jiePower = createTauriApi()
}
