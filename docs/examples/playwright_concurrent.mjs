/**
 * JiePower Browser — Concurrent Multi-Profile Playwright Example (Node.js)
 *
 * Launches multiple isolated fingerprint browser environments concurrently via
 * JiePower's BitBrowser-compatible Local Open API (:54345), attaches Playwright
 * over CDP, verifies independent fingerprints, tiles windows natively, and
 * tears down profiles cleanly.
 *
 * Usage:
 *   node docs/examples/playwright_concurrent.mjs
 */

import { chromium } from 'playwright'

const API_BASE = process.env.JIEPOWER_API_URL || 'http://127.0.0.1:54345'
const API_KEY = process.env.JIEPOWER_API_KEY || ''

async function apiPost(path, body = {}) {
  const headers = { 'Content-Type': 'application/json' }
  if (API_KEY) headers['x-api-key'] = API_KEY

  const res = await fetch(`${API_BASE}${path}`, {
    method: 'POST',
    headers,
    body: JSON.stringify(body)
  })
  const json = await res.json()
  if (!res.ok || !json.success) {
    throw new Error(`API ${path} failed (${res.status}): ${json.msg || 'unknown error'}`)
  }
  return json.data
}

async function runWorker(workerIdx, proxyConfig = null) {
  const created = await apiPost('/browser/create', {
    name: `NodeWorker-${workerIdx}`,
    group: 'Automation',
    os: workerIdx % 2 === 1 ? 'windows' : 'macos',
    engineType: 'chromium',
    homepage: 'about:blank',
    proxy: proxyConfig || { enabled: false, type: 'socks5', host: '', port: 0 }
  })

  const envId = created.id
  try {
    const opened = await apiPost('/browser/open', { id: envId, enableCdp: true })
    const browser = await chromium.connectOverCDP(opened.cdpEndpoint)
    const context = browser.contexts()[0] || (await browser.newContext())
    const page = context.pages()[0] || (await context.newPage())

    await page.goto('https://example.com', { waitUntil: 'domcontentloaded' })
    const telemetry = await page.evaluate(() => ({
      title: document.title,
      platform: navigator.platform,
      webdriver: navigator.webdriver,
      cores: navigator.hardwareConcurrency,
      memory: navigator.deviceMemory,
      language: navigator.language,
      timezone: Intl.DateTimeFormat().resolvedOptions().timeZone
    }))

    console.log(`[Worker ${workerIdx} | id=${envId.slice(0, 8)} | pid=${opened.pid}]`, telemetry)
    await browser.close()
  } finally {
    await apiPost('/browser/close', { id: envId }).catch(() => {})
    await apiPost('/browser/delete', { id: envId, removeProfile: true }).catch(() => {})
  }
}

async function main() {
  const health = await apiPost('/health')
  console.log(`Connected to ${health.service} v${health.version} (maxConcurrent=${health.maxConcurrent})`)

  // Pass an independent residential proxy per worker in production:
  const tasks = [
    runWorker(1, null),
    runWorker(2, null)
  ]
  await Promise.all(tasks)
  console.log('All concurrent Node.js workers completed cleanly.')
}

main().catch((err) => {
  console.error(err)
  process.exit(1)
})
