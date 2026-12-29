# JiePower Browser Local Open API Reference

JiePower Browser embeds a multi-threaded Rust Local Open API server listening strictly on loopback `127.0.0.1:<port>` (default **`54345`**, auto-fallback `54346..54365` when occupied, or forced via `JIEPOWER_OPEN_API_PORT`).

Its request/response envelope is protocol-compatible with **BitBrowser Local Open API** (an independent open-source implementation; not affiliated with BitBrowser), allowing Python, Node.js, Playwright, Patchright, Puppeteer, Selenium, Go, C#, and AI Agents to control multiple isolated fingerprint and proxy browser environments concurrently.

Machine-readable OpenAPI 3.1 specification: [`openapi.yaml`](openapi.yaml).

---

## 1. Security Model & Authentication

- **Loopback-Only Binding**: Binds strictly to `127.0.0.1` and never exposes LAN/public listeners.
- **Anti-DNS Rebinding, CSRF & Slowloris Controls**: Enforces strict `Host` allowlist (`127.0.0.1` / `localhost`), blocks cross-origin browser requests (`Origin`), rejects duplicate security headers and `Transfer-Encoding`, and enforces a 10-second absolute request deadline.
- **API Key Authentication Enabled by Default**: New installations enable `openApiRequireAuth: true` and auto-generate a 256-bit OS CSPRNG token (`jp_<64-hex>`). Pass it via either header on all endpoints except `/health`:
  - `x-api-key: <your-token>`
  - `Authorization: Bearer <your-token>`
- **Privileged Field Filtering & Response Redaction**: HTTP API mutations strip `extensionMode`, `enabledExtensions`, `customLaunchArgs`, and `browserExecutable`; responses mask `accountPassword`, `twoFaSecret`, and `proxy.password` as `"***"`.
- **Opt-In CDP Debugging**: `/browser/open` starts in stealth `"native"` mode by default; pass `"enableCdp": true` when attaching Playwright/Puppeteer.
- **Atomic Concurrency Guard**: Concurrent `/browser/open` calls use atomic slots and return `HTTP 429` (`CONCURRENCY_LIMIT_REACHED`) when `maxConcurrent` is reached.

---

## 2. Response Envelope

Success:
```json
{
  "success": true,
  "msg": "ok",
  "data": { ... }
}
```

Error:
```json
{
  "success": false,
  "msg": "Error description",
  "data": null
}
```

---

## 3. Core Endpoints

| Method | Path | Description |
|---|---|---|
| `GET` / `POST` | `/health` | Liveness check (returns version, running count, `maxConcurrent`, `authRequired`) |
| `POST` / `GET` | `/browser/list` | List profiles with pagination / group / name filters (secrets redacted) |
| `POST` | `/browser/create` | Create an isolated profile (auto-generates hardware persona if omitted) |
| `POST` | `/browser/update` | Update profile fields (alias `/browser/update/partial`) |
| `POST` | `/browser/delete` | Close and delete a profile (`removeProfile: true` also wipes disk profile) |
| `POST` | `/browser/open` | Launch profile; pass `"enableCdp": true` to receive `ws` / `cdpEndpoint` |
| `POST` | `/browser/close` | Gracefully close a profile and release its local proxy bridge |
| `POST` | `/browser/close/all` | Close all running profiles |
| `POST` | `/browser/pids/alive` | Batch query verified PIDs of running profiles |
| `POST` | `/windowbounds` | Native Win32 `<5ms` grid tiling of all open browser windows |
| `POST` | `/browser/bounds` | Persist window position/size for a profile |

---

## 4. Request Examples

### 4.1 Create Profile (`POST /browser/create`)
```json
{
  "name": "US-Shop-01",
  "group": "Default",
  "os": "windows",
  "engineType": "chromium",
  "homepage": "https://www.browserscan.net",
  "proxy": {
    "enabled": true,
    "type": "socks5",
    "host": "198.51.100.10",
    "port": 1080,
    "username": "user01",
    "password": "secret"
  }
}
```

> Pass `"engineType": "firefox"` to launch with the Camoufox (Firefox 159) antidetect engine.

### 4.2 Open Profile & Attach Playwright (`POST /browser/open`)
```json
{
  "id": "<profile-id>",
  "enableCdp": true,
  "restartIfRunning": false,
  "startUrl": "https://example.com"
}
```

Response:
```json
{
  "success": true,
  "msg": "ok",
  "data": {
    "id": "<profile-id>",
    "pid": 24188,
    "http": "127.0.0.1:19222",
    "ws": "ws://127.0.0.1:19222/devtools/browser/...",
    "cdpEndpoint": "http://127.0.0.1:19222",
    "executable": "C:\\Users\\...\\chrome.exe",
    "alreadyRunning": false
  }
}
```

> Omit `"enableCdp"` (or set `"enableCdp": false`) for pure manual browsing without exposing a local debugging port.

---

## 5. Runnable Concurrent Examples

- Python (Playwright concurrent multi-profile isolation): [`docs/examples/playwright_concurrent.py`](examples/playwright_concurrent.py)
- Node.js (Playwright concurrent multi-profile isolation): [`docs/examples/playwright_concurrent.mjs`](examples/playwright_concurrent.mjs)
