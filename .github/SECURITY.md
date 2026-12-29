# Security Policy

JiePower Browser adopts a **Local-First, Zero-Cloud-Telemetry** security architecture. This document outlines our supported versions, implemented security controls, and responsible vulnerability disclosure process.

---

## 1. Supported Versions

| Version | Security Updates |
|---|---|
| `2.x` (`master`) | ✅ Actively maintained |
| `< 2.0` | ❌ Unsupported |

---

## 2. Security Architecture & Controls

- **At-Rest Envelope Encryption (`enc2:` + Windows DPAPI)**:
  - Sensitive fields across environments, trash, proxy pools, imported cookies, proxy subscriptions, and settings are encrypted with a per-directory 256-bit OS CSPRNG (`getrandom`) data encryption key using **ChaCha20-Poly1305 AEAD** (full 96-bit OS CSPRNG nonces).
  - The master DEK (`vault.key`) is wrapped once using Windows DPAPI (`CryptProtectData` with `CRYPTPROTECT_UI_FORBIDDEN`) under a synchronized init lock with fail-closed behavior (never overwriting an existing `vault.key` on decryption failure) and volatile memory zeroization of key buffers.
  - Plaintext account passwords and 2FA TOTP seeds are never written to `jiepower_start.html` or helper extension `config.json`; the helper extension fetches autofill credentials on demand over authenticated localhost IPC only on exact `https://` host matches.
- **Portable Encrypted Vault Backups (`.jpvault` v2)**:
  - Uses **PBKDF2-HMAC-SHA256 (600,000 iterations)** + **ChaCha20-Poly1305 AEAD** with envelope metadata bound into AEAD AAD and minimum 8-character passphrases (retaining full decryption compatibility with v1 100,000-iteration archives).
  - Backup imports enforce a 50 MB size cap, validate all environment IDs against path traversal, and preserve local executable/extension/API-auth/server settings instead of letting imported files overwrite them.
- **Hardened Local Open API (`127.0.0.1:54345`)**:
  - Binds strictly to loopback (`127.0.0.1`), validates `Host` (anti-DNS Rebinding) and `Origin` (anti-CSRF), rejects duplicate security-sensitive headers and `Transfer-Encoding`, and enforces a 10-second absolute request deadline.
  - **Authentication is enabled by default** (`openApiRequireAuth: true`) with an auto-generated 256-bit OS CSPRNG token (`jp_<64-hex>`) verified in constant time.
  - HTTP mutation endpoints strip privileged fields (`extensionMode`, `enabledExtensions`, `customLaunchArgs`, `browserExecutable`), redact secrets in responses, and expose CDP debugging ports only when explicitly requested (`enableCdp: true`).
- **Proxy Isolation, HTTPS TLS Tunneling & Loopback Port-Scan Defense**:
  - `https` upstream proxies establish verified TLS 1.2/1.3 tunnels via `rustls` + `webpki-roots` before transmitting `Proxy-Authorization` headers (no silent downgrade to plaintext TCP).
  - When `portScanProtection` is enabled, Chromium launches with `--proxy-bypass-list=<-loopback>` (and Camoufox enables `network.proxy.allow_hijacking_localhost`), forcing webpage probes to `127.0.0.1` / `localhost` / `::1` / private LAN ranges through `proxy_bridge`, which blocks them with `403` while allowing only per-session `x-jp-helper-nonce`-authenticated helper traffic.
  - Custom Chromium launch flags use a strict allowlist of benign UI/rendering switches.
- **Supply-Chain & Outbound Request Safety**:
  - Kernel and extension ZIP extraction runs entirely in pure Rust (`zip`) with canonical path containment (anti-Zip-Slip), symlink rejection, entry-count caps, and real-time decompressed byte limits (zero shell/PowerShell invocation).
  - Kernel downloads pin trusted GitHub HTTPS domains and enforce fail-closed SHA-256 verification whenever `SHA256SUMS.txt` is expected or published.
  - Outbound subscription, proxy, and custom translation requests validate URLs against CRLF injection, userinfo tricks, plaintext credential leakage, and SSRF to loopback/private/cloud-metadata IPs.

---

## 3. Reporting a Vulnerability

If you discover a security vulnerability (encryption weakness, SSRF, Open API auth bypass, Zip-Slip, proxy leak, or secret exposure), **please do NOT open a public GitHub Issue with exploit details**.

Please disclose responsibly via:
1. **GitHub Security Advisories** → **Private Vulnerability Report** (recommended).
2. Include the affected component/version, minimal reproduction steps (without real user secrets), impact assessment, and any suggested fix.

We aim to acknowledge reports within **72 hours** and coordinate remediation and disclosure promptly.
