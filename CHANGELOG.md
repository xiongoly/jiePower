# Changelog

All notable changes to **JiePower Browser** are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [2.0.0] - 2026-12-29

### Added
- **Windows 10 / 11 Native Compatibility & Bilingual UI (`en-US` / `zh-CN`)**: Native Win32 process checks, multi-protocol registry proxy detection, Windows 10/11 persona generation, embedded WebView2 bootstrapper, bilingual NSIS installer, and instant UI + tray language switching.
- **Verified HTTPS Proxy TLS Tunneling**: `proxy_bridge` now establishes verified TLS 1.2/1.3 tunnels via `rustls` + `webpki-roots` for `https` upstreams with bounded connection concurrency.
- **Pure-Rust Safe ZIP Extractor**: Replaced PowerShell ZIP extraction across kernel auto-install, local kernel ZIP import, and extension ZIP import with streaming pure-Rust `zip` extraction featuring Zip-Slip, symlink, and decompressed byte-budget defense.
- **On-Demand HTTPS Helper Autofill**: Added authenticated `POST /helper/autofill-credentials` endpoint (`x-jp-helper-nonce`, strict `https://` exact-host match) eliminating plaintext password storage inside profile extension configs.
- **Open-Source Governance & CI**: Added English `README.md` + `README.zh-CN.md`, `CHANGELOG.md`, `CODE_OF_CONDUCT.md`, Issue/PR templates, Dependabot config, and GitHub Actions CI workflow (`.github/workflows/ci.yml`).

### Security
- **Local Open API Hardened by Default**: Enabled `openApiRequireAuth: true` with auto-generated 256-bit OS CSPRNG token (`jp_<64-hex>`), stripped privileged execution/extension fields on HTTP mutations, switched `/browser/open` to opt-in CDP (`enableCdp: true`), enforced 10s absolute request deadlines, and rejected duplicate security headers.
- **Kernel Installer Fail-Closed Verification**: Pinned GitHub HTTPS domains, randomized local download filenames, and made SHA-256 verification fail-closed whenever `SHA256SUMS.txt` is expected or published.
- **Loopback Port-Scan Protection**: Enabled `--proxy-bypass-list=<-loopback>` on Chromium and `network.proxy.allow_hijacking_localhost` on Camoufox while allowing only authenticated helper nonce calls to reach local Open API.
- **Custom Launch Args Allowlist**: Replaced denylist in `parse_safe_custom_args` with a strict allowlist of benign UI/rendering switches.
- **Cryptographic & Secret-At-Rest Hardening**: Upgraded `.jpvault` v2 to 600,000 PBKDF2-HMAC-SHA256 iterations with header-bound AEAD AAD and 8-char passphrase minimum; encrypted imported cookies & proxy subscriptions at rest; removed plaintext passwords/2FA seeds from `jiepower_start.html`; switched `secret_store` to OS CSPRNG (`getrandom`), fail-closed `vault.key` handling, and volatile key zeroization; added SSRF/CRLF validation on outbound HTTP helpers; hardened `import_backup` and `open_path_in_explorer`.
- **Frontend Secret Hygiene**: Masked `openApiToken` and `twoFaSecret` inputs with reveal toggles, added 30-second clipboard auto-clear for copied secrets, and tightened CSP directives.

### Changed
- **UI/UX Overhaul**: Fixed all 11 P0 table/layout/overflow bugs across 1200×760 and 960×600 viewports, upgraded WCAG AA contrast, added full `Ctrl+K` arrow-key navigation, unified focus rings, and pruned dead CSS rules.
- **Legal & Licensing Alignment**: Resolved MIT vs `TERMS.md` and `tauri.conf.json` conflicts, updated `THIRD_PARTY_NOTICES.md` with exact `MPL-2.0` / `CDLA-Permissive-2.0` / `ring` notices, defaulted `kernel-patches/build-windows.ps1` to open-source Chromium codecs (`proprietary_codecs = false`), moved runtime frontend libraries into `dependencies` in `package.json`, and removed internal planning docs and hardcoded local paths.
