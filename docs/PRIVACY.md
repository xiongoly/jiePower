# Privacy Policy — JiePower Browser

*Last Updated: 2026*

JiePower Browser is engineered with a **Local-First, Zero-Cloud-Telemetry** privacy architecture.

## 1. Data That Never Leaves Your Device
All operational data is stored exclusively in your local user data directory (`%APPDATA%\jiePower Browser\` on Windows, overridable via `JIEPOWER_USER_DATA_DIR`):
- Browser profile directories, cookies (encrypted at rest via `enc2:` prior to seeding), bookmarks, and local workspace settings.
- Saved account usernames, passwords, 2FA TOTP secrets, proxy credentials, proxy pools, API tokens, and custom translation API keys — encrypted at rest with a per-directory 256-bit ChaCha20-Poly1305 master key wrapped by Windows DPAPI (`CryptProtectData`). Plaintext account passwords and 2FA seeds are never written to `jiepower_start.html` or helper extension config files on disk.
- Local `.jpvault` v2 encrypted backups (encrypted on-device with PBKDF2-HMAC-SHA256 at 600,000 iterations + header-bound ChaCha20-Poly1305 AEAD).

JiePower Browser does **NOT** collect usage analytics, behavioral telemetry, browsing history, cookies, or credentials, and does **NOT** operate a cloud profile-sync server.

## 2. Optional Network Requests Initiated by You
The desktop client only initiates outbound network requests when you explicitly trigger a feature:
- **Proxy Exit / GeoIP Check**: Sends a lookup through your configured proxy to determine exit IP, country, timezone, and ASN classification.
- **Kernel Download**: Downloads browser kernel archives from trusted GitHub Releases HTTPS hosts. For JiePower-Chromium releases (and any upstream release publishing `SHA256SUMS.txt`), SHA-256 checksum verification is enforced fail-closed before extraction; upstream third-party releases that omit `SHA256SUMS.txt` are explicitly indicated in progress state.
- **Page Translation**: When enabled, sends page text fragments to your selected translation provider (or your configured HTTPS custom OpenAI-compatible endpoint).
- **Optional Self-Hosted Entitlement Validation**: Only when you explicitly configure and activate a key against a license server URL, the client sends the key, bound email, and a one-way SHA-256 hardware identifier (`hw-...`) over HTTPS (or localhost).

## 3. Redacted Diagnostic Support Bundles
When you manually click **"Export Redacted Diagnostic Bundle"**, the application strips proxy passwords, account passwords, 2FA secrets, subscription URLs, API tokens, and local `%USERPROFILE%` / `%APPDATA%` username paths before writing a local JSON file for your inspection. You decide whether and with whom to share it.
