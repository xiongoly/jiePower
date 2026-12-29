# Third-Party Notices & Open-Source Attribution

JiePower Browser integrates or interoperates with the open-source projects listed below. Each component remains subject to its respective license. Exact resolved dependency versions are recorded in [`src-tauri/Cargo.lock`](../src-tauri/Cargo.lock) and [`package-lock.json`](../package-lock.json).

---

## 1. Desktop Shell & Frontend (npm)
- **Tauri v2 & Official Plugins** (`@tauri-apps/api`, `@tauri-apps/plugin-dialog`, `@tauri-apps/plugin-opener`) — Apache-2.0 OR MIT — https://tauri.app
- **React & React DOM** — MIT — https://react.dev
- **Vite & `@vitejs/plugin-react`** — MIT — https://vite.dev
- **Lucide React** — ISC — https://lucide.dev
- **TypeScript** — Apache-2.0 — https://www.typescriptlang.org

---

## 2. Rust Backend Direct & Notable Transitive Dependencies (`src-tauri/Cargo.toml`)

### Direct Crates (Permissive Licenses)
- `tauri`, `tauri-build`, `tauri-plugin-dialog`, `tauri-plugin-opener` — Apache-2.0 OR MIT
- `serde`, `serde_json` — MIT OR Apache-2.0
- `uuid` — Apache-2.0 OR MIT
- `time` — MIT OR Apache-2.0
- `ureq` — MIT OR Apache-2.0
- `getrandom` — MIT OR Apache-2.0
- `rustls` — Apache-2.0 OR ISC OR MIT
- `webpki-roots` — CDLA-Permissive-2.0 — https://github.com/rustls/webpki-roots
- `zip` — MIT — https://github.com/zip-rs/zip-rs

### Statically Linked Weak-Copyleft & Special-Notice Transitive Crates
The Windows desktop binary links the following transitive Rust crates (via `tauri` / `ureq` / `rustls` / `zip`):
- **Mozilla Public License 2.0 (`MPL-2.0`)** — source code for these unmodified upstream crates is publicly available on crates.io under MPL-2.0 (§3.2/§3.3):
  - `option-ext` (via `tauri` → `dirs` → `dirs-sys`) — https://crates.io/crates/option-ext
  - `cssparser`, `cssparser-macros`, `dtoa-short`, `selectors` (via `tauri` → `tauri-utils` → `dom_query`) — https://crates.io/crates/selectors
- **Apache-2.0 AND ISC / OpenSSL-derived portions**:
  - `ring` — https://github.com/briansmith/ring
- **Unicode-3.0**:
  - `icu_*` and `unicode-*` crates (via `url` / `idna`) — https://www.unicode.org/license.txt
- **MIT / Apache-2.0**:
  - `flate2`, `miniz_oxide`, `crc32fast`, `windows-sys`, `windows`

---

## 3. Optional User-Downloaded Browser Kernels
Browser engines are **not bundled** inside the repository or desktop installer; users download or import them separately on demand, and each engine remains governed by its upstream license:
- **Chromium** — BSD-3-Clause (plus third-party component notices in Chromium) — https://www.chromium.org
- **fingerprint-chromium** — BSD-3-Clause (Chromium upstream) — https://github.com/adryfish/fingerprint-chromium
- **Camoufox / Firefox Gecko** — MPL-2.0 — https://github.com/daijro/camoufox

> **Codec & FFmpeg Notice for Self-Built `JiePower-Chromium` Binaries**:
> `kernel-patches/build-windows.ps1` defaults open-source builds to `proprietary_codecs = false` and `ffmpeg_branding = "Chromium"` (open-source codecs only). Enabling `-EnableProprietaryCodecs` (H.264/AAC / Chrome FFmpeg branding) for binary redistribution is the sole responsibility of the distributor, who must obtain any applicable patent licenses and satisfy FFmpeg LGPL requirements.

---

## 4. Built-In Pure-Rust Cryptography
- `src-tauri/src/vault_crypto.rs` implements RFC 6234 (SHA-256), RFC 2104 (HMAC-SHA256), RFC 2898 / RFC 6070 (PBKDF2-HMAC-SHA256), and RFC 8439 (ChaCha20-Poly1305 AEAD) directly in pure Rust, verified against official RFC test vectors, using `getrandom` for OS CSPRNG randomness.

---

## 5. Trademark Non-Affiliation
BitBrowser, Google Chrome, Chromium, Firefox, and Playwright are trademarks of their respective owners. References in documentation or API compatibility layers are solely for interoperability and migration clarity and do not imply endorsement or affiliation.
