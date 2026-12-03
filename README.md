<div align="center">

<img src="docs/images/banner-hud.png" alt="Magellan: the quantum-safe, local-first, open source password manager" width="100%">

# Magellan: a quantum-safe password manager

**A local-first, open source password manager with post-quantum encryption, passkeys and Chrome / Edge / Brave autofill.**
No cloud. No account. No telemetry. Written in Rust.

[![CI](https://github.com/ujjwalkrishna7/magellan-password-manager/actions/workflows/ci.yml/badge.svg)](https://github.com/ujjwalkrishna7/magellan-password-manager/actions/workflows/ci.yml)
[![Security audit](https://github.com/ujjwalkrishna7/magellan-password-manager/actions/workflows/security.yml/badge.svg)](https://github.com/ujjwalkrishna7/magellan-password-manager/actions/workflows/security.yml)
[![Latest release](https://img.shields.io/github/v/release/ujjwalkrishna7/magellan-password-manager?color=4dff88)](https://github.com/ujjwalkrishna7/magellan-password-manager/releases/latest)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-f0f0f0)](#license)
[![Rust 1.95+](https://img.shields.io/badge/rust-1.95%2B-orange?logo=rust)](https://www.rust-lang.org/)
[![Platform: Windows](https://img.shields.io/badge/platform-Windows%2010%2F11-0078d4?logo=windows)](https://github.com/ujjwalkrishna7/magellan-password-manager/releases/latest)

[**Download**](https://github.com/ujjwalkrishna7/magellan-password-manager/releases/latest) ·
[Features](#features) ·
[Why quantum-safe?](#why-quantum-safe) ·
[Browser autofill](#browser-autofill-chrome-edge-brave) ·
[Security model](docs/security-model.md) ·
[FAQ](#faq)

</div>

<p align="center">
  <img src="docs/images/screenshot-vault-dark-hud.png" alt="Magellan vault in the dark theme: item list, GitHub login with a live authenticator code" width="49%">
  <img src="docs/images/screenshot-vault-light-hud.png" alt="Magellan vault in the light theme" width="49%">
</p>

Magellan is a desktop password manager for people who want to own their data. Your vault is one
encrypted file on your PC. Sync is a second encrypted file that you keep in Google Drive, OneDrive,
Dropbox, Syncthing or any folder, and Magellan merges it two ways between your computers. There is no
Magellan server to breach, no subscription, and nothing phones home.

It was built around one question: *what if the encrypted vault someone steals today is attacked by a
quantum computer in ten years?* Magellan answers it with 256-bit symmetric cryptography, a second secret
that never leaves your devices, and a post-quantum key exchange for the browser connection.

## Features

| | |
| --- | --- |
| **Quantum-resistant encryption** | AES-256-GCM-SIV inside XChaCha20-Poly1305 (two independent keys), Argon2id key derivation, and a 256-bit Secret Key. No RSA or elliptic-curve primitive protects stored data. |
| **Post-quantum browser channel** | The browser extension, native host and app talk over an **ML-KEM-1024** (FIPS 203) authenticated, encrypted loopback channel. |
| **Passkeys (WebAuthn)** | Create and use passkeys stored in your vault. Every request needs an explicit approval in the app, and the app (not the web page) validates the site. |
| **Browser autofill** | Chrome, Edge and Brave: logins, 2FA codes (including split one-digit boxes), payment cards and addresses; a password generator in sign-up fields; "save / update this login?" prompts; vault search, copy and keyboard shortcuts in the toolbar popup. Fills only on a real click, only on the matched origin, never into hidden decoy fields. |
| **Built-in authenticator** | TOTP codes (SHA-1/256/512, 6 to 8 digits, `otpauth://`, Steam) next to the login that needs them. |
| **Two-way sync, no server** | Sync through any cloud-drive folder. Per-item merge, tombstones for deletions, and a preview of what will change. |
| **Bitwarden import** | Bitwarden JSON, password-protected (PBKDF2 / Argon2id) exports, plus Chrome, Firefox and LastPass CSV. |
| **Vault health** | Weak, reused, old and insecure-URL passwords, missing 2FA, and an opt-in k-anonymity breach check. |
| **Careful by default** | Auto-lock, clipboard auto-clear (kept out of Windows clipboard history), window hidden from screenshots and screen sharing, master-password re-prompt per item. |
| **Native and small** | A single Rust binary of about 11 MB. Light and dark themes. System tray. Per-user installer, no admin rights. |

Item types: logins, cards, identities and secure notes, with folders, favourites, custom fields, several
URLs per login with match rules, password history and a trash with auto-purge.

<p align="center">
  <img src="docs/images/screenshot-unlock-hud.png" alt="Magellan unlock screen" width="49%">
  <img src="docs/images/screenshot-sync-hud.png" alt="Magellan two-way sync page" width="49%">
</p>

## Why quantum-safe?

Password vaults have a long shelf life. An attacker can copy your encrypted vault (or a cloud-drive
revision of it) today and keep it until computers that break today's public-key cryptography exist. This
is the "harvest now, decrypt later" threat.

- **Stored data uses symmetric cryptography only.** Grover's algorithm gives a quantum computer at most a
  square-root speed-up against symmetric keys, so 256-bit keys keep at least 128-bit security. Magellan
  uses 256-bit keys everywhere and does not use RSA or elliptic-curve cryptography for your data.
- **A stolen vault is not enough.** Opening a vault needs the master password **and** a 256-bit Secret Key
  that is generated on your device and never uploaded. Without the Secret Key, even a weak master password
  cannot be brute-forced offline.
- **The browser link is post-quantum.** The channel between the browser bridge and the app uses
  **ML-KEM-1024**, the NIST FIPS 203 lattice-based key encapsulation mechanism, combined with a local
  pre-shared key, so a recorded session cannot be decrypted later.
- **Breach checks use a hybrid post-quantum TLS handshake** (X25519 + ML-KEM-768) when you press the button.

Magellan does not claim that nothing can ever break it. See [Honest limitations](#honest-limitations) and the
[security model](docs/security-model.md) for exactly what is and is not protected.

## Install

### Windows (installer)

1. Download `Magellan-Setup-<version>.exe` and `SHA256SUMS.txt` from the
   [latest release](https://github.com/ujjwalkrishna7/magellan-password-manager/releases/latest).
2. Verify the download (recommended):

   ```powershell
   (Get-FileHash .\Magellan-Setup-<version>.exe -Algorithm SHA256).Hash.ToLower()   # compare with SHA256SUMS.txt

   # Optional: verify the build provenance (needs the GitHub CLI)
   gh attestation verify .\Magellan-Setup-<version>.exe --repo ujjwalkrishna7/magellan-password-manager
   ```

3. Run the installer. It installs for your user only (no admin prompt), can add a desktop shortcut, and can
   start Magellan in the tray when you sign in.

The installer is **not code-signed yet**, so Windows SmartScreen may warn about an unknown publisher. The
checksum and the build attestation above are how you confirm the file is the one built from this
repository. Upgrading is just running a newer installer: your vault lives outside the program folder and is
never touched, and installing an *older* version over a newer one is refused to protect vault formats.

### Build from source

You need [Rust](https://rustup.rs/) 1.95 or newer.

```powershell
git clone https://github.com/ujjwalkrishna7/magellan-password-manager.git
cd magellan-password-manager
cargo build --release --locked -p magellan -p magellan-host
cargo test --workspace --locked
```

The binaries are `target\release\magellan.exe` (the app) and `target\release\magellan-host.exe` (the
browser bridge). Keep them in the same folder. To build the installer yourself, install
[Inno Setup 6](https://jrsoftware.org/isinfo.php) (`winget install JRSoftware.InnoSetup --scope user`) and run
`scripts\build-installer.ps1`. See [docs/releasing.md](docs/releasing.md).

Windows is the supported platform (DPAPI protection of the Secret Key, screen-capture exclusion, registry
registration of the browser bridge). The `magellan-core` crate is portable.

## First run

1. Create a vault: choose a master username and password (at least 12 characters and a "Good" strength).
2. Magellan generates a 256-bit **Secret Key** (`MGLN-XXXXX-...`). **Print or save the Emergency Kit.** The
   Secret Key is needed, together with your password, to open the vault or a sync file on a new device. It is
   kept on this PC only, protected by Windows DPAPI. If you lose the Secret Key and every device that holds it,
   the data is unrecoverable by design.
3. Add logins, or import from another manager (below).

## Browser autofill (Chrome, Edge, Brave)

<p align="center">
  <img src="docs/images/extension-popup-dark.png" alt="Magellan toolbar popup, dark theme: matching logins and password generator" width="25%">
  <img src="docs/images/extension-popup-light.png" alt="Magellan toolbar popup, light theme" width="25%">
  <img src="docs/images/extension-autofill.png" alt="Magellan in-page autofill menu on a login form" width="40%">
</p>

<p align="center">
  <img src="docs/images/extension-generator.png" alt="Magellan toolbar popup generator with strength meter" width="25%">
  <img src="docs/images/extension-save-bar.png" alt="Save this login prompt shown after signing in" width="40%">
</p>

The built-in **Browser setup** guide (Tools > Browser setup) does the work for you:

<p align="center">
  <img src="docs/images/screenshot-browser-setup-hud.png" alt="Magellan browser setup guide" width="70%">
</p>

1. **Install extension files.** Magellan writes the extension (embedded in the app) to a stable folder.
2. In `chrome://extensions` turn on *Developer mode*, choose *Load unpacked* and pick that folder.
3. **Connect.** Magellan registers its native-messaging host for your browser (per-user registry keys, no
   admin rights). The extension ID is pinned, so there is nothing to copy. The page shows a live
   "Connected" status.
4. Keep Magellan running (it can live in the tray) and unlocked. On a login page click the Magellan button in
   the field, use the toolbar popup or the right-click menu, or press <kbd>Ctrl</kbd>+<kbd>Shift</kbd>+<kbd>L</kbd>
   (press again to cycle through logins). <kbd>Ctrl</kbd>+<kbd>Shift</kbd>+<kbd>9</kbd> fills a new password into
   a sign-up form; <kbd>Alt</kbd>+<kbd>Shift</kbd>+<kbd>M</kbd> opens the popup.

**Updates.** Chrome does not update extensions loaded from a folder by itself. When a Magellan update ships
a newer extension, the app rewrites the folder; from 0.4.0 the extension notices the new files and reloads
itself. Older versions show an *Extension update available* alert, and one click on **Reload extension** in the
toolbar popup finishes it.

<p align="center">
  <img src="docs/images/extension-popup-update-hud.png" alt="Toolbar popup showing the extension update notice with a Reload button" width="25%">
</p>

**Why an extension at all?** Only the browser reliably knows which site a page really is, and only an
extension can see login forms, fill fields, offer to save new logins and intercept passkey requests. OS-level
"auto-type" cannot verify the site, cannot do passkeys or save prompts, and keystroke injection is exposed to
keyloggers and mis-focused windows, so Magellan does not use it as its main path.

**How it is protected.** The extension talks to a tiny host process, which talks to the running app over
loopback using a channel keyed with ML-KEM-1024 plus a local pre-shared key. Requests are strictly typed.
The app re-checks the page URL itself (https only, plus http on loopback), never trusts the page's claims,
fills only on a real user click, and refuses items flagged "ask for master password". Each frame gets only
what its own origin matches; a login form inside a frame that another site embeds needs a second, deliberate
click. Fields a person cannot see (off-screen, transparent, clipped: typical decoys) are never filled. The
in-page menu and save bar live in a closed shadow root the page cannot script, and they ignore clicks unless
the browser confirms they were visible, unobscured and on screen for a moment (clickjacking defence). A "save"
only happens after you press **Save** on that bar (otherwise it waits in the app for your approval). Vault
browsing, item details, codes and copying are available to the toolbar popup only, never to web pages, and
copied secrets go through the app's clipboard (kept out of clipboard history and cleared automatically).

### Passkeys

<p align="center">
  <img src="docs/images/screenshot-passkey-hud.png" alt="Magellan passkey approval prompt" width="60%">
</p>

Magellan is a passkey provider for Chrome, Edge and Brave via the extension: sites can create passkeys in
your vault and you sign in with them. Each create or sign-in needs an explicit click in the Magellan window
(it comes up from the tray). The app validates the site and relying-party ID, builds the signed data and keeps
the private key. Passkeys sync between your PCs and import/export in Bitwarden's `fido2Credentials` format.
Anything Magellan cannot handle (conditional UI, security keys, phone/QR sign-in, PRF/largeBlob, an algorithm
other than ES256, no matching passkey, vault locked, app not running) is passed straight to the browser's own
passkey handling.

## Import from another password manager

- **Bitwarden:** Tools > Export vault > `.json`, or `.json (Encrypted)` with the *password protected* option.
  Then, in Magellan: Import / Export > Choose export file. Logins, cards, identities, notes, folders,
  favourites, custom fields, TOTP secrets, URI match rules and passkeys come across. A checkbox (on by default)
  securely overwrites and deletes the plaintext file afterwards.
- **Chrome, Firefox and LastPass** CSV exports also work.
- Exports encrypted with your Bitwarden *account* key cannot be opened by anyone but Bitwarden's own apps;
  choose the password-protected option. That path is implemented from Bitwarden's documented format and
  verified against an independent encryptor in tests, but **not yet against a real Bitwarden export**, so
  please try one and [report problems](https://github.com/ujjwalkrishna7/magellan-password-manager/issues/new/choose).

## Sync between computers

- **PC 1:** Sync > Create sync file... and save it inside your Google Drive (or OneDrive, Dropbox...) folder.
- **PC 2:** create or open a vault with the same username, password and Secret Key, then Sync > Use an
  existing file... and pick that file.
- Sync merges per item: the newest edit wins, and if both PCs edited the same item the older edit is kept as
  a copy. Deletions propagate as tombstones. "Preview" shows what would change first.
- **Changing your master password or Secret Key rotates the vault key.** Other devices then ask for the new
  credentials on the Sync page before they can read the re-keyed file, so an old copy of the vault plus the old
  password cannot decrypt anything written afterwards.

The sync file is encrypted exactly like the vault. The cloud provider only ever sees an opaque blob, padded
to a 32 KiB size bucket.

## Cryptography

| Layer | Choice |
| --- | --- |
| Vault and sync-file encryption | AES-256-GCM-SIV inside XChaCha20-Poly1305 (independent keys, domain-separated AAD) |
| Key derivation | Argon2id (256 MiB / 3 passes / 4 lanes; 1 GiB "paranoid" option) + 256-bit Secret Key, then HKDF-SHA512 |
| Browser channel | ML-KEM-1024 (FIPS 203) + 256-bit PSK, HKDF-SHA512, XChaCha20-Poly1305 frames, per-direction counters |
| Breach check (optional, online) | k-anonymity: only 5 hex characters of a SHA-1 prefix are sent, padded, over TLS 1.3 with the X25519+ML-KEM-768 hybrid key exchange |
| Passkeys | ECDSA P-256 (ES256), the only algorithm the web supports today; the private key is stored under the symmetric cascade above |
| Randomness | OS CSPRNG |

KDF parameters in a file header are bounds-checked before use. Writes are atomic and keep a `.bak`. The
full threat model, key hierarchy and file formats are in [docs/security-model.md](docs/security-model.md).

```mermaid
flowchart LR
    subgraph Browser
      P[Web page] --> E[Magellan extension]
    end
    E -- native messaging --> H[magellan-host]
    H -- "ML-KEM-1024 + PSK<br/>authenticated, encrypted" --> A[Magellan app]
    A --> V[(Encrypted vault file)]
    A -. "encrypted sync file" .-> C[(Any cloud-drive folder)]
```

## Honest limitations

- **No software can promise that nothing will ever break it.** The claim here is narrower: against known
  classical and quantum attacks, security rests on a strong password plus the Secret Key; a stolen vault or
  sync file alone is not brute-forceable.
- Malware running as your user while the vault is unlocked can read memory or the screen. Secrets are kept
  sealed in RAM and zeroized where possible, but UI text buffers and JSON scratch memory cannot be guaranteed
  wiped, and memory pages are not locked against swapping.
- **Passkeys are classical cryptography on the website side.** Browsers and sites support ES256, RS256 and
  EdDSA today; there is no post-quantum WebAuthn algorithm yet. The signatures websites verify are not
  quantum-resistant, even though Magellan stores the private key under a symmetric cascade.
- The extension and passkey flow were tested end to end in real Chrome (headless, extension loaded, real native
  host and app, and an independent relying-party verifier). Edge, Brave and Firefox are untested.
- Not implemented: mobile apps, emergency access, organisations and sharing, passkey conditional UI, Firefox.
- The breach check is the only networking in the app and runs only when you press its button. The service
  learns a 5-character hash prefix and that a check came from your IP.
- The Secret Key is protected by DPAPI on Windows only; elsewhere it must be re-entered each time.
- Magellan has not had a third-party security audit. The code is open so that it can.

## FAQ

**Is Magellan really quantum-safe?**
For stored data, yes in the sense that matters: it relies on 256-bit symmetric cryptography and a
high-entropy Secret Key, which known quantum algorithms do not meaningfully weaken. The browser channel adds
ML-KEM-1024. The unavoidable exception is the signature algorithm used by passkeys, which is set by the web.

**What happens if I forget my master password or lose my Secret Key?**
There is no recovery, by design: nobody, including the author, can open your vault. Keep the Emergency Kit
somewhere safe.

**Does Magellan send anything to a server?**
No. There is no account and no telemetry. The only network request the app can make is the optional breach
check, and only when you click it.

**Can I use it on my phone or in Firefox?**
Not yet. Magellan is a Windows desktop app with a Chromium extension.

**How is this different from KeePass or Bitwarden?**
Like KeePass it is local-first and file-based; like Bitwarden it has a polished UI, passkeys, a built-in
authenticator and browser autofill. The distinguishing choices are the Secret Key, the cascaded symmetric
encryption, and the post-quantum browser channel.

**Where is my data stored?**
In your user profile (`%APPDATA%\Magellan`). Nothing is stored in the install folder.

## Contributing and security

Contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) first. To report a vulnerability, follow
[SECURITY.md](SECURITY.md) and please do **not** open a public issue. Release notes are in
[CHANGELOG.md](CHANGELOG.md); bundled third-party assets are listed in [THIRD_PARTY.md](THIRD_PARTY.md).

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option. Unless you explicitly state otherwise, any contribution intentionally submitted for
inclusion in Magellan by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without
any additional terms or conditions.

<sub>Keywords: quantum-safe password manager, post-quantum password manager, quantum-resistant, ML-KEM,
Kyber, Argon2id, local-first, offline password manager, open source, passkeys, WebAuthn, TOTP authenticator,
Bitwarden import, Chrome extension, Rust, Windows.</sub>
