# Magellan

A local-first, quantum-resistant password manager written in Rust. No server, no account, no telemetry.
Your vault is an encrypted file on your PC; sync is a second encrypted file you keep in Google Drive
(or any folder) and merge two ways between PCs.

## Build

```
cargo build --release -p magellan -p magellan-host
cargo test --workspace
```

Binaries: `target/release/magellan.exe` (app, ~11 MB) and `target/release/magellan-host.exe` (Chrome bridge).
Keep both in the same folder. Windows is the primary target (DPAPI, screen-capture exclusion, registry
registration); the core crate is portable.

## Install, upgrade, versions

`scripts\build-installer.ps1` runs the tests, builds release binaries and packages
`dist\Magellan-Setup-<version>.exe` (needs [Inno Setup 6](https://jrsoftware.org/isinfo.php):
`winget install JRSoftware.InnoSetup --scope user`), plus `dist\SHA256SUMS.txt`.

- Per-user install, no admin prompt. Optional desktop shortcut and "start in the tray when I sign in".
- Running the newer installer over an existing install upgrades it in place: the running app is closed, files are
  replaced, and the browser integration is re-pointed at the new location if you had set it up.
- Installing an **older** version over a newer one is refused (a newer vault format may not open in older code).
- Uninstall removes the program, shortcuts and browser registration. It asks before deleting your vault and
  settings, and the default answer is to keep them. A silent uninstall always keeps them.
- Installer is **unsigned**, so Windows SmartScreen will warn. Verify the SHA-256 in `SHA256SUMS.txt`.
- Command line (also used by the installer): `magellan.exe --minimized` (start in tray), `--quit` (close a running
  copy), `--version`, `--refresh-integration`, `--uninstall-integration`.

**Versioning** follows SemVer and lives in one place, `[workspace.package]` in `Cargo.toml`. To release:
`scripts\bump-version.ps1 0.3.0` (also stamps the extension manifest), add a `## [0.3.0]` section to
`CHANGELOG.md`, then `scripts\build-installer.ps1`. A test (`crates/core/tests/version_sync.rs`) fails if the
manifest, changelog and installer script disagree.

## First run

1. Create a vault: choose a master username and password (at least 12 characters and a "Good" strength rating).
2. Magellan generates a 256-bit **Secret Key** (`MGLN-XXXXX-...`). **Print or save the Emergency Kit.**
   The Secret Key is needed, with your password, to open the vault or any dump on a new device.
   It is stored on this PC only, protected by Windows DPAPI. If you lose both the Secret Key and
   every device that holds it, the data is unrecoverable by design.

## Import from Bitwarden

Bitwarden: Tools > Export vault > format `.json` or `.json (Encrypted)` with the **password protected** option > Export.
In Magellan: Import / Export > Choose export file. Logins, cards, identities, notes, folders, favorites,
custom fields, TOTP secrets and URI match rules are imported; Bitwarden CSV, Chrome, Firefox and
LastPass CSV also work. Skipping duplicates is an option. A checkbox (on by default) securely overwrites and
delete the plaintext file after import.

Password-protected Bitwarden exports (PBKDF2 or Argon2id) are decrypted locally after you type the export password. Exports encrypted with your Bitwarden *account* key cannot be opened by anyone but Bitwarden's own apps; choose the password-protected option instead. The password-protected path is implemented from Bitwarden's documented format and verified against an independent encryptor in tests, **not yet against a real Bitwarden export**, so please try one and report problems.

## Sync (two-way, via a dump file)

- PC 1: Sync > Create sync file... and save it inside your Google Drive folder.
- PC 2: Create or open the vault with the same username, password and Secret Key, then Sync > Use an
  existing file... and pick that file.
- Sync now merges per item (newest edit wins; if both PCs edited the same item the older edit is kept as a
  copy). Deletions propagate as tombstones. Changing the master password or rotating the Secret Key
  propagates too; other devices must then enter the new credentials. "Preview" shows what would change first.

## Browser autofill (Chrome / Edge / Brave)

Magellan has a built-in **Browser setup** guide (Tools > Browser setup) that does this for you:

1. *Install extension files* - Magellan writes the extension (embedded in the app) to a stable folder.
2. In `chrome://extensions` turn on Developer mode, choose "Load unpacked", pick that folder.
3. *Connect* - registers the native-messaging host for your browser (per-user registry keys, no admin
   rights). The extension ID is pinned, so there is nothing to copy. The page shows a live "Connected" status.
4. Keep Magellan running (it can live in the tray) and unlocked. On a login page click the Magellan
   icon in the field, or press Ctrl+Shift+L.

**Why an extension at all?** Only the browser reliably knows which site a page really is, and only an
extension can see login forms, fill fields, offer to save new logins, and intercept passkey (WebAuthn)
requests. The alternative without an extension is OS-level "auto-type" (the app typing keystrokes into
whichever window has focus): it cannot verify the site, cannot do passkeys or save prompts, and keystroke
injection is exposed to keyloggers and mis-focused windows, so Magellan does not use it as its main path.

Security properties: the extension talks to a tiny host process, which talks to the running app over
loopback using a channel keyed with **ML-KEM-1024** plus a local pre-shared key. Requests are strictly
typed. The app re-checks the page URL itself (https only, plus http on loopback), never trusts the page's
claims, fills only on a real user click in the top frame, refuses items flagged "ask for master password",
and only *queues* "save this login" prompts for you to approve.

## Features

Login / card / identity / secure note items; folders; favorites; custom fields; multiple URIs with match
modes (host, domain, starts-with, exact, never); password history; trash with auto-purge;
TOTP authenticator (SHA-1/256/512, 6-8 digits, `otpauth://`, Steam); password and passphrase generator
(EFF long wordlist); strength meter; vault health (weak, reused, old, insecure URL, no 2FA);
optional breached-password check (see below); system-tray icon (closing the window keeps Magellan and browser autofill running; right-click for Open / Lock / Quit; launching Magellan again wakes the running copy); auto-lock (idle / minimize); clipboard auto-clear (excluded from Windows clipboard history);
window hidden from screenshots and screen sharing.

**Passkeys (WebAuthn).** Magellan is a passkey provider for Chrome/Edge/Brave via the extension: sites
can create passkeys in your vault and you sign in with them. Every create/sign-in needs an explicit click
in the Magellan window (it pops up from the tray); the app, not the web page, validates the site and the
relying-party ID, builds the signed data and keeps the private key. Passkeys are stored on the login item,
sync between your PCs like everything else, and import/export in Bitwarden's `fido2Credentials` format.
Anything Magellan cannot handle (passkey autofill/"conditional UI", security keys or phone/QR sign-in,
PRF/largeBlob, sites that need an algorithm other than ES256, no matching passkey, vault locked, app not
running) is passed straight to the browser's own passkey handling.

## Cryptography

| Layer | Choice |
| --- | --- |
| Vault and dump encryption | AES-256-GCM-SIV inside XChaCha20-Poly1305 (independent keys, domain-separated AAD) |
| Key derivation | Argon2id (256 MiB / 3 passes / 4 lanes; 1 GiB "paranoid" option) + 256-bit Secret Key, then HKDF-SHA512 |
| Browser channel | ML-KEM-1024 (FIPS 203) + PSK, HKDF-SHA512, XChaCha20-Poly1305 frames |
| Breach check (optional, online) | k-anonymity: only 5 hex chars of a SHA-1 prefix are sent, padded, over TLS 1.3 with the X25519+ML-KEM-768 hybrid key exchange (verified against the live service) |
| Randomness | OS CSPRNG |

Only symmetric primitives protect stored data: 256-bit keys retain at least 128-bit security against
Grover's algorithm, and no RSA or elliptic-curve primitive is used anywhere. KDF parameters in a file
header are bounds-checked before use. File sizes are padded in 32 KiB buckets, and writes are atomic with a `.bak`.

## Honest limitations

- **No software can promise "no AI can ever break it".** The claim here is narrower: against known
  classical and quantum attacks, security rests on a strong password plus the Secret Key; a stolen dump alone
  is not brute-forceable.
- Malware running as your user while the vault is unlocked can read memory or the screen. Secrets are
  kept sealed in RAM and zeroized where possible, but egui text buffers and JSON scratch memory can't be
  guaranteed wiped. Memory pages are not locked against swapping.
- **Passkeys are classical crypto on the website side.** Browsers and sites only support ES256 (ECDSA
  P-256), RS256 and EdDSA today; there is no post-quantum WebAuthn algorithm yet. Magellan stores the
  private key under the same symmetric cascade as everything else, but the signatures websites verify are
  not quantum-resistant. (A future quantum computer could derive a private key from a site's stored public
  key; an attacker would still need to be able to interact with that site.)
- The extension and passkey flow were tested end to end in real Chrome (headless, extension loaded, real
  native host and app, and an independent relying-party verifier) - but only on Chrome, with the approval
  click simulated by a debug hook in that run. Edge/Brave/Firefox are untested.
- Not implemented: mobile apps, emergency access, organisations/sharing, passkey autofill (conditional UI).
- The breach check is the only networking in the app and only runs when you press its button. The service learns a 5-character hash prefix (about 1 in a million of all passwords) and that a check happened from your IP.
- The Secret Key is protected by DPAPI on Windows only; on other platforms you must re-enter it each time.
