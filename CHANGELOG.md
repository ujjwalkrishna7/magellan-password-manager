# Changelog

All notable changes to Magellan. Versions follow [Semantic Versioning](https://semver.org/):
`MAJOR.MINOR.PATCH`. Pre-1.0, a MINOR bump may change on-disk formats (Magellan always opens older
vaults and upgrades them; it never silently opens a vault written by a newer format).

The version lives in one place - `[workspace.package]` in `Cargo.toml` - and is stamped into the app,
the installer and the browser extension by `scripts/bump-version.ps1`.

## [0.2.0]

### Added
- **Passkeys (WebAuthn):** create and sign in with passkeys stored in your vault, via the browser extension.
  Every request needs an explicit approval in Magellan; the app validates the site and relying-party ID.
  Passkeys sync, and import/export as Bitwarden `fido2Credentials`.
- **Bitwarden password-protected export import** (PBKDF2 and Argon2id).
- **Breached-password check** (opt-in, k-anonymity, TLS 1.3 with X25519+ML-KEM-768 hybrid key exchange).
- **System tray:** closing the window keeps Magellan and browser autofill running; launching Magellan again
  wakes the running copy.
- **Windows installer** with per-user install, in-place upgrades, downgrade protection and a clean uninstall
  that never deletes your vault without asking.
- Browser setup guide inside the app, with a pinned extension ID.
- Redesigned interface with a new logo.

### Changed
- Sidebar keeps Tools and Lock pinned while the folder list scrolls.

## [0.1.0]

### Added
- Local, quantum-resistant vault: AES-256-GCM-SIV inside XChaCha20-Poly1305, Argon2id + 256-bit Secret Key.
- Logins, cards, identities, secure notes, folders, favorites, custom fields, TOTP, trash, password history.
- Bitwarden JSON/CSV import; Chrome/Firefox/LastPass CSV import.
- Two-way sync through an encrypted dump file (e.g. in Google Drive).
- Chrome extension with ML-KEM-1024 protected local channel: autofill, 2FA fill, save-login prompts.
- Password and passphrase generator, vault health report, auto-lock, clipboard auto-clear.
