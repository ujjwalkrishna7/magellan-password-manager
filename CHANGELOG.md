# Changelog

All notable changes to Magellan. Versions follow [Semantic Versioning](https://semver.org/):
`MAJOR.MINOR.PATCH`. Pre-1.0, a MINOR bump may change on-disk formats (Magellan always opens older
vaults and upgrades them; it never silently opens a vault written by a newer format).

The version lives in one place - `[workspace.package]` in `Cargo.toml` - and is stamped into the app,
the installer and the browser extension by `scripts/bump-version.ps1`.

## [0.4.1]

### Added
- **Auto-lock "On restart".** A new choice next to the timed ones: Magellan never locks on its own and stays
  unlocked until it is closed or the PC restarts (the vault only ever lives in memory). Settings shows a
  warning while it is selected.
- **Auto-lock is set when you create a vault.** The create screen has an Auto-lock picker, preset to
  "On restart", and a vault cannot be created without a choice. It can be changed later in Settings.

### Changed
- **"Lock when the window is minimized" is now off by default** for new installs (it used to lock the vault the
  moment the window was minimized). Existing installs keep their current setting.

## [0.4.0]

### Added
- **Smarter browser extension.** Field detection now understands sign-in, sign-up, change-password,
  username-first ("Next", then password) and two-step verification forms, including forms without a `<form>`
  element, open shadow DOM, and verification codes split across one-digit boxes.
- **Payment cards and addresses** fill from the in-page menu and the popup: card number, holder, expiry (single
  field or month/year, text or drop-down), security code; names, email, phone, street, city, postcode and
  country. Government IDs (SSN, passport, licence) are never sent to a page.
- **Password generator in sign-up fields:** the in-page menu suggests a strong password and fills it into the
  new and confirm fields; the popup generator adds passphrases, length and character options, and a strength
  meter.
- **Save and update prompts:** after you sign in or change a password, a bar offers to save the new login or
  update the stored one, including on single-page apps that never navigate. It survives a redirect, is not
  shown after a failed sign-in, and has *Never for this site*.
- **Toolbar popup:** tabs for this site, the whole vault (search and filters), the generator and settings;
  item details with masked secrets, live verification codes, copy buttons and website links; lock button.
- Right-click menu (fill, copy username/password/code, generate), toolbar badge with the number of logins for
  the site, keyboard shortcuts (<kbd>Ctrl</kbd>+<kbd>Shift</kbd>+<kbd>L</kbd> fills and cycles,
  <kbd>Ctrl</kbd>+<kbd>Shift</kbd>+<kbd>9</kbd> generates), the last-used login first, and the 2FA code copied
  after a fill for the next step.
- The extension reloads itself when the app writes a newer version of its files.

### Changed
- The in-field button and menus use the Magellan crest instead of a plain "M".
- Autofill works in frames: same-site frames fill directly, a frame that another site embeds asks for
  confirmation first.

### Security
- Hidden decoy fields (off-screen, transparent, clipped, tiny) are never filled.
- The in-page UI uses a closed shadow root and checks that it was visible, unobscured, not faded and settled
  for 400 ms before acting on a click or Enter.
- New popup-only requests (vault list, item details, codes, copy, lock) are refused for content scripts. Item
  details never contain passwords, full card numbers or codes; copying goes through the app's clipboard.
- Background look-ups (badge, save preview, lock) never start the app.

## [0.3.0]

### Changed
- **New look: "Warden HUD".** The app and the browser extension are redesigned in a monochrome, dot-matrix
  style: ink on near-black (or on paper in light mode), square corners and chamfered buttons, small monospace
  labels, corner brackets, dotted rules, pixel digits, LED meters and a single green accent.
- **New logo:** a pixel-art vault dial with a green keyhole and two small horns (a nod to the warden the app is
  named after). The window, tray, installer and extension icons are regenerated from the same 16x16 bitmap.
- **Lock screen:** a dot-matrix scene with a drifting noise field, a crosshair, a magnifying lens and small HUD
  read-outs around an LED rendering of the logo.
- **Motion:** page titles decode in, the selected navigation row wipes in, focus is shown by closing corner
  brackets, dialogs rise in over a scanlined backdrop, toasts show their remaining time. Ambient animations
  step at 8-12 fps and pause while the window is unfocused.
- Site avatars are now monochrome tiles told apart by tone and pattern (the same in the app and the popup).

### Added
- **Settings > Reduce motion** turns off transitions and the animated pixel effects. The extension popup
  follows the system's reduced-motion setting.

## [0.2.1]

### Added
- **Browser extension redesign:** the toolbar popup and the in-page autofill menu now use the same "ink and
  brass" / "parchment" themes, fonts, avatars and logo as the desktop app, following the browser's light or
  dark setting. New toolbar and extension-page icons.
- **Extension update alerts:** the extension reports its version to the app, which shows an *Extension update
  available* banner when the app bundles a newer one. The popup offers a one-click **Reload extension**, the
  toolbar icon gets a badge, and the app rewrites the on-disk extension folder at start-up after an update.
  Reporting a version never launches the app.
- Open-source release: dual license (MIT OR Apache-2.0), README with screenshots, security model, contributing
  guide, GitHub Actions for CI, security audits and attested releases, issue and pull-request templates.

### Changed
- Releases are built with `--locked` dependencies and the code base is formatted with rustfmt and clean under
  `clippy -D warnings`.

### Security
- **Changing the master password or Secret Key now rotates the vault key.** Previously only the key's
  wrapping changed, so anyone who had unwrapped it once (an old dump or a cloud-drive revision plus the
  old, possibly leaked, credentials) could decrypt every future dump. Other devices now ask for the new
  credentials on the Sync page before they can read the re-keyed sync file.
- Items marked "Ask for the master password" could be opened in the editor (revealing the password,
  2FA key and notes, and allowing the protection to be switched off) without the password. Fixed.
- Autofill from the toolbar popup or Ctrl+Shift+L only delivers credentials to a page of the origin that
  was matched; a tab that navigated elsewhere in the meantime no longer receives them.
- The in-page Magellan button and menu ignore clicks unless the browser confirms they were visible,
  unobscured and stationary (defence against DOM-based clickjacking by hostile pages).
- Passkey prompts ignore an approval click in the first 0.8 s after they appear or regain focus, so a site
  cannot pop the prompt up under a click already in progress.
- Copied passwords are cleared from the clipboard when Magellan quits; fewer stray key copies in memory.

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
