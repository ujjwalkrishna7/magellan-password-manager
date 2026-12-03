# Contributing to Magellan

Thanks for helping. Magellan is a password manager, so correctness and security matter more than speed.
By taking part you agree to the [Code of Conduct](CODE_OF_CONDUCT.md). For vulnerabilities, follow
[SECURITY.md](SECURITY.md) instead of opening an issue.

## Ways to help

- Try it and report bugs or confusing screens ([issue templates](https://github.com/ujjwalkrishna7/magellan-password-manager/issues/new/choose)).
- Test a **real Bitwarden password-protected export** or other imports and report what breaks.
- Test Edge or Brave and report results.
- Review the cryptography and the [security model](docs/security-model.md).
- Improve documentation and translations of the UI text.

For anything larger than a small fix, open an issue first so we can agree on the approach.

## Layout

| Path | What it is |
| --- | --- |
| `crates/core` | Portable library: vault format, crypto, sync merge, TOTP, passkeys, IPC protocol, services. Most tests live here. |
| `crates/app` | The egui desktop app (Windows-focused): UI, tray, DPAPI, browser setup, local IPC server. |
| `crates/host` | Native-messaging host that relays the extension to the app. Holds no secrets. |
| `extension/` | The Chromium extension (Manifest V3). It is embedded in the app binary and written to disk by the app. |
| `installer/`, `scripts/` | Inno Setup script and release scripts. |

## Development setup

You need Rust 1.95 or newer (`rustup update stable`) and, to build the installer, Inno Setup 6.

```powershell
cargo build --workspace
cargo test  --workspace --locked
cargo fmt --all
cargo clippy --workspace --all-targets --locked -- -D warnings
```

CI runs exactly these (`fmt --check`, clippy with warnings denied, tests) plus `cargo audit` and `cargo deny`.
Please run them before pushing. The Rust style is configured in `rustfmt.toml`.

Handy to know:

- `MAGELLAN_HOME=<dir>` points the app, host and tests at a separate data directory. Use it when experimenting so
  you never touch a real vault.
- Debug builds include a screenshot facility (`crates/app/src/debug.rs`, environment variables
  `MAGELLAN_DEBUG_*`) used to produce the README images. It is compiled out of release builds.
- Extension files are embedded with `include_bytes!` (`EXTENSION_FILES` in `crates/app/src/platform.rs`). If you
  add or rename a file in `extension/`, add it there too; a test checks that the on-disk copy matches.
- The browser extension can be loaded unpacked from `extension/` for development. Reload it after edits.

## Pull requests

1. Fork, branch from `main`, keep the change focused.
2. Add or update tests. Bug fixes need a regression test that fails without the fix.
3. Update `CHANGELOG.md` under an `## [Unreleased]` heading for user-visible changes.
4. Run the four commands above.
5. Describe *why* in the PR, not just what, and note any security impact.

Commits are written in the imperative ("Fix sync merge when..."). Keep them small and reviewable.

### Security-sensitive changes

Changes touching `crypto.rs`, `vault.rs`, `secretkey.rs`, `ipc.rs`, `passkey*.rs`, the extension's
`content.js` / `background.js`, or file formats get extra scrutiny. In particular:

- Do not add new cryptographic primitives or change parameters without discussing it first.
- Never log, print or persist secrets. Wrap secret buffers in `Zeroizing` and avoid unnecessary copies.
- Keep file-format changes backwards compatible, and never silently open data from a newer format.
- Treat everything from the page, the extension and files on disk as untrusted input; validate and bound it.
- No new network access. The optional breach check is the only networking in the app.

### Releases

Maintainers release with [docs/releasing.md](docs/releasing.md); contributors do not need to bump versions.

## License

By contributing you agree that your contributions are licensed under the project's
[MIT](LICENSE-MIT) OR [Apache-2.0](LICENSE-APACHE) terms, with no additional conditions.
