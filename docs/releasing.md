# Releasing Magellan

Releases are cut from `main` by pushing a version tag. GitHub Actions
(`.github/workflows/release.yml`) then runs the tests, builds the installer, writes `SHA256SUMS.txt`,
creates a build-provenance attestation and publishes the GitHub release with notes taken from
`CHANGELOG.md`.

## Checklist

1. Make sure `main` is green (CI and Security workflows).
2. Bump the version (single source of truth is `[workspace.package]` in `Cargo.toml`):

   ```powershell
   .\scripts\bump-version.ps1 0.3.0      # also stamps extension/manifest.json
   cargo update --workspace              # refreshes Cargo.lock (commit it)
   ```

3. Add a `## [0.3.0]` section to `CHANGELOG.md` (Added / Changed / Fixed / Security). The
   `version_sync` test fails if the Cargo version, the extension manifest, the changelog and the installer
   script disagree.
4. Run everything locally:

   ```powershell
   cargo fmt --all -- --check
   cargo clippy --workspace --all-targets --locked -- -D warnings
   cargo test --workspace --locked
   cargo deny check
   .\scripts\build-installer.ps1        # optional dry run; writes dist\Magellan-Setup-0.3.0.exe
   ```

5. Commit, then tag and push:

   ```powershell
   git commit -am "Release 0.3.0"
   git tag -a v0.3.0 -m "Magellan 0.3.0"
   git push origin main --follow-tags
   ```

6. Watch the **Release** workflow. When it finishes, open the release, check the notes and the three assets
   (`Magellan-Setup-<v>.exe`, `Magellan-<v>-portable.zip`, `SHA256SUMS.txt`) and verify one:

   ```powershell
   gh attestation verify .\Magellan-Setup-0.3.0.exe --repo ujjwalkrishna7/magellan-password-manager
   ```

## Rules of thumb

- Never move or re-use a tag that has been released. Fix forward with a patch version.
- Pre-release tags such as `v0.3.0-rc.1` are published as GitHub pre-releases.
- The installer `AppId` GUID in `installer/magellan.iss` must never change, or upgrades stop working.
- A change to the on-disk vault format needs a version bump, a migration, and a test that older vaults open.
- If you change the extension (`extension/`), the app embeds it, so a normal release ships it. Users of an
  unpacked extension get an *Extension update available* alert and press **Reload extension**.

## Code signing (not set up yet)

The installer is unsigned, so SmartScreen warns. When a signing certificate is available, add a signing step
to the release workflow before the attestation step and set `SignTool` in `installer/magellan.iss`.
