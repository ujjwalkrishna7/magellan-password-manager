## What and why

<!-- What does this change, and why is it needed? Link the issue if there is one. -->

## Checklist

- [ ] `cargo fmt --all`, `cargo clippy --workspace --all-targets --locked -- -D warnings` and `cargo test --workspace --locked` pass
- [ ] Tests added or updated (bug fixes include a regression test)
- [ ] `CHANGELOG.md` updated under `## [Unreleased]` for user-visible changes
- [ ] No secrets logged or persisted; new inputs from pages, the extension or files are validated and bounded
- [ ] If `extension/` files were added or renamed, `EXTENSION_FILES` in `crates/app/src/platform.rs` is updated

## Security impact

<!-- "None", or describe what this touches (crypto, file formats, IPC, extension, passkeys) and how it was checked. -->
