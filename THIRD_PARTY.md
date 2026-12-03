# Third-party assets

Magellan's own code is dual-licensed under MIT OR Apache-2.0 (see `LICENSE-MIT` and `LICENSE-APACHE`).
The files below are bundled into the desktop app binary and the browser extension and keep their original licenses.

## Fonts (crates/app/assets/fonts, extension/fonts)

| Font | Used for | License |
| --- | --- | --- |
| Inter (Regular, SemiBold) | All interface text | SIL Open Font License 1.1 |
| JetBrains Mono (Regular) | Passwords, codes, paths | SIL Open Font License 1.1 |

- Inter: Copyright 2016 The Inter Project Authors (https://github.com/rsms/inter).
- JetBrains Mono: Copyright 2020 The JetBrains Mono Project Authors (https://github.com/JetBrains/JetBrainsMono).

The fonts are subset (Latin, Latin-1 supplement, common punctuation and symbols) to keep the
executable small. The OFL permits modification and redistribution as long as the copyright
notice and license travel with the fonts; the full license texts are in
`crates/app/assets/fonts/Inter-LICENSE.txt` and `crates/app/assets/fonts/JetBrainsMono-OFL.txt`. The browser
extension carries unmodified copies of the same fonts and license texts in `extension/fonts/`.

The egui GUI toolkit also embeds its own fallback fonts (`epaint_default_fonts`: Hack, Ubuntu-Light and an
emoji set under the OFL-1.1, Ubuntu Font License and MIT/Apache-2.0).

## Logo and icons

The Magellan mark, wordmark and the interface icon set are original artwork drawn in code
(`crates/app/src/logo.rs`, `crates/app/src/icons.rs`); `crates/app/assets/magellan.ico` is
rendered from that same code. The extension's toolbar icons (`extension/icons/`) are rendered from it too.

## Rust crates

Rust dependencies are listed in `Cargo.lock` and carry their own licenses (mostly MIT and
Apache-2.0). `cargo deny check licenses` (see `deny.toml`) enforces an allow-list in CI. The browser
extension in `extension/` is part of this project and uses no third-party JavaScript.
