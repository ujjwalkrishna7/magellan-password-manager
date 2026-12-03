# Third-party assets

Magellan's own code is licensed as stated in the repository. The files below are bundled
into the desktop app binary and keep their original licenses.

## Fonts (crates/app/assets/fonts)

| Font | Used for | License |
| --- | --- | --- |
| Inter (Regular, SemiBold) | All interface text | SIL Open Font License 1.1 |
| JetBrains Mono (Regular) | Passwords, codes, paths | SIL Open Font License 1.1 |

- Inter: Copyright 2016 The Inter Project Authors (https://github.com/rsms/inter).
- JetBrains Mono: Copyright 2020 The JetBrains Mono Project Authors (https://github.com/JetBrains/JetBrainsMono).

The fonts are subset (Latin, Latin-1 supplement, common punctuation and symbols) to keep the
executable small. The OFL permits modification and redistribution as long as the copyright
notice and license travel with the fonts; the full license texts are in
`crates/app/assets/fonts/Inter-LICENSE.txt` and `crates/app/assets/fonts/JetBrainsMono-OFL.txt`.

## Logo and icons

The Magellan mark, wordmark and the interface icon set are original artwork drawn in code
(`crates/app/src/logo.rs`, `crates/app/src/icons.rs`); `crates/app/assets/magellan.ico` is
rendered from that same code.

## Rust crates

Rust dependencies are listed in `Cargo.lock` and carry their own licenses (mostly MIT and
Apache-2.0). The browser extension in `extension/` is part of this project.
