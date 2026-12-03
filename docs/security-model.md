# Magellan security model

This document says what Magellan protects, against whom, and where the protection stops. It is written
for people who want to judge the design, and for contributors who need to know which properties a change
must not weaken. To report a vulnerability, see [SECURITY.md](../SECURITY.md).

## Goals

1. A stolen vault file, sync file or cloud-drive revision is useless without the master password **and** the
   Secret Key, today and against a future quantum computer.
2. A web page, another local user or another process cannot make Magellan reveal or fill a secret the user did
   not approve.
3. Nothing leaves the machine except the encrypted sync file the user places in a folder of their choice, and an
   opt-in breach-check request.

## Non-goals and out of scope

- **A compromised, unlocked machine.** Malware running as the user can read process memory, the screen and
  the clipboard. Magellan reduces exposure (sealed and zeroized secrets, auto-lock, clipboard clearing,
  capture-excluded window) but cannot prevent it.
- **Post-quantum website signatures.** Passkey signatures use ECDSA P-256 because that is what the web
  supports. See [Passkeys](#passkeys).
- **A malicious browser or a malicious extension with the same privileges.**
- **Physical attacks** on hardware (cold boot, DMA).

## Assets and secrets

| Secret | Where it lives | Protected by |
| --- | --- | --- |
| Master username + password | The user's head | Nothing stored |
| Secret Key (256-bit) | `%APPDATA%\Magellan`, sealed with Windows DPAPI; also on the Emergency Kit | DPAPI (user account) |
| Vault key (random 256-bit) | Wrapped inside the vault header | Key derived from username + password + Secret Key |
| Vault contents | `.mgv` file | AES-256-GCM-SIV inside XChaCha20-Poly1305, under keys derived from the vault key |
| Browser channel PSK (256-bit) | `%APPDATA%\Magellan` | File permissions of the user profile |

## Key hierarchy

```text
username + master password + Secret Key
        |  Argon2id (default 256 MiB, 3 passes, 4 lanes; 1 GiB "paranoid" option), HKDF-SHA512
        v
   wrapping key  --decrypts-->  vault key (random, 256-bit)
                                      |  HKDF-SHA512 with a fresh per-save salt
                                      v
                       inner key (AES-256-GCM-SIV)   outer key (XChaCha20-Poly1305)
                                      \                 /
                                       payload (padded JSON), header bound as AAD
```

- The Secret Key is mixed into the KDF, so an offline guess needs the 256-bit Secret Key as well as the password.
- Changing the master password or Secret Key **generates a new vault key** and increments the header
  `epoch`. A copy of the old file plus the old credentials therefore cannot read anything saved later.
- Other devices that meet a higher epoch they cannot decrypt report "credentials changed on another device"
  and ask for the new credentials; they never silently adopt them, and a damaged file is not mistaken for a
  credential change.
- The cascade means breaking the data requires breaking both ciphers. AES-GCM-SIV additionally resists nonce misuse.
- Payloads are padded to 32 KiB buckets and no metadata (names, URLs, item counts, timestamps) is stored in
  the clear. The header (KDF parameters, salts, wrapped key) is authenticated but not secret, and its KDF
  parameters are bounds-checked before use so a hostile file cannot demand absurd memory or time.
- Writes are atomic (write, flush, rename) and keep a `.bak`.

## Quantum considerations

| Component | Primitive | Quantum status |
| --- | --- | --- |
| Data at rest | AES-256-GCM-SIV, XChaCha20-Poly1305 (256-bit keys) | Grover leaves at least 128-bit security |
| Key derivation | Argon2id, HKDF-SHA512 | Memory-hard; no known quantum shortcut beyond Grover |
| Browser channel | ML-KEM-1024 (FIPS 203) + 256-bit PSK | Post-quantum key exchange; the PSK keeps the channel safe even if the KEM were broken |
| Breach check | TLS 1.3, X25519 + ML-KEM-768 hybrid | Hybrid; only a 5-character hash prefix is sent |
| Passkeys | ECDSA P-256 | **Not** post-quantum (web limitation) |

No RSA or elliptic-curve primitive protects stored data. Magellan never relies on a signature scheme for
confidentiality.

## Browser integration

```text
web page  ->  content script  ->  service worker  ->  magellan-host  ->  Magellan app
              (no secrets)        (native messaging)   (no secrets)      (ML-KEM-1024 + PSK channel, loopback)
```

Controls, each covered by tests or manual verification:

- **The URL comes from the browser, not the page.** The service worker uses `sender.url` / `tab.url`. The app
  re-validates it (https, or http on loopback) and re-runs the match rules itself.
- **Fill only on a genuine click** in the top frame. Synthetic events are ignored. The overlay lives in a closed
  shadow root.
- **Anti-clickjacking.** A click on the in-page button or menu is accepted only if IntersectionObserver v2
  reports it fully visible and unobscured, its host styling is intact, and it has been stationary for 400 ms.
- **Origin-bound delivery.** Credentials are sent only to a document whose origin equals the origin that was
  matched; a tab that navigated away in the meantime receives nothing.
- **Re-prompt items** ("ask for the master password") are never returned to the extension.
- **Saving is queued, never automatic.** A "save this login" request waits in the app for the user to approve.
- **Authenticated, encrypted channel.** Each connection performs an ML-KEM-1024 exchange bound to a 256-bit
  PSK, derives per-direction keys with HKDF-SHA512 and uses counters to reject replay and reordering. Binds to
  `127.0.0.1` on an ephemeral port with a connection limit and handshake timeout.
- **Strict schema.** Requests are typed (`deny_unknown_fields`) at both the host and the app, and size-limited.
- **Version report.** The extension reports only its own version number so the app can warn about an update;
  this request never starts the app and carries no secrets.

## Passkeys

The app, not the page or the extension, validates the relying-party ID against the page origin, generates the
authenticator data and signs. Every create and sign-in request needs an explicit click in the Magellan window,
and the click is ignored for 0.8 s after the prompt appears. Only ES256 is offered. Because WebAuthn signatures
are verified by websites using classical public-key cryptography, they are **not** quantum-resistant even though
the private key is stored under the symmetric cascade.

## Sync

The sync file has the same format and protection as the vault. The cloud provider sees an opaque, padded blob.
Merging is per item with tombstones; the header `epoch` decides which credentials are current. A device with
stale credentials cannot read a re-keyed file until the user supplies the new ones.

## Updates and supply chain

- Releases are built by GitHub Actions from a tagged commit with `--locked` dependencies. The installer carries
  a SHA-256 in `SHA256SUMS.txt` and a build-provenance attestation (`gh attestation verify`).
- `cargo audit` and `cargo deny` run in CI and weekly, covering advisories, licenses and sources.
- The installer is currently **not code-signed**.
- The extension is loaded from a folder rather than the Chrome Web Store, so Chrome does not update it. The app
  rewrites the folder after each update and alerts the user to reload it.

## Known limitations

See "Honest limitations" in the [README](../README.md#honest-limitations). Magellan has not had an independent
third-party audit.
