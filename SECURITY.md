# Security policy

Magellan protects passwords, so security reports are taken seriously and handled privately.

## Reporting a vulnerability

**Please do not open a public issue, discussion or pull request for a vulnerability.**

Report it privately through GitHub:
**[Security > Report a vulnerability](https://github.com/ujjwalkrishna7/magellan-password-manager/security/advisories/new)**

Include, as far as you can:

- what is affected (vault format, sync, browser channel, extension, passkeys, installer...) and the version
  (`magellan.exe --version`);
- steps or a proof of concept that reproduce it;
- the impact you expect (what an attacker gains, and what they need first).

You can expect an acknowledgement within **7 days** and a first assessment within **14 days**. We will agree a
disclosure date with you, aim to ship a fix before details are public, and credit you in the release notes
unless you prefer otherwise. Fixes are released as a patch version and listed under *Security* in
[CHANGELOG.md](CHANGELOG.md).

## Supported versions

Only the latest release receives security fixes. Magellan is pre-1.0; please update before reporting.

| Version | Supported |
| --- | --- |
| Latest release | Yes |
| Older releases | No |

## Scope

In scope: the app, the native host, the browser extension, the vault and sync formats, the installer and the
release pipeline.

Out of scope: an attacker who already runs code as your user while the vault is unlocked (see the
[security model](docs/security-model.md)), weaknesses in the browser or operating system, the lack of
post-quantum signatures in WebAuthn, and reports that need a weak master password and no access to the vault
file.

## Verifying a download

Every release publishes `SHA256SUMS.txt` and a GitHub build-provenance attestation:

```powershell
(Get-FileHash .\Magellan-Setup-<version>.exe -Algorithm SHA256).Hash.ToLower()
gh attestation verify .\Magellan-Setup-<version>.exe --repo ujjwalkrishna7/magellan-password-manager
```

The installer is not yet code-signed, so SmartScreen may warn. Only download installers from this repository's
[Releases](https://github.com/ujjwalkrishna7/magellan-password-manager/releases) page.

## Safe harbour

Good-faith research that respects user privacy, avoids data destruction and service disruption, and follows
this policy will not be pursued legally.
