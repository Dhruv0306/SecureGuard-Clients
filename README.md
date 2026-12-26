# SecureGuard Clients

Standalone desktop and Android clients for [SecureGuard Antivirus](https://github.com/Dhruv0306/Antivirus).
No backend dependency at runtime: detection logic runs natively in a shared Rust core.

## Structure

```
core/       Rust crate: YARA-X pattern matching + weighted scoring + entropy-based
            packer detection + local SQLite storage. See core/README.md.
desktop/    Tauri shell around core/, in-process, no backend. See desktop/README.md.
android/    (Phase 6+) Kotlin app using UniFFI-generated bindings to core/
docs/       Architecture and phase-by-phase plans
```

## Status

Phases 1-4 are complete (detection core, threat-intel sync, desktop shell, privileged
helper). Most of Phase 5 is done too: the release workflow, the domain blocking screen (5.1),
the in-app directory scan (5.2) and the redesigned desktop app. The network scan (5.3) is next.
Phases 6-8 (Android) are not started.
See `docs/standalone-native-clients-plan.md` for the full phase breakdown and each
phase's own `docs/phaseN-*-plan.md` for detail.

## The desktop app

The desktop app has four views: **Scan** (Quick, Full or Custom, with the results as plain sentences, chips
and rows you can open), **History** (the last saved results), **Site blocking** (block or unblock
domains through a small privileged helper) and **Signatures** (sync the threat-intel hashes with your own
free abuse.ch key). It is keyboard friendly, has a layout for narrow windows, and follows the system's light or dark setting.

| Light | Dark |
|---|---|
| ![The Scan screen after a Quick scan found five files: a headline, chips for each place and one row per file, shown with sample data](docs/images/scan-results.png) | ![The same Scan screen in the dark theme, with the same five findings and sample data](docs/images/scan-results-dark.png) |

How it looks and why is in `docs/design-system.md`; how it is built is in `desktop/README.md`.

## Distribution

GitHub Releases only, no app store submission. See the plan docs for the full
reasoning (fee avoidance, checksum/signing strategy, why iOS is out of scope).

### Verifying a release

Every release is checksummed and GPG-signed. To verify a download:

```bash
# 1. Import the public signing key, one-time only.
#    Either from the copy committed in this repo (if present, check docs/
#    for a file named something like secureguard-release-signing-key.pub)...
gpg --import docs/secureguard-release-signing-key.pub

#    ...or from the public keyserver, using the full fingerprint:
gpg --keyserver keys.openpgp.org --recv-keys 22BF18D21862BB6CB7D0FEE0EB1D62894E8B6121

#    Either way, check the fingerprint (shown below the code). If it differs,
#    stop: that is not our key.
gpg --fingerprint 22BF18D21862BB6CB7D0FEE0EB1D62894E8B6121

# 2. Confirm checksums.txt is genuinely signed by that key, not tampered with.
gpg --verify checksums.txt.asc checksums.txt

# 3. Confirm your downloaded file matches the signed checksum. checksums.txt
#    lists every file of the release; --ignore-missing skips the ones you did
#    not download.
sha256sum -c --ignore-missing checksums.txt
```

The signing key's fingerprint is `22BF 18D2 1862 BB6C B7D0 FEE0 EB1D 6289 4E8B 6121`.

The Windows installers are not code signed, so Windows SmartScreen may warn that the publisher is unknown. The signed checksums above are how you check a download.

Don't trust an installer from anywhere other than this repo's GitHub Releases page,
see `docs/release-gpg-setup.md` for how the signing key itself is managed.

## License

MIT, see `LICENSE`. Uses [YARA-X](https://github.com/VirusTotal/yara-x) (BSD-3-Clause)
for pattern matching.
