# Dexmond Technologies Downloads

Official release index and SHA-256 integrity instructions for Dexmond Technologies desktop and mobile applications.

## Current Releases

| Product | Version | Stage | Platforms | GitHub Release | Checksum Manifest |
| --- | --- | --- | --- | --- | --- |
| **Dexmond MIE** | `v1.0.0` | Public Release (unsigned builds) | Windows (`.exe`), Linux (`.deb`, `.tar.gz`) | [Dexmond-Technologies/MIE `v1.0.0`](https://github.com/Dexmond-Technologies/MIE/releases/tag/v1.0.0) | `SHA256SUMS` |
| **Dexmond Data Guardian** | `v1.0.0-rc1` | Pre-Release / Test Build (unsigned & self-signed test builds) | Windows (`.exe`, `.zip`) | [Dexmond-Technologies/dataguardian `v1.0.0-rc1`](https://github.com/Dexmond-Technologies/dataguardian/releases/tag/v1.0.0-rc1) | `SHA256SUMS` |
| **Dexmond StealthDrive** | `v1.1.0-rc1` | Pre-Release / Test Build (test builds) | Windows (`.exe`, `.msi`), Linux (`.AppImage`, `.deb`) | [Dexmond-Technologies/stealthdrive `v1.1.0-rc1`](https://github.com/Dexmond-Technologies/stealthdrive/releases/tag/v1.1.0-rc1) | `SHA256SUMS` |
| **CypherNight** | `v3.2.0-rc1` | Pre-Release / Test Build (unsigned & self-signed test builds) | Windows (`.exe`), Linux (`.AppImage`, `.deb`), Android (`.aab`) | [Dexmond-Technologies/Cyphernight `v3.2.0-rc1`](https://github.com/Dexmond-Technologies/Cyphernight/releases/tag/v3.2.0-rc1) | `SHA256SUMS.txt` |

> **Release Access & Signing Notice**
> - **Dexmond MIE `v1.0.0`** is publicly accessible. Current Windows and Linux installers are unsigned builds.
> - **RC1 pre-releases** (Data Guardian, StealthDrive, CypherNight) are internal/preview test builds hosted in their respective repositories (authorized repository access is required until general-availability installers are published directly in this repository).
> - Always inspect the filename and check the SHA-256 digest before running any installer.

---

## Checksum Verification (`SHA256SUMS`)

Download both the installer archive/binary and the accompanying `SHA256SUMS` (or `SHA256SUMS.txt` for CypherNight) file from the same GitHub Release into the same directory, then compare the SHA-256 digest locally.

### Linux

```bash
sha256sum -c --ignore-missing SHA256SUMS
```

For CypherNight (`SHA256SUMS.txt`):

```bash
sha256sum -c --ignore-missing SHA256SUMS.txt
```

An intact file prints `<filename>: OK`. If it reports `FAILED`, do not run the installer and re-download from the release page.

### macOS

```bash
shasum -a 256 -c --ignore-missing SHA256SUMS
```

### Windows (PowerShell)

Compute the SHA-256 hash of the downloaded installer and compare it against the matching entry in `SHA256SUMS` (or `SHA256SUMS.txt`):

```powershell
Get-FileHash .\<installer-filename> -Algorithm SHA256
Get-Content .\SHA256SUMS
```

Confirm the hexadecimal `Hash` output matches the entry in `SHA256SUMS` (comparison is case-insensitive).

---

## Support & Security Reporting

- General support: `support@dexmond.com`
- If a downloaded installer does not match its published `SHA256SUMS` entry, do not execute it; report the release tag, filename, and observed digest to `support@dexmond.com`.
