# Dexmond Technologies Downloads

Official release index and SHA-256 integrity instructions for Dexmond Technologies desktop and mobile applications.

## Current Releases

| Product | Version | Stage | Platforms | GitHub Release | Checksum Manifest |
| --- | --- | --- | --- | --- | --- |
| **Dexmond MIE** | `v1.1.0` | Public Release (unsigned builds) | Windows (`.exe`), Linux (`.deb`, `.tar.gz`), Homebrew (Linux), Docker/GHCR | [Dexmond-Technologies/MIE `v1.1.0`](https://github.com/Dexmond-Technologies/MIE/releases/tag/v1.1.0) | `SHA256SUMS` |
| **Dexmond Data Guardian** | `v1.0.0-rc1` | Pre-Release / Test Build (unsigned & self-signed test builds) | Windows (`.exe`, `.zip`) | [Dexmond-Technologies/dataguardian `v1.0.0-rc1`](https://github.com/Dexmond-Technologies/dataguardian/releases/tag/v1.0.0-rc1) | `SHA256SUMS` |
| **Dexmond StealthDrive** | `v1.1.0-rc1` | Pre-Release / Test Build (test builds) | Windows (`.exe`, `.msi`), Linux (`.AppImage`, `.deb`) | [Dexmond-Technologies/stealthdrive `v1.1.0-rc1`](https://github.com/Dexmond-Technologies/stealthdrive/releases/tag/v1.1.0-rc1) | `SHA256SUMS` |
| **CypherNight** | `v3.2.0-rc1` | Pre-Release / Test Build (unsigned & self-signed test builds) | Windows (`.exe`), Linux (`.AppImage`, `.deb`), Android (`.aab`) | [Dexmond-Technologies/Cyphernight `v3.2.0-rc1`](https://github.com/Dexmond-Technologies/Cyphernight/releases/tag/v3.2.0-rc1) | `SHA256SUMS.txt` |

> **Release Access & Signing Notice**
> - **Dexmond MIE `v1.1.0`** is publicly accessible. Current Windows and Linux installers are unsigned builds.
> - **RC1 pre-releases** (Data Guardian, StealthDrive, CypherNight) are internal/preview test builds hosted in their respective repositories (authorized repository access is required until post-ceremony general-availability installers are published directly in this repository; see [`POST_CEREMONY_GA_CHECKLIST.md`](./POST_CEREMONY_GA_CHECKLIST.md)).
> - Always inspect the filename and check the SHA-256 digest before running any installer.

---

## Dexmond MIE `v1.1.0` Published SHA-256 Checksums

Verified against the live [`Dexmond-Technologies/MIE` `v1.1.0` `SHA256SUMS`](https://github.com/Dexmond-Technologies/MIE/releases/download/v1.1.0/SHA256SUMS) manifest:

```text
7d66e1702341345c32e57e86d720133238831a5fe6781f6781c3d530f0d006fe  Dexmond-MIE-Setup-1.1.0-b6a7269-windows-x64-UNSIGNED.exe
3423a2a4fd3931e2bfff1c3c2bb817ec00357fc972c1a9bbfb2131be02c140ee  dexmond-mie_1.1.0+gitb6a7269.UNSIGNED-1_amd64.deb
643c0ee94adb7325aab8715ce0fdc6a1c183a5f63eb77b115b6eb550fe4290e6  dexmond-mie-1.1.0-b6a7269-linux-x64-UNSIGNED.tar.gz
423766ee6a8d9a8b4fa5f90003fc4dfc980708475e7f5d95db9dad594eb583ef  STAGED_SHA256SUMS-windows.txt
4ba58b460194cf15e42424c60a70864737ef1838a664df1669dc6f7367f7be19  STAGED_SHA256SUMS-linux.txt
```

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

### Automated Bundle & Detached Manifest Signature Verification (Post-Ceremony GA)

Post-ceremony GA releases publish a detached offline Ed25519 signature (`SHA256SUMS.sig` / `SHA256SUMS.txt.sig`) alongside the checksum manifest so Windows, Linux, and macOS artifacts are verified against an independent offline key boundary rather than relying solely on GitHub Release hosting.

Use the included verifier script to check digests, reject unindexed or symlinked files, and validate the detached signature:

```bash
python3 scripts/verify_release_bundle.py \
  --bundle-dir ./downloaded-release \
  --verify-signature \
  --pubkey ./dexmond-release-signing-ed25519.pub.pem
```

> **Unsigned Pre-GA Notice:** `Dexmond MIE v1.1.0` and `*-rc1` preview builds are unsigned; always compare their SHA-256 digests directly against the pinned table above before executing any installer.

---

## Support & Security Reporting

- General support: `support@dexmond.com`
- If a downloaded installer does not match its published `SHA256SUMS` entry, do not execute it; report the release tag, filename, and observed digest to `support@dexmond.com`.
