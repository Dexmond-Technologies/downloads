# Post-Ceremony General Availability (GA) Build & Signing Checklist

This checklist defines the exact rebuild, release-gate, code-signing, and checksum verification steps for promoting **CypherNight**, **Dexmond Data Guardian**, and **Dexmond StealthDrive** from their `2026-12-06` offline key-ceremony-pinned `main` branches to General Availability (GA) releases.

> **Security Rule:** Production private signing keys and code-signing certificates are NEVER committed to git or copied into source repositories. Only public keys and SHA-256 fingerprints are pinned in source.

---

## 0. Cross-Product Ceremony Pin Pre-Check (Required Before Any GA Build)

All three commercial repositories on `main` must pin the shared `2026-12-06` ceremony X25519 B1 activation public key and distinct per-product issuer keys (zero key reuse):

| Product | Repository (`main`) | Ceremony Commit | Issuer Algorithm & Pin (`SHA-256`) | B1 Activation Key Pin (`SHA-256`) |
| --- | --- | --- | --- | --- |
| **CypherNight** | `Dexmond-Technologies/Cyphernight` | `df5ca59` (PR #3) | ML-DSA-65: `e6ebaf0df82fad1730ef08d8a69bd7dabbf1da04a6deb264d80baafdf7923900` | `6236b0920c55cd2d3b2c171fd2f68afbddf9c1dce5c2477fbb5ff2eef227f264` |
| **Data Guardian** | `Dexmond-Technologies/dataguardian` | `11d9cdf` (PR #2) | ECDSA P-256: `4b9cdc17bcb19a877025a41ac57b660aa5cdad19e344a1dc87b0e1a287fc5c51` | `6236b0920c55cd2d3b2c171fd2f68afbddf9c1dce5c2477fbb5ff2eef227f264` |
| **StealthDrive** | `Dexmond-Technologies/stealthdrive` | `f01865f` (PR #3) | Ed25519 (`K_root`): `6c6132373ddbabd4e4dcaa7736405c5aecc48feb6d0bdf274293bd2be23c0a85` | `6236b0920c55cd2d3b2c171fd2f68afbddf9c1dce5c2477fbb5ff2eef227f264` |

Run the unified pre-release verifier before building any GA artifacts:

```bash
python3 scripts/verify_release_bundle.py --check-ceremony
```

Confirm exit code `0` (all three repos pinned to `6236b0920c55cd2d3b2c171fd2f68afbddf9c1dce5c2477fbb5ff2eef227f264` and three distinct issuer fingerprints).

---

## 1. CypherNight GA Rebuild & Signing (`main` pinned at `df5ca59`)

### Pre-Build Requirements
1. Confirm `WIN_backup_perfect/electron/activation.js` pins the live production HTTPS `ACTIVATION_URL` and its matching `PROD_ACTIVATION_URL_SHA256` digest (the sale gate fails closed while `ACTIVATION_URL` is empty).
2. Confirm `WIN_backup_perfect/services/licenseKey.ts` embeds the ceremony ML-DSA-65 public key matching `PROD_PUBKEY_SHA256`.
3. Provision the code-signing certificate in the build runner environment (Windows Authenticode cert/HSM for `electron-builder`, Apple Developer ID + notarization credentials for macOS). Never pass `--test-build` for a GA build.

### Exact Build & Signing Commands

```bash
git checkout main && git pull --ff-only origin main
cd WIN_backup_perfect

# 1. Install locked dependencies and run release-key + third-party licence gates + tests
npm ci
node scripts/check-release-key.cjs
node scripts/check-release-licences.cjs
npm run check

# 2. Build & sign GA installers (NO --test-build, NO --unsigned for signed GA)
# On Windows build host (with Authenticode certificate configured):
npm run package:windows

# On Linux build host (produces .AppImage and .deb):
npm run package:linux

# On macOS build host (with Developer ID + notarization configured):
npm run package:mac

# 3. Verify Windows Authenticode signature (Windows PowerShell)
# signtool verify /pa /v dist\<CypherNight-Setup>.exe

# 4. Generate SHA-256 manifest and sidecars
cd dist
sha256sum *.exe *.AppImage *.deb *.dmg 2>/dev/null | tee SHA256SUMS.txt
for f in *.exe *.AppImage *.deb *.dmg; do [ -f "$f" ] && sha256sum "$f" > "${f}.sha256"; done
sha256sum -c SHA256SUMS.txt
```

---

## 2. Dexmond Data Guardian GA Rebuild & Signing (`main` pinned at `11d9cdf`)

### Pre-Build Requirements
1. Build host: Windows 10 1809+ (x64) with .NET 10 SDK (`global.json`) and PowerShell 7 (`pwsh`).
2. Confirm `DataGuardian.Core/Licensing/LicenceKeys.cs` embeds `ProductionPublicKeySpkiBase64` (`4b9cdc17...`) and `ProductionActivationPublicKeyBase64` (`6236b092...`).
3. Provide the live production HTTPS activation endpoint via `-p:ActivationUrl=https://<production-activation-host>` (required by `scripts/check-release-key.ps1` for Sale builds).

### Exact Build & Signing Commands (Windows PowerShell)

```powershell
git checkout main
git pull --ff-only origin main

$ActivationUrl = "https://<production-activation-host>"

# 1. Run pre-sale key & activation URL gate
pwsh -NoProfile -File scripts/check-release-key.ps1 -ActivationUrl $ActivationUrl

# 2. Run Core unit & licensing test suite in Release mode
dotnet test DataGuardian.Tests/DataGuardian.Tests.csproj -c Release

# 3. Publish self-contained Sale build (WinUI 3, win-x64)
dotnet publish DataGuardian/DataGuardian.csproj `
  -c Release -r win-x64 -p:Platform=x64 --self-contained true `
  -p:DataGuardianBuildKind=Sale `
  -p:ActivationUrl=$ActivationUrl `
  -o publish/win-x64

# 4. Authenticode-sign application binary and installer with production EV/OV certificate
signtool sign /fd SHA256 /tr https://timestamp.digicert.com /td SHA256 /sha1 <CERT_THUMBPRINT> publish/win-x64/DataGuardian.exe
signtool verify /pa /v publish/win-x64/DataGuardian.exe

# 5. Package GA installer/archive, sign installer, and generate SHA256SUMS + .sha256 sidecars
# (Sign generated installer .exe/.msi with the same signtool command above and verify with /pa /v)
Get-ChildItem .\release-artifacts\* -Include *.exe,*.zip | ForEach-Object {
  $h = (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
  "$h  $($_.Name)"
  "$h  $($_.Name)" | Set-Content -NoNewline "$($_.FullName).sha256"
} | Set-Content -Encoding ascii .\release-artifacts\SHA256SUMS
```

---

## 3. Dexmond StealthDrive GA Rebuild & Signing (`main` pinned at `f01865f`)

### Pre-Build Requirements
1. Confirm `stealthdrive/EXPORT_WIN/src-tauri/src/license.rs` pins `LICENSE_ROOT_PUBKEY` (`6c613237...`) and `ACTIVATION_PUBKEY` (`6236b092...`).
2. Never enable `--features test-build` or `--features e2e-test-keys` on a GA build (the Rust compile-time gate enforces production keys on default release features).
3. Configure Windows Authenticode signing (`signCommand` / `certificateThumbprint` in Tauri signing config) before building Windows `.exe` / `.msi` installers.

### Exact Build & Signing Commands

```bash
git checkout main && git pull --ff-only origin main
cd stealthdrive/EXPORT_WIN

# 1. Verify production release keys and run unit/crypto suites
node scripts/check-release-key.cjs
node --test scripts/check-release-key.test.cjs
cargo test --manifest-path src-tauri/Cargo.toml

# 2. Build frontend bundle
npm ci
npm run build

# 3. Build GA Tauri installers (default features = Sale build, NO --features test-build)
# Linux (.deb and .AppImage):
npx tauri build --bundles deb,appimage

# Windows (.exe NSIS and .msi, run on Windows host with signing config):
# npx tauri build --bundles nsis,msi --config "$env:SD_TAURI_PROD_SIGN_CONFIG"
# signtool verify /pa /v src-tauri/target/release/bundle/nsis/*.exe
# signtool verify /pa /v src-tauri/target/release/bundle/msi/*.msi

# 4. Collect bundle artifacts and generate SHA256SUMS + .sha256 sidecars (explicit globs; never self-hash SHA256SUMS)
mkdir -p release-artifacts
cp src-tauri/target/release/bundle/deb/*.deb release-artifacts/ 2>/dev/null || true
cp src-tauri/target/release/bundle/appimage/*.AppImage release-artifacts/ 2>/dev/null || true
cd release-artifacts
shopt -s nullglob
artifacts=(*.deb *.AppImage *.exe *.msi)
sha256sum "${artifacts[@]}" > SHA256SUMS
for f in "${artifacts[@]}"; do sha256sum "$f" > "${f}.sha256"; done
sha256sum -c SHA256SUMS
```

---

## 4. Final Pre-Publication Gate (All Products)

Before publishing any GA release to `Dexmond-Technologies/downloads`:

1. Produce a detached offline **Ed25519** signature over `SHA256SUMS` (`SHA256SUMS.sig`, or `SHA256SUMS.txt.sig` for CypherNight) using the offline release-signing key (never stored on GitHub Actions or build runners) so Linux `.deb`/`.AppImage`/`.tar.gz` artifacts and manifests are cryptographically authenticated independently of the GitHub Release trust boundary.
2. Verify every artifact directory, ceremony pin, checklist hygiene, and detached manifest signature with the unified pre-release verifier:
   ```bash
   python3 scripts/verify_release_bundle.py \
     --bundle-dir <path-to-release-artifacts> \
     --check-ceremony \
     --check-checklist POST_CEREMONY_GA_CHECKLIST.md \
     --verify-signature \
     --pubkey <path-to-release-signing-ed25519.pub.pem>
   ```
3. Confirm clean cold-start install and offline licence verification on a clean VM (no "TEST BUILD" banner present).
4. Publish the GitHub Release with `SHA256SUMS` (or `SHA256SUMS.txt`) and its detached `.sig` file, and update `README.md` in `Dexmond-Technologies/downloads` with the GA version tag, verified digests, and pinned public key fingerprint.
