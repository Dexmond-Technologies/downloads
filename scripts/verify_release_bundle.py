#!/usr/bin/env python3
"""
Dexmond Technologies Unified Release Bundle & Ceremony Pin Verifier.

Fail-closed verification for Dexmond GA and RC release artifacts:
  1. --check-ceremony: Verifies the 2026-12-06 cross-product key-ceremony pin invariants
     (shared B1 X25519 activation key SHA-256 + 3 distinct per-product issuer keys, zero reuse).
  2. --check-checklist <path>: Verifies POST_CEREMONY_GA_CHECKLIST.md contains zero plaintext
     http://timestamp.* URLs and zero self-hashing `sha256sum *` invocations.
  3. --bundle-dir <dir>: Verifies SHA256SUMS / SHA256SUMS.txt integrity:
     - Rejects path traversal (`..`), absolute paths, symlinks escaping bundle dir, and self-hashing entries.
     - Computes SHA-256 of every listed artifact and compares via hmac.compare_digest.
     - Verifies any accompanying `*.sha256` sidecars match the manifest.
     - Rejects unindexed binary/archive installers present in the bundle directory.
  4. --verify-signature --pubkey <pem-or-hex>: Verifies detached Ed25519 signature (`<manifest>.sig`)
     over the exact manifest bytes (raw 64-byte signature or base64/hex encoded).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import re
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

EXPECTED_B1_ACTIVATION_SHA256 = (
    "6236b0920c55cd2d3b2c171fd2f68afbddf9c1dce5c2477fbb5ff2eef227f264"
)

EXPECTED_CEREMONY_PINS: Dict[str, Dict[str, str]] = {
    "CypherNight": {
        "repo": "Dexmond-Technologies/Cyphernight",
        "algorithm": "ML-DSA-65",
        "issuer_sha256": "e6ebaf0df82fad1730ef08d8a69bd7dabbf1da04a6deb264d80baafdf7923900",
        "activation_sha256": EXPECTED_B1_ACTIVATION_SHA256,
    },
    "Data Guardian": {
        "repo": "Dexmond-Technologies/dataguardian",
        "algorithm": "ECDSA P-256",
        "issuer_sha256": "4b9cdc17bcb19a877025a41ac57b660aa5cdad19e344a1dc87b0e1a287fc5c51",
        "activation_sha256": EXPECTED_B1_ACTIVATION_SHA256,
    },
    "StealthDrive": {
        "repo": "Dexmond-Technologies/stealthdrive",
        "algorithm": "Ed25519",
        "issuer_sha256": "6c6132373ddbabd4e4dcaa7736405c5aecc48feb6d0bdf274293bd2be23c0a85",
        "activation_sha256": EXPECTED_B1_ACTIVATION_SHA256,
    },
}

INSTALLER_EXTENSIONS = (
    ".exe",
    ".msi",
    ".deb",
    ".rpm",
    ".appimage",
    ".dmg",
    ".pkg",
    ".zip",
    ".tar.gz",
    ".aab",
    ".apk",
)

SELF_HASH_FILENAMES = {
    "sha256sums",
    "sha256sums.txt",
    "sha256sums.sig",
    "sha256sums.txt.sig",
    "sha256sums.asc",
    "sha256sums.txt.asc",
}

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
MANIFEST_LINE_RE = re.compile(r"^([0-9a-fA-F]{64}) [ *](.+)$")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_ceremony_pins(
    pins: Dict[str, Dict[str, str]] = EXPECTED_CEREMONY_PINS,
    checklist_path: Optional[Path] = None,
) -> List[str]:
    errors: List[str] = []
    if len(pins) < 3:
        errors.append(f"Expected at least 3 commercial products in ceremony pin table, found {len(pins)}")

    seen_issuers: Dict[str, str] = {}
    for product, info in pins.items():
        issuer = str(info.get("issuer_sha256", "")).lower()
        act = str(info.get("activation_sha256", "")).lower()
        if not HEX64_RE.match(issuer):
            errors.append(f"{product}: invalid issuer SHA-256 pin format")
        if not hmac.compare_digest(act, EXPECTED_B1_ACTIVATION_SHA256):
            errors.append(
                f"{product}: B1 activation key SHA-256 mismatch (got {act}, expected {EXPECTED_B1_ACTIVATION_SHA256})"
            )
        if issuer == EXPECTED_B1_ACTIVATION_SHA256:
            errors.append(f"{product}: issuer key collides with B1 activation key")
        if issuer in seen_issuers:
            errors.append(
                f"{product}: issuer key reuse detected with {seen_issuers[issuer]} ({issuer})"
            )
        seen_issuers[issuer] = product

    if checklist_path is not None:
        if not checklist_path.is_file():
            errors.append(f"Checklist file not found: {checklist_path}")
        else:
            text = checklist_path.read_text(encoding="utf-8")
            for product, info in pins.items():
                if info["issuer_sha256"] not in text:
                    errors.append(f"Checklist missing issuer pin for {product}")
                if info["activation_sha256"] not in text:
                    errors.append(f"Checklist missing B1 activation pin for {product}")

    return errors


def verify_checklist_hygiene(checklist_path: Path) -> List[str]:
    errors: List[str] = []
    if not checklist_path.is_file():
        return [f"Checklist file not found: {checklist_path}"]
    text = checklist_path.read_text(encoding="utf-8")
    if re.search(r"http://timestamp\.", text, re.IGNORECASE):
        errors.append("Checklist contains plaintext http:// timestamp URL (must use https://)")
    if re.search(r"(^|\s)sha256sum\s+\*(\s|$|\|)", text, re.MULTILINE):
        errors.append(
            "Checklist contains self-hashing `sha256sum *` (must enumerate explicit artifact globs)"
        )
    return errors


def _validate_manifest_member_name(name: str, bundle_dir: Path) -> Tuple[Optional[Path], Optional[str]]:
    clean = name.strip()
    if clean.startswith("./"):
        clean = clean[2:]
    if not clean or "/" in clean or "\\" in clean or ".." in clean:
        return None, f"Disallowed path in manifest entry: {name!r}"
    if clean.lower() in SELF_HASH_FILENAMES or clean.lower().endswith(".sha256") or clean.lower().endswith(".sig"):
        return None, f"Self-hashing or metadata file listed in manifest: {clean!r}"

    target = bundle_dir / clean
    if target.is_symlink():
        return None, f"Symlink artifact rejected in release bundle: {clean!r}"
    resolved_bundle = bundle_dir.resolve()
    resolved_target = target.resolve()
    try:
        resolved_target.relative_to(resolved_bundle)
    except ValueError:
        return None, f"Path escape detected for manifest entry: {clean!r}"
    if not target.is_file():
        return None, f"Manifest artifact missing on disk: {clean!r}"
    return target, None


def find_manifest(bundle_dir: Path) -> Optional[Path]:
    for candidate in ("SHA256SUMS", "SHA256SUMS.txt"):
        p = bundle_dir / candidate
        if p.is_file() and not p.is_symlink():
            return p
    return None


def verify_bundle_dir(bundle_dir: Path) -> Tuple[List[str], Optional[Path], int]:
    errors: List[str] = []
    if not bundle_dir.is_dir():
        return [f"Bundle directory not found: {bundle_dir}"], None, 0

    manifest = find_manifest(bundle_dir)
    if manifest is None:
        return [f"No SHA256SUMS or SHA256SUMS.txt manifest found in {bundle_dir}"], None, 0

    lines = [ln.rstrip("\r\n") for ln in manifest.read_text(encoding="utf-8").splitlines() if ln.strip()]
    if not lines:
        return [f"Manifest is empty: {manifest}"], manifest, 0

    listed_files: Dict[str, str] = {}
    for idx, line in enumerate(lines, start=1):
        m = MANIFEST_LINE_RE.match(line)
        if not m:
            errors.append(f"{manifest.name}:{idx}: malformed SHA256SUMS line")
            continue
        expected_hex = m.group(1).lower()
        raw_name = m.group(2)
        target, err = _validate_manifest_member_name(raw_name, bundle_dir)
        if err:
            errors.append(f"{manifest.name}:{idx}: {err}")
            continue
        assert target is not None
        if target.name in listed_files:
            errors.append(f"{manifest.name}:{idx}: duplicate manifest entry {target.name!r}")
            continue
        actual_hex = sha256_file(target)
        if not hmac.compare_digest(actual_hex, expected_hex):
            errors.append(
                f"{target.name}: SHA-256 mismatch (expected {expected_hex}, observed {actual_hex})"
            )
            continue
        listed_files[target.name] = actual_hex

        # Verify optional .sha256 sidecar if present
        sidecar = bundle_dir / f"{target.name}.sha256"
        if sidecar.exists():
            if sidecar.is_symlink():
                errors.append(f"{sidecar.name}: symlink sidecar rejected")
            else:
                sidecar_lines = [s.strip() for s in sidecar.read_text(encoding="utf-8").splitlines() if s.strip()]
                if len(sidecar_lines) != 1:
                    errors.append(f"{sidecar.name}: expected exactly 1 digest line")
                else:
                    sm = MANIFEST_LINE_RE.match(sidecar_lines[0])
                    if not sm or not hmac.compare_digest(sm.group(1).lower(), actual_hex):
                        errors.append(f"{sidecar.name}: sidecar digest does not match {target.name}")

    # Reject unindexed installer artifacts sitting in the bundle directory
    for entry in sorted(bundle_dir.iterdir()):
        if entry.is_dir():
            continue
        lname = entry.name.lower()
        if any(lname.endswith(ext) for ext in INSTALLER_EXTENSIONS):
            if entry.is_symlink():
                errors.append(f"Unverified symlink installer present in bundle: {entry.name}")
            elif entry.name not in listed_files:
                errors.append(f"Unindexed installer artifact present in bundle (not in {manifest.name}): {entry.name}")

    return errors, manifest, len(listed_files)


def _load_ed25519_pubkey(pubkey_path: Path):
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError as exc:
        raise RuntimeError(
            "Ed25519 signature verification requires the `cryptography` Python package."
        ) from exc

    raw = pubkey_path.read_bytes().strip()
    if raw.startswith(b"-----BEGIN"):
        key = serialization.load_pem_public_key(raw)
        if not isinstance(key, Ed25519PublicKey):
            raise ValueError("Public key is not an Ed25519 key")
        return key
    text = raw.decode("ascii").strip()
    if len(text) == 64 and all(c in "0123456789abcdefABCDEF" for c in text):
        return Ed25519PublicKey.from_public_bytes(bytes.fromhex(text))
    decoded = base64.b64decode(text, validate=True)
    if len(decoded) == 32:
        return Ed25519PublicKey.from_public_bytes(decoded)
    raise ValueError("Unsupported Ed25519 public key format (expected PEM, 64-char hex, or 32-byte base64)")


def _decode_signature(sig_path: Path) -> bytes:
    raw = sig_path.read_bytes()
    if len(raw) == 64:
        return raw
    text = raw.strip().decode("ascii")
    if len(text) == 128 and all(c in "0123456789abcdefABCDEF" for c in text):
        return bytes.fromhex(text)
    decoded = base64.b64decode(text, validate=True)
    if len(decoded) == 64:
        return decoded
    raise ValueError("Detached Ed25519 signature must be 64 raw bytes, 128 hex chars, or base64-encoded 64 bytes")


def verify_detached_ed25519_signature(
    manifest_path: Path, pubkey_path: Path, sig_path: Optional[Path] = None
) -> List[str]:
    sig_file = sig_path or Path(f"{manifest_path}.sig")
    if not sig_file.is_file() or sig_file.is_symlink():
        return [f"Missing detached manifest signature: {sig_file}"]
    if not pubkey_path.is_file():
        return [f"Public key file not found: {pubkey_path}"]
    try:
        pub = _load_ed25519_pubkey(pubkey_path)
        sig_bytes = _decode_signature(sig_file)
        pub.verify(sig_bytes, manifest_path.read_bytes())
        return []
    except Exception as exc:
        return [f"Detached Ed25519 signature verification FAILED for {manifest_path.name}: {exc}"]


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify Dexmond release artifact bundles, detached Ed25519 manifest signatures, and ceremony key pins."
    )
    parser.add_argument("--check-ceremony", action="store_true", help="Verify 2026-12-06 cross-product ceremony key pins")
    parser.add_argument("--check-checklist", type=Path, default=None, help="Verify POST_CEREMONY_GA_CHECKLIST.md hygiene & pins")
    parser.add_argument("--bundle-dir", type=Path, default=None, help="Verify SHA256SUMS manifest & artifacts in directory")
    parser.add_argument("--verify-signature", action="store_true", help="Require detached Ed25519 signature (<manifest>.sig)")
    parser.add_argument("--pubkey", type=Path, default=None, help="Path to Ed25519 public key (PEM, hex, or base64)")
    parser.add_argument("--sig", type=Path, default=None, help="Optional explicit path to detached .sig file")
    parser.add_argument("--json", action="store_true", help="Emit structured JSON report")
    args = parser.parse_args(argv)

    if not any([args.check_ceremony, args.check_checklist, args.bundle_dir]):
        parser.error("Specify at least one of --check-ceremony, --check-checklist, or --bundle-dir")

    errors: List[str] = []
    summary: Dict[str, object] = {"ok": False}

    if args.check_ceremony:
        default_checklist = args.check_checklist
        if default_checklist is None:
            repo_default = Path(__file__).resolve().parent.parent / "POST_CEREMONY_GA_CHECKLIST.md"
            if repo_default.is_file():
                default_checklist = repo_default
        ceremony_errs = verify_ceremony_pins(checklist_path=default_checklist)
        errors.extend(ceremony_errs)
        summary["ceremony_ok"] = len(ceremony_errs) == 0

    if args.check_checklist is not None:
        cl_errs = verify_checklist_hygiene(args.check_checklist)
        errors.extend(cl_errs)
        summary["checklist_ok"] = len(cl_errs) == 0

    if args.bundle_dir is not None:
        b_errs, manifest, verified_count = verify_bundle_dir(args.bundle_dir)
        errors.extend(b_errs)
        summary["bundle_verified_files"] = verified_count
        summary["manifest"] = str(manifest) if manifest else None
        if args.verify_signature:
            if manifest is None:
                errors.append("Cannot verify signature: manifest missing")
            elif args.pubkey is None:
                errors.append("--verify-signature requires --pubkey <path>")
            else:
                sig_errs = verify_detached_ed25519_signature(manifest, args.pubkey, args.sig)
                errors.extend(sig_errs)
                summary["signature_ok"] = len(sig_errs) == 0

    summary["ok"] = len(errors) == 0
    summary["errors"] = errors

    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        if errors:
            for e in errors:
                print(f"[FAIL] {e}", file=sys.stderr)
        else:
            print("[OK] Release bundle & ceremony verification passed.")

    return 0 if not errors else 1


if __name__ == "__main__":
    sys.exit(main())
