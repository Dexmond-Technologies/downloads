#!/usr/bin/env python3
"""Adversarial negative & positive tests for scripts/verify_release_bundle.py."""

from __future__ import annotations

import base64
import hashlib
import os
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import verify_release_bundle as vrb  # noqa: E402

try:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    HAS_CRYPTO = True
except ImportError:
    HAS_CRYPTO = False


class TestVerifyReleaseBundle(unittest.TestCase):
    def _write_artifact(self, directory: Path, name: str, data: bytes) -> str:
        p = directory / name
        p.write_bytes(data)
        return hashlib.sha256(data).hexdigest()

    def test_ceremony_pins_and_repo_checklist_pass(self) -> None:
        checklist = REPO_ROOT / "POST_CEREMONY_GA_CHECKLIST.md"
        self.assertEqual(vrb.verify_ceremony_pins(checklist_path=checklist), [])
        self.assertEqual(vrb.verify_checklist_hygiene(checklist), [])

    def test_ceremony_rejects_duplicate_issuer_key_reuse(self) -> None:
        bad_pins = {
            "A": {
                "issuer_sha256": "a" * 64,
                "activation_sha256": vrb.EXPECTED_B1_ACTIVATION_SHA256,
            },
            "B": {
                "issuer_sha256": "a" * 64,
                "activation_sha256": vrb.EXPECTED_B1_ACTIVATION_SHA256,
            },
            "C": {
                "issuer_sha256": "c" * 64,
                "activation_sha256": vrb.EXPECTED_B1_ACTIVATION_SHA256,
            },
        }
        errs = vrb.verify_ceremony_pins(pins=bad_pins)
        self.assertTrue(any("reuse" in e for e in errs), errs)

    def test_checklist_rejects_http_timestamp_and_self_hashing_glob(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "bad_checklist.md"
            p.write_text(
                "signtool sign /tr http://timestamp.digicert.com foo.exe\nsha256sum * | tee SHA256SUMS\n",
                encoding="utf-8",
            )
            errs = vrb.verify_checklist_hygiene(p)
            self.assertEqual(len(errs), 2, errs)

    def test_valid_bundle_with_sidecar_passes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            h = self._write_artifact(d, "Dexmond-App-1.0.0.AppImage", b"valid-binary-bytes")
            (d / "SHA256SUMS").write_text(f"{h}  Dexmond-App-1.0.0.AppImage\n", encoding="utf-8")
            (d / "Dexmond-App-1.0.0.AppImage.sha256").write_text(
                f"{h}  Dexmond-App-1.0.0.AppImage\n", encoding="utf-8"
            )
            errs, manifest, count = vrb.verify_bundle_dir(d)
            self.assertEqual(errs, [])
            self.assertEqual(count, 1)
            self.assertEqual(manifest, d / "SHA256SUMS")

    def test_attacker_tampered_binary_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            h = self._write_artifact(d, "Dexmond-Setup.exe", b"legit-installer")
            (d / "SHA256SUMS").write_text(f"{h}  Dexmond-Setup.exe\n", encoding="utf-8")
            # Attacker flips 1 byte after manifest generation
            (d / "Dexmond-Setup.exe").write_bytes(b"legit-installeR")
            errs, _, _ = vrb.verify_bundle_dir(d)
            self.assertTrue(any("SHA-256 mismatch" in e for e in errs), errs)

    def test_attacker_path_traversal_and_self_hash_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            h = self._write_artifact(d, "Dexmond-Setup.exe", b"ok")
            (d / "SHA256SUMS").write_text(
                f"{h}  ../escape.exe\n{h}  SHA256SUMS\n", encoding="utf-8"
            )
            errs, _, _ = vrb.verify_bundle_dir(d)
            self.assertTrue(any("Disallowed path" in e for e in errs), errs)
            self.assertTrue(any("Self-hashing" in e for e in errs), errs)

    def test_attacker_unindexed_installer_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            h = self._write_artifact(d, "Dexmond-App.deb", b"legit")
            self._write_artifact(d, "Trojan-Installer.exe", b"evil")
            (d / "SHA256SUMS").write_text(f"{h}  Dexmond-App.deb\n", encoding="utf-8")
            errs, _, _ = vrb.verify_bundle_dir(d)
            self.assertTrue(any("Unindexed installer" in e for e in errs), errs)

    def test_attacker_symlink_artifact_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            outside = Path(td) / "outside_target"
            outside.write_bytes(b"secret")
            bundle = d / "bundle"
            bundle.mkdir()
            link = bundle / "Dexmond.deb"
            os.symlink(outside, link)
            h = hashlib.sha256(b"secret").hexdigest()
            (bundle / "SHA256SUMS").write_text(f"{h}  Dexmond.deb\n", encoding="utf-8")
            errs, _, _ = vrb.verify_bundle_dir(bundle)
            self.assertTrue(any("Symlink" in e for e in errs), errs)

    @unittest.skipUnless(HAS_CRYPTO, "cryptography package not installed")
    def test_detached_ed25519_signature_pass_and_tamper_fail(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            h = self._write_artifact(d, "Dexmond-App.deb", b"signed-payload")
            manifest = d / "SHA256SUMS"
            manifest.write_text(f"{h}  Dexmond-App.deb\n", encoding="utf-8")

            priv = Ed25519PrivateKey.generate()
            pub_pem = priv.public_key().public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            pub_path = d / "release.pub.pem"
            pub_path.write_bytes(pub_pem)

            sig = priv.sign(manifest.read_bytes())
            sig_path = d / "SHA256SUMS.sig"
            sig_path.write_text(base64.b64encode(sig).decode("ascii"), encoding="utf-8")

            # Legitimate signed manifest passes
            self.assertEqual(vrb.verify_detached_ed25519_signature(manifest, pub_path), [])

            # Attacker swaps key -> FAIL
            other_pub = Ed25519PrivateKey.generate().public_key().public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            other_pub_path = d / "other.pub.pem"
            other_pub_path.write_bytes(other_pub)
            errs = vrb.verify_detached_ed25519_signature(manifest, other_pub_path)
            self.assertTrue(any("FAILED" in e for e in errs), errs)

            # Attacker modifies 1 byte in manifest -> FAIL
            manifest.write_text(f"{h}  Dexmond-App.deb \n", encoding="utf-8")
            errs2 = vrb.verify_detached_ed25519_signature(manifest, pub_path)
            self.assertTrue(any("FAILED" in e for e in errs2), errs2)


if __name__ == "__main__":
    unittest.main()
