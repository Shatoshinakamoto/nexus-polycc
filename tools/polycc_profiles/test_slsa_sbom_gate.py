#!/usr/bin/env python3
"""Unit tests for NXH-W5-09 (`tools/polycc_profiles/slsa_sbom_gate.py`)."""
from __future__ import annotations

import copy
import hmac
import json
import stat
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import slsa_sbom_gate as gate  # noqa: E402

# Built dynamically so zero literal uppercase brand tokens exist in this file.
_BRAND_UPPER = "F" + "TLC"


def _fake_stat(
    *,
    mode: int = stat.S_IFREG | 0o644,
    size: int = 16,
    reparse_tag: int = 0,
    file_attributes: int = 0,
) -> types.SimpleNamespace:
    return types.SimpleNamespace(
        st_mode=mode,
        st_size=size,
        st_ino=200,
        st_dev=1,
        st_reparse_tag=reparse_tag,
        st_file_attributes=file_attributes,
    )


def _flip_hex_char(digest: str) -> str:
    return ("0" if digest[0] != "0" else "1") + digest[1:]


class SlsaSbomGateTests(unittest.TestCase):
    def test_valid_release_profile_round_trip(self) -> None:
        with tempfile.TemporaryDirectory(prefix="polycc_slsa_") as tmp:
            root = Path(tmp)
            art = root / "dist" / "nexus-polycc.bin"
            art.parent.mkdir(parents=True)
            art.write_bytes(b"ELF-mock-release-binary-v1")
            out_file = root / "release-attestation.json"

            bundle = gate.generate_polycc_attestation(
                [art],
                profile="clang-production",
                product_name="nexus-polycc",
                product_version="0.1.0",
                base_dir=root,
                external_parameters={"opt": "O2"},
                source_date_epoch=1767225600,
            )
            self.assertEqual(bundle["profile_id"], "clang-production")
            self.assertEqual(bundle["attestation_tier"], "unsigned_local_statement_v1")
            self.assertFalse(bundle["signed_sigstore"])
            self.assertEqual(bundle["statement"]["_type"], "https://in-toto.io/Statement/v1")
            self.assertEqual(bundle["statement"]["predicateType"], "https://slsa.dev/provenance/v1")
            self.assertEqual(bundle["sbom"]["bomFormat"], "CycloneDX")
            self.assertEqual(bundle["sbom"]["specVersion"], "1.5")

            gate.write_polycc_attestation(bundle, out_file, base_dir=root)
            with mock.patch("hmac.compare_digest", wraps=hmac.compare_digest) as spy:
                res = gate.load_and_verify_polycc_attestation(
                    out_file,
                    artifact_paths=[art],
                    base_dir=root,
                    expected_statement_sha256=bundle["statement_sha256"],
                    expected_sbom_sha256=bundle["sbom_sha256"],
                )
            self.assertTrue(res["ok"], res["errors"])
            self.assertGreaterEqual(spy.call_count, 5)

            # CLI smoke check for valid release bundle.
            self.assertEqual(
                gate.main(["verify", "--bundle", str(out_file), "--base-dir", str(root), "--artifact", str(art)]),
                0,
            )

    def test_dev_check_only_profile_hard_refusal(self) -> None:
        with tempfile.TemporaryDirectory(prefix="polycc_devchk_") as tmp:
            root = Path(tmp)
            art = root / "check.out"
            art.write_bytes(b"dev-check-artifact")

            # Every catalog dev_check_only / experimental profile must be refused.
            for dev_id in (
                "polycc-fastcheck-c",
                "zig-dev",
                "qbe-fast-ir",
                "cranelift-fast-ir",
                "nvcc-gpu-dev",
                "verilator-hdl-dev",
                "bloodv2-bv2ir",
                "cuda-dev-check",
                "openmp-c-cpp",
            ):
                with self.assertRaisesRegex(ValueError, "Dual-Compiler Hard Rule", msg=dev_id):
                    gate.generate_polycc_attestation([art], profile=dev_id, base_dir=root)

            # Forged inline profile dict trying to strip dev_check_only on a catalog dev-check id.
            forged_prof = {
                "id": "polycc-fastcheck-c",
                "family": "nexus-polycc",
                "roles": ["production"],
                "experimental": False,
                "dev_check_only": False,
                "default_enabled": True,
            }
            with self.assertRaisesRegex(ValueError, "Dual-Compiler Hard Rule"):
                gate.generate_polycc_attestation([art], profile=forged_prof, base_dir=root)

            # Passing dev_check_only: True via external_parameters must also fail closed.
            with self.assertRaisesRegex(ValueError, "Dual-Compiler Hard Rule"):
                gate.generate_polycc_attestation(
                    [art],
                    profile="gcc-production",
                    base_dir=root,
                    external_parameters={"dev_check_only": True},
                )

            # Tampering an otherwise valid bundle to claim a dev_check_only profile fails verification.
            good = gate.generate_polycc_attestation([art], profile="gcc-production", base_dir=root)
            forged_bundle = copy.deepcopy(good)
            forged_bundle["profile_id"] = "polycc-fastcheck-c"
            forged_bundle["statement"]["predicate"]["buildDefinition"]["externalParameters"]["profile_id"] = (
                "polycc-fastcheck-c"
            )
            forged_bundle["statement"]["predicate"]["buildDefinition"]["externalParameters"]["dev_check_only"] = True
            forged_bundle["statement_sha256"] = gate.canonical_sha256(forged_bundle["statement"])
            vres = gate.verify_polycc_attestation(forged_bundle)
            self.assertFalse(vres["ok"])
            self.assertTrue(any("Dual-Compiler Hard Rule" in e for e in vres["errors"]), vres["errors"])

    def test_one_byte_tamper_refused(self) -> None:
        with tempfile.TemporaryDirectory(prefix="polycc_tamper_") as tmp:
            root = Path(tmp)
            art = root / "release.exe"
            art.write_bytes(b"release-bytes-1234")
            bundle = gate.generate_polycc_attestation(
                [art],
                profile="msvc-production",
                base_dir=root,
                external_parameters={"arch": "x86_64"},
                source_date_epoch=1767225600,
            )

            # 1-byte subject digest tamper.
            b_subj = copy.deepcopy(bundle)
            b_subj["statement"]["subject"][0]["digest"]["sha256"] = _flip_hex_char(
                b_subj["statement"]["subject"][0]["digest"]["sha256"]
            )
            self.assertFalse(gate.verify_polycc_attestation(b_subj)["ok"])

            # 1-byte predicate tamper.
            b_pred = copy.deepcopy(bundle)
            b_pred["statement"]["predicate"]["buildDefinition"]["externalParameters"]["arch"] = "x86_65"
            self.assertFalse(gate.verify_polycc_attestation(b_pred)["ok"])

            # 1-byte SBOM component hash tamper.
            b_sbom = copy.deepcopy(bundle)
            b_sbom["sbom"]["components"][0]["hashes"][0]["content"] = _flip_hex_char(
                b_sbom["sbom"]["components"][0]["hashes"][0]["content"]
            )
            self.assertFalse(gate.verify_polycc_attestation(b_sbom)["ok"])

            # 1-byte canonical digest tamper.
            b_sha = copy.deepcopy(bundle)
            b_sha["statement_sha256"] = _flip_hex_char(b_sha["statement_sha256"])
            self.assertFalse(gate.verify_polycc_attestation(b_sha)["ok"])

            # 1-byte artifact tamper on disk.
            art.write_bytes(b"release-bytes-1235")
            r_disk = gate.verify_polycc_attestation(bundle, artifact_paths=[art], base_dir=root)
            self.assertFalse(r_disk["ok"])
            self.assertTrue(any("subject digest mismatch" in e for e in r_disk["errors"]))

    def test_trademark_leak_refused(self) -> None:
        with tempfile.TemporaryDirectory(prefix="polycc_tm_") as tmp:
            root = Path(tmp)
            bad_subj = root / f"{_BRAND_UPPER}-release.bin"
            bad_subj.write_bytes(b"binary")
            with self.assertRaisesRegex(ValueError, "trademark leak"):
                gate.generate_polycc_attestation([bad_subj], profile="clang-production", base_dir=root)

            good_subj = root / "release.bin"
            good_subj.write_bytes(b"binary")
            with self.assertRaisesRegex(ValueError, "uppercase trademark leak"):
                gate.generate_polycc_attestation(
                    [good_subj],
                    profile="clang-production",
                    base_dir=root,
                    external_parameters={"brand": _BRAND_UPPER},
                )
            with self.assertRaisesRegex(ValueError, "trademark leak"):
                gate.generate_polycc_attestation(
                    [good_subj],
                    profile="clang-production",
                    base_dir=root,
                    builder_id=f"https://example.invalid/{_BRAND_UPPER.lower()}",
                )

            # Even if injected directly into a bundle and re-hashed, verifier must fail closed.
            bundle = gate.generate_polycc_attestation([good_subj], profile="clang-production", base_dir=root)
            tampered = copy.deepcopy(bundle)
            tampered["statement"]["predicate"]["buildDefinition"]["externalParameters"]["note"] = _BRAND_UPPER
            tampered["statement_sha256"] = gate.canonical_sha256(tampered["statement"])
            vres = gate.verify_polycc_attestation(tampered)
            self.assertFalse(vres["ok"])
            self.assertTrue(any("uppercase trademark leak" in e for e in vres["errors"]), vres["errors"])

    def test_symlink_and_windows_reparse_refused_via_lstat(self) -> None:
        with tempfile.TemporaryDirectory(prefix="polycc_sym_") as tmp:
            root = Path(tmp)
            target = root / "artifact.bin"
            target.write_bytes(b"payload")
            out_path = root / "out.json"

            with mock.patch("os.lstat", return_value=_fake_stat(mode=stat.S_IFLNK | 0o777)):
                with self.assertRaisesRegex(ValueError, "CWE-59"):
                    gate.read_file_bounded_sha256(target)
                with self.assertRaisesRegex(ValueError, "CWE-59"):
                    gate.write_json_safe(out_path, {"a": 1})

            with mock.patch("os.lstat", return_value=_fake_stat(reparse_tag=0xA000000C)):
                with self.assertRaisesRegex(ValueError, "CWE-59"):
                    gate.generate_polycc_attestation([target], profile="clang-production", base_dir=root)

            with mock.patch("os.lstat", return_value=_fake_stat(reparse_tag=0xA0000003)):
                with self.assertRaisesRegex(ValueError, "CWE-59"):
                    gate.read_json_safe(target)

            with mock.patch("os.lstat", return_value=_fake_stat(file_attributes=0x0400)):
                with self.assertRaisesRegex(ValueError, "CWE-59"):
                    gate.read_file_bounded_sha256(target)

            # Oversized artifact rejected (CWE-400).
            with mock.patch("os.lstat", return_value=_fake_stat(size=gate.MAX_ARTIFACT_BYTES + 1)):
                with self.assertRaisesRegex(ValueError, "CWE-400"):
                    gate.read_file_bounded_sha256(target)

            # Verifier reports CWE-59 cleanly if artifact becomes a symlink before verification.
            bundle = gate.generate_polycc_attestation([target], profile="clang-production", base_dir=root)
            with mock.patch("os.lstat", return_value=_fake_stat(mode=stat.S_IFLNK | 0o777)):
                vres = gate.verify_polycc_attestation(bundle, artifact_paths=[target], base_dir=root)
            self.assertFalse(vres["ok"])
            self.assertTrue(any("CWE-59" in e for e in vres["errors"]), vres["errors"])

            # Verify JSON round-trip string stays brand clean.
            self.assertEqual(gate.find_trademark_violations(json.loads(gate.canonical_json_bytes(bundle))), [])


if __name__ == "__main__":
    unittest.main()
