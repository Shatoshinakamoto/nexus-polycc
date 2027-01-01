#!/usr/bin/env python3
"""Unit tests for PCC-ENT-15 (sbom_slsa_provenance.py)."""
from __future__ import annotations

import hashlib
import unittest

from sbom_slsa_provenance import (
    CAPABILITY_CONTRACT,
    build_and_verify_bundle,
    generate_cyclonedx_15,
    generate_slsa_v1_provenance,
    generate_spdx_30,
    validate_cyclonedx_15,
    validate_slsa_v1_provenance,
    validate_spdx_30,
)


class TestSbomSlsaProvenance(unittest.TestCase):
    def test_full_bundle_valid_and_brand_clean(self) -> None:
        for key in ("needs", "fails", "provide"):
            self.assertTrue(CAPABILITY_CONTRACT[key])
        bundle = build_and_verify_bundle(profile_id="clang-production")
        self.assertTrue(bundle["ok"], f"Bundle invalid: {bundle}")
        self.assertEqual(bundle["attestation_tier"], "unsigned_local_statement_v1")
        self.assertEqual(bundle["brand_leak_violations"], [])
        self.assertEqual(bundle["cyclonedx_errors"], [])
        self.assertEqual(bundle["spdx_errors"], [])
        self.assertEqual(bundle["slsa_errors"], [])
        self.assertEqual(bundle["cyclonedx_15"]["specVersion"], "1.5")
        self.assertEqual(bundle["spdx_30"]["@context"], "https://spdx.org/rdf/3.0.0/spdx-json-ld.json")
        self.assertEqual(bundle["slsa_v1"]["predicateType"], "https://slsa.dev/provenance/v1")

    def test_reproducible_serial_and_digests(self) -> None:
        c1 = generate_cyclonedx_15()
        c2 = generate_cyclonedx_15()
        self.assertEqual(c1["serialNumber"], c2["serialNumber"])
        self.assertEqual(c1, c2)
        self.assertEqual(validate_cyclonedx_15(c1), [])
        s1 = generate_spdx_30()
        s2 = generate_spdx_30()
        self.assertEqual(s1, s2)
        self.assertEqual(validate_spdx_30(s1), [])

    def test_blocks_experimental_profile_and_brand_leak(self) -> None:
        digest = hashlib.sha256(b"artifact").hexdigest()
        for exp_id in ("polycc-fastcheck-c", "bloodv2-bv2ir", "os-kernel-freestanding"):
            with self.assertRaises(ValueError, msg=exp_id):
                generate_slsa_v1_provenance(
                    subject_name="release.bin",
                    subject_sha256=digest,
                    profile_id=exp_id,
                )
        with self.assertRaises(ValueError):
            generate_slsa_v1_provenance(
                subject_name="FTLC-release.bin",
                subject_sha256=digest,
                profile_id="clang-production",
            )
        with self.assertRaises(ValueError):
            generate_slsa_v1_provenance(
                subject_name="release.bin",
                subject_sha256="not-a-sha256",
                profile_id="clang-production",
            )

        bad_cdx = generate_cyclonedx_15()
        bad_cdx["metadata"]["component"]["name"] = "FTLC"
        self.assertTrue(validate_cyclonedx_15(bad_cdx))

        bad_slsa = generate_slsa_v1_provenance(
            subject_name="release.bin",
            subject_sha256=digest,
            profile_id="gcc-production",
        )
        bad_slsa["predicate"]["runDetails"]["builder"]["id"] = "https://example.invalid/ftlc"
        self.assertTrue(validate_slsa_v1_provenance(bad_slsa))


if __name__ == "__main__":
    unittest.main()
