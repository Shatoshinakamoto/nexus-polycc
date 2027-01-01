#!/usr/bin/env python3
"""Unit tests for Wave N6 upstream sync (`a7bc9d71f1ce..af021ce8d042`, `0.6.1 -> 0.6.2`)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import polycc_driver  # noqa: E402
import slsa_sbom_gate  # noqa: E402
import upstream_062_guards as guards  # noqa: E402

REPO_ROOT = HERE.parents[1]
_UPPER_BRAND = "F" + "TLC"


class TestUpstreamAf021ceSync(unittest.TestCase):
    def test_profile_counts_preserved_and_062_dev_check_only(self) -> None:
        base = polycc_driver.load_all_profiles()
        merged_060 = polycc_driver.load_all_profiles_with_060()
        merged_062 = polycc_driver.load_all_profiles_with_062()
        self.assertEqual(len(base["profiles"]), 34)
        self.assertEqual(len(merged_060["profiles"]), 36)
        self.assertEqual(len(merged_062["profiles"]), 37)

        prof = polycc_driver.get_sync_062_profile("ts-x64-windows-dev-check")
        self.assertIs(prof["dev_check_only"], True)
        self.assertIs(prof["experimental"], True)
        self.assertIs(prof["default_enabled"], False)
        self.assertIs(prof["release_eligible"], False)
        self.assertIs(prof["requires_sha256_verify"], True)
        self.assertIs(prof["portable_avx2_required"], False)
        self.assertEqual(prof["production_fallback_id"], "node-ts-check")
        self.assertEqual(prof["production_compiler_required"], "tsc")
        self.assertEqual(prof["roles"], ["dev-check"])

        resolved = polycc_driver.resolve_dev_check_profile("ts-x64-windows-dev-check", mode="dev-check")
        self.assertTrue(resolved["dev_check_only"])
        self.assertFalse(resolved["release_eligible"])

        with self.assertRaisesRegex(ValueError, "ineligible"):
            polycc_driver.resolve_dev_check_profile("ts-x64-windows-dev-check", mode="production")

        for rel_flag in ("-O2", "-O3", "/O2", "-DNDEBUG", "--release", "-Ofast"):
            with self.assertRaisesRegex(ValueError, "release flag"):
                polycc_driver.resolve_dev_check_profile(
                    "ts-x64-windows-dev-check", mode="dev-check", argv=[rel_flag, "tsconfig.json"]
                )

        mapped = polycc_driver.map_ts_windows_dev_check_flags(
            ["tsc", "-p", "tsconfig.json", "--strict", "--pretty", "false"]
        )
        self.assertEqual(mapped["mapped_argv"], ["--noEmit", "-p", "tsconfig.json", "--strict", "--pretty", "false"])
        self.assertTrue(mapped["requires_sha256_verify"])
        self.assertFalse(mapped["portable_avx2_required"])

        for bad_emit in ("--outDir", "--outFile", "--outDir=dist", "--emitDeclarationOnly", "-b", "-o"):
            with self.assertRaisesRegex(ValueError, "emit flag"):
                polycc_driver.map_ts_windows_dev_check_flags(["tsc", bad_emit, "src/index.ts"])

        with self.assertRaises(ValueError):
            polycc_driver.map_ts_windows_dev_check_flags(["tsc", "src/index.ts;whoami"])

        # CLI smoke check for resolve-062-profile
        cli = subprocess.run(
            [sys.executable, "-B", str(HERE / "polycc_driver.py"), "resolve-062-profile", "ts-x64-windows-dev-check"],
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
        self.assertEqual(cli.returncode, 0, cli.stderr)
        parsed = json.loads(cli.stdout)
        self.assertTrue(parsed["dev_check_only"])
        self.assertFalse(parsed["release_eligible"])

    def test_slsa_catalog_refuses_062_dev_check_profile(self) -> None:
        catalog = slsa_sbom_gate.load_profile_catalog()
        self.assertIn("ts-x64-windows-dev-check", catalog)
        with self.assertRaisesRegex(ValueError, "Dual-Compiler Hard Rule refusal"):
            slsa_sbom_gate._check_single_profile_release_rules(
                catalog["ts-x64-windows-dev-check"], "profile"
            )

    def test_cuda_region_marker_renderer_and_failures(self) -> None:
        sample = (
            "shared_top();\r\n"
            "//@cuda\r\n"
            "cuda_branch();\r\n"
            "//@else\r\n"
            "host_branch();\r\n"
            "//@end-cuda\r\n"
            "shared_bot();\r\n"
        )
        self.assertTrue(guards.has_build_regions(sample))
        self.assertTrue(guards.names_build_marker(sample))
        self.assertEqual(
            guards.render_cuda_region_text(sample, cuda=True, source_name="rt.c"),
            "shared_top();\ncuda_branch();\nshared_bot();\n",
        )
        self.assertEqual(
            guards.render_cuda_region_text(sample, cuda=False, source_name="rt.c"),
            "shared_top();\nhost_branch();\nshared_bot();\n",
        )
        self.assertFalse(guards.has_build_regions("int main() { return 0; }\n"))
        self.assertEqual(guards.render_cuda_region_text("plain\r\ntext\n", cuda=True), "plain\ntext\n")

        with self.assertRaisesRegex(ValueError, "nested"):
            guards.render_cuda_region_text("//@cuda\n//@cuda\nx\n//@end-cuda\n//@end-cuda\n", cuda=True)
        with self.assertRaisesRegex(ValueError, "unexpected"):
            guards.render_cuda_region_text("//@else\nx\n//@end-cuda\n", cuda=False)
        with self.assertRaisesRegex(ValueError, "unexpected"):
            guards.render_cuda_region_text("//@cuda\na\n//@else\nb\n//@else\nc\n//@end-cuda\n", cuda=True)
        with self.assertRaisesRegex(ValueError, "orphan"):
            guards.render_cuda_region_text("//@end-cuda\n", cuda=True)
        with self.assertRaisesRegex(ValueError, "unclosed"):
            guards.render_cuda_region_text("//@cuda\na\n", cuda=True)
        with self.assertRaisesRegex(ValueError, "CWE-400"):
            guards.render_cuda_region_text("x" * 100, cuda=True, max_bytes=32)

    def test_web_tls_memory_shedding_and_deadlines(self) -> None:
        shared_mem = guards.compute_connection_memory_bytes(
            raw_capacity=4096,
            out_capacity=2048,
            body_capacity=1024,
            header_raw_bytes=256,
            header_count=4,
            tls_capacity=8192,
            queued_response_capacity=65536,
            queued_response_sole_owner=False,
        )
        owned_mem = guards.compute_connection_memory_bytes(
            raw_capacity=4096,
            out_capacity=2048,
            body_capacity=1024,
            header_raw_bytes=256,
            header_count=4,
            tls_capacity=8192,
            queued_response_capacity=65536,
            queued_response_sole_owner=True,
        )
        self.assertEqual(shared_mem, 4096 + 2048 + 1024 + 256 + 4 * 64 + 8192)
        self.assertEqual(owned_mem, shared_mem + 65536)
        with self.assertRaises(ValueError):
            guards.compute_connection_memory_bytes(
                raw_capacity=-1, out_capacity=0, body_capacity=0, header_raw_bytes=0, header_count=0
            )
        with self.assertRaises(ValueError):
            guards.compute_connection_memory_bytes(
                raw_capacity=True, out_capacity=0, body_capacity=0, header_raw_bytes=0, header_count=0  # type: ignore[arg-type]
            )

        self.assertTrue(guards.should_shed_buffer(0, 16385))
        self.assertFalse(guards.should_shed_buffer(0, 16384))
        self.assertFalse(guards.should_shed_buffer(1, 65536))

        # Tightened 32 KiB eviction threshold
        self.assertTrue(guards.should_evict_connection(total_held_bytes=101, conn_held_bytes=32769, max_memory_bytes=100))
        self.assertFalse(guards.should_evict_connection(total_held_bytes=101, conn_held_bytes=32768, max_memory_bytes=100))
        self.assertFalse(guards.should_evict_connection(total_held_bytes=100, conn_held_bytes=65536, max_memory_bytes=100))

        # Slow-rate 250 B/s (4 ms/byte) deadline extension capped at now + max_timeout_ms
        self.assertEqual(
            guards.extend_transfer_deadline_ms(
                now_ms=1000, current_deadline_ms=1500, bytes_transferred=100, max_timeout_ms=5000
            ),
            1900,
        )
        self.assertEqual(
            guards.extend_transfer_deadline_ms(
                now_ms=1000, current_deadline_ms=5000, bytes_transferred=10_000, max_timeout_ms=5000
            ),
            6000,
        )
        self.assertEqual(guards.check_deadline_remaining_ms(now_ms=1000, deadline_ms=1250), 250)
        with self.assertRaisesRegex(TimeoutError, "timed out"):
            guards.check_deadline_remaining_ms(now_ms=1250, deadline_ms=1250)

        # TLS record growth reserve
        self.assertEqual(
            guards.reserve_tls_output_capacity(current_size=100, current_capacity=128, payload_bytes=1024),
            100 + 1024 + 2 + 64,
        )
        self.assertEqual(
            guards.reserve_tls_output_capacity(current_size=0, current_capacity=2048, payload_bytes=1024),
            2048,
        )

    def test_interim_response_limit_and_x509_budget(self) -> None:
        counter = guards.InterimResponseCounter()
        self.assertFalse(counter.record(101))  # Switching Protocols does not increment
        for _ in range(100):
            self.assertTrue(counter.record(103))
        self.assertFalse(counter.record(200))
        with self.assertRaisesRegex(ValueError, "too many interim answers"):
            counter.record(100)
        with self.assertRaises(ValueError):
            counter.record(99)

        # X.509 byte-weighted work budget
        budget = guards.X509ConstraintBudget(max_work=1000)
        rem = budget.charge_cert([36], subject_name_count=2, subject_addr_count=3)  # (64+36)*5 = 500
        self.assertEqual(rem, 500)
        with self.assertRaisesRegex(ValueError, "budget exceeded"):
            budget.charge_cert([100], subject_name_count=4, subject_addr_count=0)  # (64+100)*4 = 656 > 500

        # Default 16 MiB budget refuses hostile amplification
        big = guards.X509ConstraintBudget()
        with self.assertRaisesRegex(ValueError, "budget exceeded"):
            big.charge_cert([200] * 200, subject_name_count=500, subject_addr_count=0)

        # ASCII CI dot-boundary & wildcard exclusion overlap
        self.assertTrue(guards.name_under_ascii_ci("API.EXAMPLE.COM", "example.com"))
        self.assertFalse(guards.name_under_ascii_ci("evil-example.com", "example.com"))
        self.assertTrue(guards.name_under_ascii_ci("*.EXAMPLE.com", "sub.example.com", excluding=True))
        self.assertFalse(guards.name_under_ascii_ci("*.EXAMPLE.com", "sub.example.com", excluding=False))
        with self.assertRaises(ValueError):
            guards.name_under_ascii_ci("bad\x00.example.com", "example.com")

    def test_regex_anchor_and_mandatory_literal_guards(self) -> None:
        self.assertTrue(guards.is_start_anchored_pattern(r"^abc"))
        self.assertTrue(guards.is_start_anchored_pattern(r"\Aabc"))
        self.assertTrue(guards.is_start_anchored_pattern(r"^(?:foo|bar)"))
        self.assertTrue(guards.is_start_anchored_pattern(r"^a|^b"))
        self.assertTrue(guards.is_start_anchored_pattern(r"(?-m)^abc"))
        self.assertFalse(guards.is_start_anchored_pattern(r"^a|b"))
        self.assertFalse(guards.is_start_anchored_pattern(r"(?m)^abc"))
        self.assertFalse(guards.is_start_anchored_pattern(r"\^abc"))
        self.assertFalse(guards.is_start_anchored_pattern(r"abc"))
        self.assertFalse(guards.is_start_anchored_pattern(""))
        with self.assertRaisesRegex(ValueError, "super-linear"):
            guards.is_start_anchored_pattern(r"(a+)+")

        self.assertEqual(
            guards.extract_mandatory_literal(r"^foo[0-9]+bar"),
            {"literal": "foo", "max_bytes_before": 0, "mode": "needs-literal"},
        )
        self.assertEqual(
            guards.extract_mandatory_literal(r"prefix.*suffix"),
            {"literal": "prefix", "max_bytes_before": 0, "mode": "needs-literal"},
        )
        self.assertEqual(
            guards.extract_mandatory_literal(r"a?bc"),
            {"literal": "bc", "max_bytes_before": 1, "mode": "needs-literal"},
        )
        self.assertEqual(
            guards.extract_mandatory_literal(r"a{0,3}xyz"),
            {"literal": "xyz", "max_bytes_before": 3, "mode": "needs-literal"},
        )
        self.assertEqual(
            guards.extract_mandatory_literal(r"foo|bar"),
            {"literal": "", "max_bytes_before": 0, "mode": "none"},
        )
        self.assertEqual(
            guards.extract_mandatory_literal(r"(?i)hello"),
            {"literal": "", "max_bytes_before": 0, "mode": "none"},
        )
        self.assertEqual(
            guards.extract_mandatory_literal("A" * 70),
            {"literal": "A" * 64, "max_bytes_before": 0, "mode": "needs-literal"},
        )
        with self.assertRaisesRegex(ValueError, "super-linear"):
            guards.extract_mandatory_literal(r"(.*)*")

    def test_zero_uppercase_brand_leaks_and_lowercase_readme(self) -> None:
        targets = (
            REPO_ROOT / "docs" / "UPSTREAM-SYNC-061.md",
            HERE / "upstream_062_guards.py",
            HERE / "slsa_sbom_gate.py",
            Path(__file__).resolve(),
        )
        for path in targets:
            text = path.read_text(encoding="utf-8")
            self.assertNotIn(_UPPER_BRAND, text, f"forbidden uppercase brand found in {path}")
        self.assertTrue((REPO_ROOT / "readme.md").is_file(), "lowercase readme.md must remain intact")
        self.assertFalse(
            any(p.name == "README.md" for p in REPO_ROOT.iterdir()),
            "root must not gain uppercase README.md",
        )


if __name__ == "__main__":
    unittest.main()
