#!/usr/bin/env python3
"""Clean-room Wave N6 guards ported from upstream `rysana-os/ftlc` 0.6.2 (`af021ce8d042`).

Scope (stdlib-only, zero shell execution, zero network I/O, zero subprocesses):
  1. Non-nesting conditional runtime region validator/renderer (`//@cuda` / `//@else` / `//@end-cuda`)
     supporting single-source deduplication of shared vs accelerator runtime files.
  2. Bounded HTTP/TLS/X.509 DoS & slow-rate guards (`#2445`, `#2446`, `#2447`, `#2448`):
     - Sole-owner connection memory accounting, empty-buffer shedding (`>16 KiB`),
       and tightened eviction threshold (`>32 KiB` when aggregate memory exceeds cap).
     - Slowloris/slow-reader deadline extension (`>= 250 B/s`, i.e., `4 ms/byte`),
       capped at `now_ms + max_timeout_ms`, plus pre-I/O deadline expiry check.
     - TLS output capacity growth reserve helper (`size + n + n // 512 + 64`, 2x doubling).
     - Interim HTTP `1xx` response cap (`<= 100`, excluding `101`).
     - Byte-weighted X.509 name-constraint work budget (`16 MiB`) and dot-boundary
       ASCII case-insensitive suffix matcher (including wildcard exclusion overlap).
  3. Linear pattern guards complementing `polycc_driver.reject_superlinear_pattern()`:
     - Start-anchor detector preventing unnecessary O(N^2) start-offset rescans.
     - Mandatory-literal prefix extractor (finite prefix window, max 64 chars) for fast pre-filtering.

License: clean-room Python implementation following `nexus-polycc` MIT/NTI-154 invariants.
"""
from __future__ import annotations

from collections.abc import Sequence
from typing import Any

import polycc_driver

CUDA_BEGIN = "//@cuda"
CUDA_ELSE = "//@else"
CUDA_END = "//@end-cuda"
MAX_REGION_BYTES = 2 * 1024 * 1024

SHED_CAPACITY_BYTES = 16 * 1024  # 1 << 14
EVICT_CONN_BYTES = 32 * 1024  # 1 << 15 (tightened from 64 KiB in 0.6.1)
MIN_TRANSFER_RATE_MS_PER_BYTE = 4  # 250 bytes/second minimum transfer rate
HEADER_ENTRY_OVERHEAD_BYTES = 64  # conservative 2 * sizeof(pair<string, string>) on 64-bit
MAX_INTERIM_RESPONSES = 100
TLS_RECORD_OVERHEAD_DIVISOR = 512
TLS_RECORD_FIXED_OVERHEAD = 64
X509_MAX_WORK_BUDGET = 16 * 1024 * 1024  # 16 << 20
X509_RULE_BASE_COST = 64
MAX_MANDATORY_LITERAL_LEN = 64
_ANY_WIDTH = 1 << 30
_ESCAPED_LITERAL_CHARS = frozenset("^$\\.*+?()[]{}|/-")


def _require_nonneg_int(value: int, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{name} must be a non-negative integer, got {value!r}")
    return value


def _require_int(value: int, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer, got {value!r}")
    return value


# ---------------------------------------------------------------------------
# 1. Non-nesting conditional region validator/renderer (`//@cuda`..`//@end-cuda`)
# ---------------------------------------------------------------------------

def has_build_regions(text: str) -> bool:
    """Return True if `text` begins a `//@cuda` region directive on its own line."""
    if not isinstance(text, str):
        raise ValueError("text must be a string")
    return (
        text.startswith(CUDA_BEGIN + "\n")
        or ("\n" + CUDA_BEGIN + "\n") in text
        or text.startswith(CUDA_BEGIN + "\r\n")
        or ("\n" + CUDA_BEGIN + "\r\n") in text
    )


def names_build_marker(text: str) -> bool:
    """Return True if any conditional region marker substring appears in `text`."""
    if not isinstance(text, str):
        raise ValueError("text must be a string")
    return CUDA_BEGIN in text or CUDA_ELSE in text or CUDA_END in text


def render_cuda_region_text(
    text: str,
    *,
    cuda: bool,
    source_name: str = "library_file",
    max_bytes: int = MAX_REGION_BYTES,
) -> str:
    """Select accelerator or default branch lines using strict non-nesting markers.

    Normalizes CRLF to LF before scanning. Fails closed on nested `//@cuda`,
    orphan or duplicate `//@else`, orphan `//@end-cuda`, unclosed `//@cuda`,
    or inputs exceeding `max_bytes` (`CWE-400`).
    """
    if not isinstance(text, str):
        raise ValueError("text must be a string")
    if not isinstance(cuda, bool):
        raise ValueError("cuda must be a bool")
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
        raise ValueError("max_bytes must be a positive integer")
    raw_len = len(text.encode("utf-8"))
    if raw_len > max_bytes:
        raise ValueError(f"{source_name}: input size {raw_len} exceeds max_bytes={max_bytes} (CWE-400)")

    normalized = text.replace("\r\n", "\n") if "\r\n" in text else text
    if not names_build_marker(normalized):
        return normalized

    out_parts: list[str] = []
    state = "shared"  # shared | cuda_part | default_part
    for lineno, line in enumerate(normalized.splitlines(keepends=True), start=1):
        stripped = line[:-1] if line.endswith("\n") else line
        if stripped == CUDA_BEGIN:
            if state != "shared":
                raise ValueError(
                    f"{source_name}:{lineno}: nested '{CUDA_BEGIN}' region is forbidden (regions do not nest)"
                )
            state = "cuda_part"
        elif stripped == CUDA_ELSE:
            if state != "cuda_part":
                raise ValueError(
                    f"{source_name}:{lineno}: unexpected '{CUDA_ELSE}' outside active '{CUDA_BEGIN}' branch"
                )
            state = "default_part"
        elif stripped == CUDA_END:
            if state == "shared":
                raise ValueError(
                    f"{source_name}:{lineno}: orphan '{CUDA_END}' without matching '{CUDA_BEGIN}'"
                )
            state = "shared"
        elif state == "shared" or (state == "cuda_part") == cuda:
            out_parts.append(line)

    if state != "shared":
        raise ValueError(f"{source_name}: unclosed '{CUDA_BEGIN}' region missing '{CUDA_END}'")
    return "".join(out_parts)


# ---------------------------------------------------------------------------
# 2. HTTP / TLS / X.509 DoS & slow-rate guards (#2445 - #2448)
# ---------------------------------------------------------------------------

def compute_connection_memory_bytes(
    *,
    raw_capacity: int,
    out_capacity: int,
    body_capacity: int,
    header_raw_bytes: int,
    header_count: int,
    tls_capacity: int = 0,
    queued_response_capacity: int = 0,
    queued_response_sole_owner: bool = False,
) -> int:
    """Compute tracked buffer memory for one HTTP/TLS connection.

    Counts allocated capacities across raw/out/body/TLS buffers, parsed header
    weight (`header_raw_bytes + header_count * HEADER_ENTRY_OVERHEAD_BYTES`),
    and queued response bodies strictly when the connection is their sole owner.
    """
    raw_c = _require_nonneg_int(raw_capacity, "raw_capacity")
    out_c = _require_nonneg_int(out_capacity, "out_capacity")
    body_c = _require_nonneg_int(body_capacity, "body_capacity")
    hdr_b = _require_nonneg_int(header_raw_bytes, "header_raw_bytes")
    hdr_n = _require_nonneg_int(header_count, "header_count")
    tls_c = _require_nonneg_int(tls_capacity, "tls_capacity")
    q_cap = _require_nonneg_int(queued_response_capacity, "queued_response_capacity")
    if not isinstance(queued_response_sole_owner, bool):
        raise ValueError("queued_response_sole_owner must be a bool")

    total = raw_c + out_c + body_c + hdr_b + (hdr_n * HEADER_ENTRY_OVERHEAD_BYTES) + tls_c
    if queued_response_sole_owner:
        total += q_cap
    return total


def should_shed_buffer(
    size_bytes: int,
    capacity_bytes: int,
    *,
    threshold_bytes: int = SHED_CAPACITY_BYTES,
) -> bool:
    """Return True when an empty buffer retains capacity above `threshold_bytes`."""
    sz = _require_nonneg_int(size_bytes, "size_bytes")
    cap = _require_nonneg_int(capacity_bytes, "capacity_bytes")
    thr = _require_nonneg_int(threshold_bytes, "threshold_bytes")
    return sz == 0 and cap > thr


def should_evict_connection(
    *,
    total_held_bytes: int,
    conn_held_bytes: int,
    max_memory_bytes: int,
    evict_threshold_bytes: int = EVICT_CONN_BYTES,
) -> bool:
    """Evict a connection when global memory exceeds `max_memory_bytes` and it holds `>32 KiB`."""
    tot = _require_nonneg_int(total_held_bytes, "total_held_bytes")
    conn = _require_nonneg_int(conn_held_bytes, "conn_held_bytes")
    lim = _require_nonneg_int(max_memory_bytes, "max_memory_bytes")
    thr = _require_nonneg_int(evict_threshold_bytes, "evict_threshold_bytes")
    return tot > lim and conn > thr


def extend_transfer_deadline_ms(
    *,
    now_ms: int,
    current_deadline_ms: int,
    bytes_transferred: int,
    max_timeout_ms: int,
    ms_per_byte: int = MIN_TRANSFER_RATE_MS_PER_BYTE,
) -> int:
    """Extend a post-head body/response deadline at minimum `250 B/s` (`4 ms/byte`).

    Caps the updated deadline at `now_ms + max_timeout_ms` so fast clients cannot
    bank unbounded future time and slowloris trickle senders cannot reset forever.
    """
    now = _require_int(now_ms, "now_ms")
    cur = _require_int(current_deadline_ms, "current_deadline_ms")
    nbytes = _require_nonneg_int(bytes_transferred, "bytes_transferred")
    max_to = _require_nonneg_int(max_timeout_ms, "max_timeout_ms")
    rate = _require_nonneg_int(ms_per_byte, "ms_per_byte")
    if rate == 0:
        raise ValueError("ms_per_byte must be > 0")
    return min(now + max_to, cur + (nbytes * rate))


def check_deadline_remaining_ms(*, now_ms: int, deadline_ms: int) -> int:
    """Return remaining deadline ms or raise `TimeoutError` before starting I/O."""
    now = _require_int(now_ms, "now_ms")
    deadline = _require_int(deadline_ms, "deadline_ms")
    remaining = deadline - now
    if remaining <= 0:
        raise TimeoutError("timed out")
    return remaining


def reserve_tls_output_capacity(
    *,
    current_size: int,
    current_capacity: int,
    payload_bytes: int,
) -> int:
    """Compute geometric TLS output reserve accounting for framing overhead."""
    sz = _require_nonneg_int(current_size, "current_size")
    cap = _require_nonneg_int(current_capacity, "current_capacity")
    n = _require_nonneg_int(payload_bytes, "payload_bytes")
    needed = sz + n + (n // TLS_RECORD_OVERHEAD_DIVISOR) + TLS_RECORD_FIXED_OVERHEAD
    if needed > cap:
        return max(needed, 2 * cap)
    return cap


class InterimResponseCounter:
    """Bounded counter rejecting endless HTTP `1xx` interim responses (excluding `101`)."""

    def __init__(self, limit: int = MAX_INTERIM_RESPONSES) -> None:
        self.limit = _require_nonneg_int(limit, "limit")
        self.count = 0

    def record(self, status_code: int) -> bool:
        """Record a completed response status; return True if interim `1xx` was counted."""
        code = _require_int(status_code, "status_code")
        if code < 100 or code > 599:
            raise ValueError(f"invalid HTTP status code: {code}")
        if 100 <= code < 200 and code != 101:
            self.count += 1
            if self.count > self.limit:
                raise ValueError("too many interim answers")
            return True
        return False


def _ascii_iequal(a: str, b: str) -> bool:
    if len(a) != len(b):
        return False
    for ca, cb in zip(a, b):
        oa = ord(ca)
        ob = ord(cb)
        if 65 <= oa <= 90:
            oa += 32
        if 65 <= ob <= 90:
            ob += 32
        if oa != ob:
            return False
    return True


def name_under_ascii_ci(name: str, limit: str, *, excluding: bool = False) -> bool:
    """Check whether DNS `name` falls under `limit` on a strict dot boundary.

    Handles wildcard certificates (`*.example.com`) and ensures an exclusion rule
    for a subdomain (`sub.example.com`) matches an overlapping wildcard (`*.example.com`).
    """
    if not isinstance(name, str) or not isinstance(limit, str):
        raise ValueError("name and limit must be strings")
    if "\x00" in name or "\x00" in limit:
        raise ValueError("NUL byte forbidden in DNS name or constraint")

    def _under(cand: str, suffix: str) -> bool:
        if not suffix:
            return True
        if len(cand) < len(suffix):
            return False
        at = len(cand) - len(suffix)
        return (at == 0 or cand[at - 1] == ".") and _ascii_iequal(cand[at:], suffix)

    if not name.startswith("*."):
        return _under(name, limit)
    base = name[2:]
    return _under(base, limit) or (excluding and _under(limit, base))


class X509ConstraintBudget:
    """Byte-weighted X.509 name-constraint DoS work budget (`16 MiB` default)."""

    def __init__(self, max_work: int = X509_MAX_WORK_BUDGET) -> None:
        self.max_work = _require_nonneg_int(max_work, "max_work")
        self.remaining = self.max_work

    def charge_cert(
        self,
        rule_byte_lengths: Sequence[int],
        *,
        subject_name_count: int,
        subject_addr_count: int,
    ) -> int:
        """Deduct `sum(64 + rule_len) * (names + addrs)` work; raise if budget exceeded."""
        names_n = _require_nonneg_int(subject_name_count, "subject_name_count")
        addrs_n = _require_nonneg_int(subject_addr_count, "subject_addr_count")
        if isinstance(rule_byte_lengths, (str, bytes)):
            raise ValueError("rule_byte_lengths must be a sequence of integers")
        rules_weight = 0
        for idx, length in enumerate(rule_byte_lengths):
            rules_weight += X509_RULE_BASE_COST + _require_nonneg_int(length, f"rule_byte_lengths[{idx}]")
        cost = rules_weight * (names_n + addrs_n)
        if cost > self.remaining:
            raise ValueError("x509 name-constraint work budget exceeded")
        self.remaining -= cost
        return self.remaining


# ---------------------------------------------------------------------------
# 3. Anchored-pattern & mandatory-literal pre-filter helpers
# ---------------------------------------------------------------------------

def is_start_anchored_pattern(pattern: str) -> bool:
    """Return True only when every top-level alternative is anchored at input start.

    Validates `pattern` with `polycc_driver.reject_superlinear_pattern()` first.
    Conservatively returns False under inline multiline `(?m)` flags, empty patterns,
    escaped literal carets, or any unanchored top-level alternation branch.
    """
    polycc_driver.reject_superlinear_pattern(pattern)
    if not pattern:
        return False

    n = len(pattern)
    i = 0
    depth = 0
    in_class = False
    branch_start = True
    saw_branch = False

    while i < n:
        ch = pattern[i]
        if in_class:
            if ch == "\\" and (i + 1) < n:
                i += 2
                continue
            if ch == "]":
                in_class = False
            i += 1
            continue

        if ch == "\\":
            if depth == 0 and branch_start:
                if (i + 1) < n and pattern[i + 1] == "A":
                    branch_start = False
                    saw_branch = True
                    i += 2
                    continue
                return False
            i += 2
            continue

        if ch == "[":
            if depth == 0 and branch_start:
                return False
            in_class = True
            i += 1
            continue

        if ch == "(":
            if i + 1 < n and pattern[i + 1] == "?":
                # Check inline flag groups such as (?m), (?i), (?ms), (?-m).
                j = i + 2
                negated = False
                is_flag_group = False
                while j < n and pattern[j] in "aiLmsux-":
                    is_flag_group = True
                    if pattern[j] == "-":
                        negated = True
                    elif pattern[j] == "m" and not negated:
                        return False
                    j += 1
                if is_flag_group and j < n and pattern[j] == ")":
                    i = j + 1
                    continue
                if depth == 0 and branch_start:
                    return False
            elif depth == 0 and branch_start:
                return False
            depth += 1
            i += 1
            continue

        if ch == ")":
            if depth > 0:
                depth -= 1
            i += 1
            continue

        if ch == "|" and depth == 0:
            if branch_start:
                return False
            branch_start = True
            i += 1
            continue

        if depth == 0 and branch_start:
            if ch == "^":
                branch_start = False
                saw_branch = True
                i += 1
                continue
            return False

        i += 1

    return saw_branch and not branch_start


def _parse_braced_quantifier(pattern: str, open_idx: int) -> tuple[int, int, int] | None:
    """Parse `{m}`, `{m,}`, or `{m,n}` at `open_idx`; return `(min_rep, max_rep, end_idx)`."""
    n = len(pattern)
    close = pattern.find("}", open_idx + 1, min(n, open_idx + 24))
    if close == -1:
        return None
    body = pattern[open_idx + 1:close]
    if not body:
        return None
    if "," not in body:
        if body.isdigit():
            val = int(body)
            return val, val, close + 1
        return None
    parts = body.split(",", 1)
    lo_s, hi_s = parts[0], parts[1]
    if not lo_s.isdigit():
        return None
    lo = int(lo_s)
    if hi_s == "":
        return lo, _ANY_WIDTH, close + 1
    if hi_s.isdigit() and int(hi_s) >= lo:
        return lo, int(hi_s), close + 1
    return None


def _peek_quantifier(pattern: str, idx: int) -> tuple[int, int, int]:
    """Inspect optional quantifier starting at `idx`; return `(min_rep, max_rep, next_idx)`."""
    if idx >= len(pattern):
        return 1, 1, idx
    ch = pattern[idx]
    if ch == "?":
        return 0, 1, idx + 1
    if ch == "*":
        return 0, _ANY_WIDTH, idx + 1
    if ch == "+":
        return 1, _ANY_WIDTH, idx + 1
    if ch == "{":
        parsed = _parse_braced_quantifier(pattern, idx)
        if parsed is not None:
            return parsed
    return 1, 1, idx


def extract_mandatory_literal(
    pattern: str,
    *,
    max_len: int = MAX_MANDATORY_LITERAL_LEN,
) -> dict[str, Any]:
    """Extract the longest guaranteed literal substring within a finite prefix window.

    Mirrors the Mode-3 mandatory-literal pre-filter guard from upstream `0.6.2`:
    returns `{"literal": "", "max_bytes_before": 0, "mode": "none"}` when the pattern
    has top-level alternation, inline case-insensitivity `(?i)`, or no mandatory
    literal before the first unbounded element. Always validates against nested
    quantifiers via `polycc_driver.reject_superlinear_pattern()`.
    """
    polycc_driver.reject_superlinear_pattern(pattern)
    if isinstance(max_len, bool) or not isinstance(max_len, int) or max_len <= 0:
        raise ValueError("max_len must be a positive integer")
    empty = {"literal": "", "max_bytes_before": 0, "mode": "none"}
    if not pattern:
        return empty

    # Conservatively reject top-level alternation or case-insensitive flag anywhere.
    depth = 0
    in_class = False
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if in_class:
            if ch == "\\" and (i + 1) < n:
                i += 2
                continue
            if ch == "]":
                in_class = False
            i += 1
            continue
        if ch == "\\":
            i += 2
            continue
        if ch == "[":
            in_class = True
        elif ch == "(":
            if i + 1 < n and pattern[i + 1] == "?":
                j = i + 2
                negated = False
                while j < n and pattern[j] in "aiLmsux-":
                    if pattern[j] == "-":
                        negated = True
                    elif pattern[j] == "i" and not negated:
                        return empty
                    j += 1
            depth += 1
        elif ch == ")":
            if depth > 0:
                depth -= 1
        elif ch == "|" and depth == 0:
            return empty
        i += 1

    best_lit = ""
    best_before = 0
    cur_chars: list[str] = []
    cur_before = 0
    width = 0

    def _flush() -> None:
        nonlocal best_lit, best_before, cur_chars
        if len(cur_chars) > len(best_lit):
            best_lit = "".join(cur_chars)
            best_before = cur_before
        cur_chars = []

    i = 0
    while i < n and width < _ANY_WIDTH:
        ch = pattern[i]
        if ch in ("^", "$"):
            _flush()
            i += 1
            continue

        if ch == "\\":
            if i + 1 >= n:
                _flush()
                break
            esc = pattern[i + 1]
            if esc in ("A", "z", "Z", "b", "B"):
                _flush()
                i += 2
                continue
            if esc in _ESCAPED_LITERAL_CHARS:
                lit_ch = esc
                lo, hi, nxt = _peek_quantifier(pattern, i + 2)
                if lo == 1 and hi == 1:
                    if len(cur_chars) == max_len:
                        _flush()
                    if not cur_chars:
                        cur_before = width
                    cur_chars.append(lit_ch)
                    width = min(width + 1, _ANY_WIDTH)
                elif lo >= 1:
                    if len(cur_chars) == max_len:
                        _flush()
                    if not cur_chars:
                        cur_before = width
                    cur_chars.append(lit_ch)
                    _flush()
                    width = _ANY_WIDTH if hi == _ANY_WIDTH else min(width + hi, _ANY_WIDTH)
                else:
                    _flush()
                    width = _ANY_WIDTH if hi == _ANY_WIDTH else min(width + hi, _ANY_WIDTH)
                i = nxt
                continue
            # Character class escape (\d, \w, \s, etc.) or backreference: non-literal boundary.
            _flush()
            _, hi, nxt = _peek_quantifier(pattern, i + 2)
            width = _ANY_WIDTH if hi == _ANY_WIDTH else min(width + hi, _ANY_WIDTH)
            i = nxt
            continue

        if ch == ".":
            _flush()
            _, hi, nxt = _peek_quantifier(pattern, i + 1)
            width = _ANY_WIDTH if hi == _ANY_WIDTH else min(width + hi, _ANY_WIDTH)
            i = nxt
            continue

        if ch == "[":
            j = i + 1
            if j < n and pattern[j] == "^":
                j += 1
            if j < n and pattern[j] == "]":
                j += 1
            while j < n and pattern[j] != "]":
                if pattern[j] == "\\" and (j + 1) < n:
                    j += 2
                else:
                    j += 1
            if j >= n:
                _flush()
                break
            _flush()
            _, hi, nxt = _peek_quantifier(pattern, j + 1)
            width = _ANY_WIDTH if hi == _ANY_WIDTH else min(width + hi, _ANY_WIDTH)
            i = nxt
            continue

        if ch == "(":
            # Stop conservatively at nested groups because inner alternations/quantifiers vary width.
            _flush()
            break

        # Plain single-byte literal character.
        lo, hi, nxt = _peek_quantifier(pattern, i + 1)
        if lo == 1 and hi == 1:
            if len(cur_chars) == max_len:
                _flush()
            if not cur_chars:
                cur_before = width
            cur_chars.append(ch)
            width = min(width + 1, _ANY_WIDTH)
        elif lo >= 1:
            if len(cur_chars) == max_len:
                _flush()
            if not cur_chars:
                cur_before = width
            cur_chars.append(ch)
            _flush()
            width = _ANY_WIDTH if hi == _ANY_WIDTH else min(width + hi, _ANY_WIDTH)
        else:
            _flush()
            width = _ANY_WIDTH if hi == _ANY_WIDTH else min(width + hi, _ANY_WIDTH)
        i = nxt

    _flush()
    if not best_lit:
        return empty
    return {
        "literal": best_lit,
        "max_bytes_before": best_before,
        "mode": "needs-literal",
    }
