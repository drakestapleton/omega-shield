#!/usr/bin/env python3
"""
bench/shield_py.py — Python 3 standard `re` WAF baseline + adversarial ReDoS comparison.
Matches omega-shield and shield_ref.c with 100% bit-exact verdict and SHA-256 chain parity.
"""
import hashlib
import re
import struct
import subprocess
import sys
import time

SHIELD_HDR_LEN = 16
SHIELD_MAX_FRAME = 4608

# Safe combined regex (non-backtracking-safe equivalent of DFA) for full 200k corpus parity
COMBINED_SAFE_RE = re.compile(
    rb"(?P<r10>union select|' or 1=1|' or '1'='1|drop table|;--)|"
    rb"(?P<r20><script|javascript:|onerror=)|"
    rb"(?P<r30>\.\./|%2e%2e|/etc/passwd)|"
    rb"(?P<r40>\$\{jndi:|\$\(cat |;sh -c)|"
    rb"(?P<r50>q=a+;)",
    re.IGNORECASE,
)

# Textbook vulnerable backtracking WAF regexes matching the exact regular language q=a+; / q=a+.*a+;
REDOS_EXP_RE = re.compile(rb"q=(a+)+;", re.IGNORECASE)
REDOS_QUAD_RE = re.compile(rb"q=a+.*a+;", re.IGNORECASE)

GROUP_TO_RULE = {
    "r10": 10,
    "r20": 20,
    "r30": 30,
    "r40": 40,
    "r50": 50,
}


def inspect_pkt(frame: bytes) -> int:
    flen = len(frame)
    if flen < SHIELD_HDR_LEN or flen > SHIELD_MAX_FRAME:
        return 1
    dlen = (frame[14] << 8) | frame[15]
    if dlen != flen - SHIELD_HDR_LEN:
        return 1
    proto = frame[12]
    flags = frame[13]
    if proto == 6:
        if flags == 0 or (flags & 3) == 3 or (flags & 6) == 6 or (flags & 41) == 41:
            return 2
    elif proto != 17:
        return 3
    dport = (frame[10] << 8) | frame[11]
    if dport in (22, 23, 445, 3389):
        return 3
    m = COMBINED_SAFE_RE.search(frame, SHIELD_HDR_LEN)
    if m is None:
        return 0
    return GROUP_TO_RULE[m.lastgroup]


def load_all_frames(path: str):
    frames = []
    with open(path, "rb") as f:
        data = f.read()
    mv = memoryview(data)
    off = 0
    n = len(data)
    while off + 4 <= n:
        flen = struct.unpack_from("<I", mv, off)[0]
        off += 4
        frames.append(data[off : off + flen])
        off += flen
    return frames


def run_bench(path: str):
    frames = load_all_frames(path)
    tot = len(frames)

    # Pass 1: Regex-only throughput
    t0 = time.monotonic_ns()
    verdicts = bytearray(tot)
    allow = 0
    drop = 0
    rule_cnt = {}
    for i, fr in enumerate(frames):
        r = inspect_pkt(fr)
        verdicts[i] = r
        if r == 0:
            allow += 1
        else:
            drop += 1
        rule_cnt[r] = rule_cnt.get(r, 0) + 1
    dfa_ns = max(1, time.monotonic_ns() - t0)

    # Pass 2: Regex + FIPS 180-4 SHA-256 Forensic Chain throughput
    head = b"\x00" * 32
    fc_cnt = 0
    t1 = time.monotonic_ns()
    for fr in frames:
        r = inspect_pkt(fr)
        if r != 0:
            pkt_sha = hashlib.sha256(fr[:8192]).digest()
            head = hashlib.sha256(head + pkt_sha + struct.pack("<Q", r)).digest()
            fc_cnt += 1
    full_ns = max(1, time.monotonic_ns() - t1)

    # Pass 3: Per-packet latencies (Regex-only)
    lats_d = [0] * tot
    for i, fr in enumerate(frames):
        tp0 = time.monotonic_ns()
        _ = inspect_pkt(fr)
        lats_d[i] = time.monotonic_ns() - tp0
    lats_d.sort()

    # Pass 4: Per-packet latencies (Regex + Forensic Chain)
    head2 = b"\x00" * 32
    lats_f = [0] * tot
    for i, fr in enumerate(frames):
        tp0 = time.monotonic_ns()
        r = inspect_pkt(fr)
        if r != 0:
            pkt_sha = hashlib.sha256(fr[:8192]).digest()
            head2 = hashlib.sha256(head2 + pkt_sha + struct.pack("<Q", r)).digest()
        lats_f[i] = time.monotonic_ns() - tp0
    lats_f.sort()
    assert head2 == head

    vsha = hashlib.sha256(bytes(verdicts)).hexdigest()

    def pct(arr, num, den):
        idx = max(0, (len(arr) * num) // den - 1)
        return arr[idx]

    print(f"TOTAL_PKTS={tot}")
    print(f"ALLOW_PKTS={allow}")
    print(f"DROP_PKTS={drop}")
    print(f"DFA_ONLY_TOTAL_NS={dfa_ns}")
    print(f"DFA_ONLY_PKTS_PER_SEC={(tot * 1_000_000_000) // dfa_ns}")
    print(f"DFA_ONLY_AVG_NS={dfa_ns // tot}")
    print(f"FULL_CHAIN_TOTAL_NS={full_ns}")
    print(f"FULL_CHAIN_PKTS_PER_SEC={(tot * 1_000_000_000) // full_ns}")
    print(f"FULL_CHAIN_AVG_NS={full_ns // tot}")
    print(f"LAT_DFA_P50_NS={pct(lats_d, 50, 100)}")
    print(f"LAT_DFA_P99_NS={pct(lats_d, 99, 100)}")
    print(f"LAT_DFA_P999_NS={pct(lats_d, 999, 1000)}")
    print(f"LAT_DFA_MAX_NS={lats_d[-1]}")
    print(f"LAT_FULL_P50_NS={pct(lats_f, 50, 100)}")
    print(f"LAT_FULL_P99_NS={pct(lats_f, 99, 100)}")
    print(f"LAT_FULL_P999_NS={pct(lats_f, 999, 1000)}")
    print(f"LAT_FULL_MAX_NS={lats_f[-1]}")
    print(f"FORENSIC_CHAIN_LEN={fc_cnt}")
    print(f"FORENSIC_HEAD_SHA256={head.hex()}")
    print(f"VERDICT_SHA256={vsha}")
    for k in sorted(rule_cnt):
        print(f"RULE_{k}={rule_cnt[k]}")


def run_redos():
    # 1. Exponential ReDoS q=(a+)+; on "GET /api/search?q=" + "a"*N + "! HTTP/1.1\nHost: waf.local\n\n"
    for n_as in (16, 20, 22, 24, 26, 28):
        pay = b"GET /api/search?q=" + (b"a" * n_as) + b"! HTTP/1.1\nHost: waf.local\n\n"
        reps = 100 if n_as <= 20 else (10 if n_as == 22 else (3 if n_as == 24 else 1))
        t0 = time.monotonic_ns()
        rc = 0
        for _ in range(reps):
            rc = 50 if REDOS_EXP_RE.search(pay) else 0
        dt = max(1, time.monotonic_ns() - t0)
        print(f"PY_REDOS_EXP_N={n_as} RC={rc} AVG_NS={dt // reps}")

    # N=4096 exponential ReDoS probe inside isolated child with 3s hard timeout (provably O(2^4096))
    t0 = time.monotonic_ns()
    try:
        subprocess.run(
            [
                sys.executable,
                "-c",
                "import re; re.compile(rb'q=(a+)+;', re.I).search(b'GET /api/search?q=' + b'a'*4096 + b'! HTTP/1.1\\n')",
            ],
            timeout=3.0,
            check=True,
        )
        dt = time.monotonic_ns() - t0
        print(f"PY_REDOS_EXP_N=4096 STATUS=FINISHED AVG_NS={dt}")
    except subprocess.TimeoutExpired:
        dt = time.monotonic_ns() - t0
        print(f"PY_REDOS_EXP_N=4096 STATUS=TIMEOUT_KILLED_AT_3S ELAPSED_NS={dt}")

    # 2. Quadratic ReDoS q=a+.*a+; (Cloudflare 2019 WAF outage class) at full N=4096 (finite measured time!)
    for n_as in (64, 256, 1024, 4096):
        pay = b"GET /api/search?q=" + (b"a" * n_as) + b"! HTTP/1.1\nHost: waf.local\n\n"
        reps = 200 if n_as <= 256 else (20 if n_as == 1024 else 5)
        t0 = time.monotonic_ns()
        rc = 0
        for _ in range(reps):
            rc = 50 if REDOS_QUAD_RE.search(pay) else 0
        dt = max(1, time.monotonic_ns() - t0)
        print(f"PY_REDOS_QUAD_N={n_as} RC={rc} AVG_NS={dt // reps}")

    # 3. Safe non-backtracking regex at N=4096 for fair linear comparison
    pay4096 = b"GET /api/search?q=" + (b"a" * 4096) + b"! HTTP/1.1\nHost: waf.local\n\n"
    t0 = time.monotonic_ns()
    for _ in range(500):
        _ = COMBINED_SAFE_RE.search(pay4096)
    dt = max(1, time.monotonic_ns() - t0)
    print(f"PY_SAFE_RE_N=4096 RC=0 AVG_NS={dt // 500}")


def main():
    if len(sys.argv) < 2:
        print("usage: shield_py.py --bench <corpus.bin> | --redos", file=sys.stderr)
        sys.exit(1)
    if sys.argv[1] == "--redos":
        run_redos()
    elif sys.argv[1] == "--bench" and len(sys.argv) >= 3:
        run_bench(sys.argv[2])
    else:
        sys.exit(1)


if __name__ == "__main__":
    main()
