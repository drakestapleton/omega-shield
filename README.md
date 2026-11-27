# `omega-shield` — Pure Seeded OM-2 Zero-Day-Immune L4/L7 WAF & Forensic Packet Filter

> **Status:** `VERIFIED` (`MEASURED_DGX_SPARK_GRACE_A64`, Cortex-X925 CPU `15`, 3 interleaved runs, 100% 3-way bit-exact parity across 200,000 packets and 30,000 forensic SHA-256 chain links).

`omega-shield` is a pure seeded **Omega (OM-2)** wire-speed L4/L7 packet and HTTP Web Application Firewall (WAF) compiled by the self-hosted seeded `omc` compiler (`36,912 B` / `36.05 KiB` static AArch64 ELF, zero C, zero libc, zero heap allocation). It targets four structural failure modes of traditional C/Lua/PCRE firewalls (Cloudflare Magic Firewall / WAF, Palo Alto PAN-OS, Snort/Suricata, CrowdStrike sensors):

1. **Zero Buffer Overflows (Hardware Bounds Traps):** All packets, DFA transition tables, and forensic audit logs reside in fixed zero-allocation static slabs. Every array access is hardware bounds-checked (`exit 103` / Trap 3 `BOUNDS` on out-of-bounds access — verified by live OOB refusal probe).
2. **Guaranteed `O(N)` ReDoS-Impossible DFA Engine:** Multi-pattern L7 inspection (SQLi, XSS, path traversal, command/JNDI injection, and the regular language `q=(a+)+;`) compiles into a 107-state, 256-column, case-folded, absorbing Aho-Corasick + DFA table (`27.4 KiB` active footprint, L1d-resident) scanned by a 4×-unrolled, branchless inner loop. Scanning an adversarial `"a"*4096 + "!"` payload completes in **`6.75 µs`** (`1.63 ns/byte`), whereas Python 3 `re` takes **`7.095 s`** (`1,051,140×` slower) on quadratic `q=a+.*a+;` and hangs past timeout on exponential `q=(a+)+;` (`6.27 s` at just `N = 28`, `63.3M×` slower).
3. **Kernel-Sandboxed Untrusted Custom WAF Rules (`execpure` + `OMEGA-MEMO`):** Third-party custom `.om` WAF rules compile to **`596 B`** static ELFs and run inside Linux **`execpure`** (Landlock ABI-3 + seccomp-BPF stdio-only + 7 `prlimit64` ceilings) with SHA-256 content-addressed **`OMEGA-MEMO`** verified caching (`8.65 µs` cache hit, `131.0×` faster than cold compile+run). Positive-vs-sandbox controls prove hostile rules attempting `fopen("/etc/passwd")` (`512 B` ELF) or `socknew(AF_INET, SOCK_STREAM, 0)` (`348 B` ELF) succeed unsandboxed (`rc = 0`) and are denied with `-EPERM` (`rc = 1`) inside `execpure` without crashing the firewall.
4. **Tamper-Evident FIPS 180-4 SHA-256 Forensic Chain:** Every dropped packet chains cryptographically into a forward-linked SHA-256 log:
   $$H_0 = 0^{256}, \qquad H_n = \mathrm{SHA256}\bigl(H_{n-1} \,\|\, \mathrm{SHA256}(\mathrm{frame}_n) \,\|\, \mathrm{le64}(\mathrm{rule\_id}_n)\bigr)$$
   Any 1-bit modification to a packet hash, rule ID, entry digest, or chain head is immediately caught by `fc_verify`.

---

## Headline Measured Results (`MEASURED_DGX_SPARK_GRACE_A64`, `taskset -c 15`)

Single-core Cortex-X925 (`3.9 GHz`), 200,000 unique realistic L4+L7 packets (`36.59 MB`: 169,000 clean HTTP/1.1 + 1,000 adversarial ReDoS payloads incl. 500× `"a"*4096+"!"` + 30,000 L4/L7 attacks), median of 3 interleaved runs (`OM-2 → C → Python`):

| Engine | Mode | Median Pkts/sec | Wire Rate | Avg ns/pkt | p50 ns | p99 ns | Max ns | Binary Size |
|---|---|---:|---:|---:|---:|---:|---:|---|
| **Pure-OM-2 `omega-shield`** | **L4+L7 DFA** | **4,525,652** | **827.86 MB/s (6.62 Gbps)** | **220** | 336* | 432* | 9,473 | **36.05 KiB static ELF** (0 libc) |
| **Pure-OM-2 `omega-shield`** | **DFA + SHA-256 Chain** | **721,794** | 132.04 MB/s | **1,385** | 352* | 5,280* | 96,241 | **36.05 KiB static ELF** (0 libc) |
| C `gcc -O3 -mcpu=native` | L4+L7 DFA | 4,959,194 | 907.17 MB/s (7.26 Gbps) | 201 | 192 | 288 | 106,017 | 70.71 KiB (65.92 KiB stripped) + 1.64 MiB `libc.so.6` |
| C `gcc -O3 -mcpu=native` | DFA + SHA-256 Chain | 1,943,997 | 355.61 MB/s | 514 | 208 | 1,456 | 26,896 | 70.71 KiB + `libc.so.6` |
| Python 3.12 `re` (safe regex) | L4+L7 Regex | 129,878 | 23.76 MB/s | 7,699 | 7,616 | 10,640 | 235,314 | `python3.12` + stdlib |
| Python 3.12 `re` + `hashlib` | Regex + SHA-256 Chain | 129,766 | 23.74 MB/s | 7,706 | 7,568 | 10,624 | 242,354 | `python3.12` + OpenSSL |

*\*Per-packet `p50`/`p99`/`max` in OM-2 includes ~116 ns of Linux `clock_gettime` syscall (`monons`) overhead per timestamp pair, whereas C uses vDSO (~20 ns). Batch throughput (`pkts/sec` and `Avg ns/pkt`) calls `monons` only once per 50,000-packet batch (zero per-packet timer distortion).*

- **3-Way Bit-Exact Parity (all 9 runs + live CLI `--inspect`):**
  - `VERDICT_SHA256`: `f7eeac491626daf32ac4e123bdce9261d33a3b0aea129723397ccde9f59f4111` (all 200,000 rule IDs identical)
  - `FORENSIC_HEAD_SHA256`: `cc09ad4dc0deacb262b6229404b406f8338d16b3908c7066725dc420005301e9` (all 30,000 chained drops identical)
  - Full 30,000-link forensic verification from genesis: `73.62 ms` (`407,476 links/sec`, `rc = 0`) in OM-2 vs `19.99 ms` in C `-O3`.

### Adversarial ReDoS Immunity (`"GET /api/search?q=" + "a"*N + "! HTTP/1.1\n..."`)

| Payload `N` | Pure-OM-2 `omega-shield` DFA | C `gcc -O3` DFA | Python 3 `re` Safe (`q=a+;`) | Python 3 `re` Quadratic (`q=a+.*a+;`) | Python 3 `re` Exponential (`q=(a+)+;`) |
|---:|---:|---:|---:|---:|---:|
| 16 | **81 ns** | 46 ns | — | — | 1,538,055 ns (1.54 ms) |
| 24 | **93 ns** | 55 ns | — | — | 390,165,515 ns (390.2 ms) |
| 28 | **99 ns** | 59 ns | — | — | **6,270,532,116 ns (6.27 s — 63,338,708× slower)** |
| 64 | **159 ns** | 107 ns | — | 47,498 ns (47.5 µs) | infeasible ($O(2^{64})$) |
| 256 | **471 ns** | 404 ns | — | 2,010,613 ns (2.01 ms) | infeasible |
| 1024 | **1,727 ns** | 1,589 ns | — | 116,428,087 ns (116.4 ms) | infeasible |
| **4096** | **6,750 ns (6.75 µs)** | 6,327 ns | 229,907 ns (`34.06×` slower) | **7,095,196,719 ns (7.10 s — 1,051,140× slower)** | **TIMEOUT KILLED AT 3.0 s ($O(2^{4096})$)** |

### Kernel-Sandboxed Custom WAF Rules (`execpure` + `OMEGA-MEMO`)

| Operation | Median Latency | ELF Size | Result |
|---|---:|---:|---|
| Cold compile (`omc`) + `execpure` sandbox | 1,132.9 µs (compile 441.9 µs) | **596 B** | `DROP` (`rc = 1`) on `X-EVIL: 1` |
| Warm pre-compiled static ELF in `execpure` | 615.3 µs | **596 B** | `DROP` (`rc = 1`) |
| **`OMEGA-MEMO` verified cache hit** | **8.65 µs** (`131.03×` vs cold, `71.16×` vs warm) | cached | `DROP` (`rc = 1`), zero fork |
| Hostile rule `fopen("/etc/passwd")` | unsandboxed `rc = 0` → `execpure` **`rc = 1` (`-EPERM`)** | 512 B | Blocked by Landlock/seccomp; firewall intact |
| Hostile rule `socknew(AF_INET, SOCK_STREAM)` | unsandboxed `rc = 0` → `execpure` **`rc = 1` (`-EPERM`)** | 348 B | Blocked by seccomp-BPF; firewall intact |
| OOB memory read probe (`get buf 32` on 16 B) | hardware trap | — | Killed by Omega Trap 3 (**`exit 103`**) |

---

## Repository Layout

- [om/shield_hot.om](om/shield_hot.om) — Hot DFA & packet-slab globals declared first so `omc` pins bases into AArch64 `X18..X26`.
- [om/shield_state.om](om/shield_state.om) — Rule constants, signatures, forensic chain, histogram, and `execpure`/`OMEGA-MEMO` state slabs.
- [om/shield_dfa.om](om/shield_dfa.om) — 107-state Aho-Corasick + `q=(a+)+;` DFA builder, O(1) L4 header validator, and 4×-unrolled `O(N)` scanner.
- [om/shield_chain.om](om/shield_chain.om) — FIPS 180-4 SHA-256 forensic audit chain & genesis-to-head verifier (`fc_verify`).
- [om/shield_execpure.om](om/shield_execpure.om) — Linux `execpure` custom WAF rule compiler/runner + SHA-256 `OMEGA-MEMO` cache.
- [om/shield_fmt.om](om/shield_fmt.om) — Zero-allocation output formatting helpers.
- [om/shield_cli.om](om/shield_cli.om) — Production `bin/omega-shield` (`36,912 B` static ELF) supporting `--inspect` and `--eval-rule <rule.om>`.
- [om/shield_main.om](om/shield_main.om) — `bin/shield-bench` 200,000-packet + ReDoS + `execpure` benchmark suite.
- [om/shield_gate.om](om/shield_gate.om) — `bin/shield-gate` 9-part negative/refusal security verification gate.
- [bench/shield_ref.c](bench/shield_ref.c) — Bit-exact C reference (`gcc -O3 -mcpu=native`) with standalone FIPS 180-4 SHA-256.
- [bench/shield_py.py](bench/shield_py.py) — Python 3 `re` + `hashlib` baseline and adversarial ReDoS suite.
- [scripts/build.sh](scripts/build.sh) — Pinned-`omc` build script verifying `omc` SHA-256 before emitting static ELFs.
- [scripts/gen_corpus.py](scripts/gen_corpus.py) — Deterministic 200,000-packet L4+L7 corpus generator (`seed = 0x534849454C443031`).
- [scripts/run_bench.py](scripts/run_bench.py) — Reproducible 3-interleaved-run CPU-15 benchmark and parity harness.
- [docs/evidence/RECEIPT.md](docs/evidence/RECEIPT.md) — Complete hardware verification receipt, raw runs, and honest caveats.
- [docs/evidence/results.json](docs/evidence/results.json) — Full machine-readable raw outputs across all 9 runs.
- [docs/evidence/SHA256SUMS.txt](docs/evidence/SHA256SUMS.txt) — Cryptographic checksums for all tracked sources and evidence.

## Quick Build & Verify (Linux AArch64 with Seeded `omc`)

```sh
# 1. Build pure-OM-2 static ELFs (checks pinned omc sha256)
sh scripts/build.sh

# 2. Run 9/9 negative/refusal security gate
taskset -c 15 ./bin/shield-gate

# 3. Generate deterministic 200,000-packet corpus & run 3-way parity + benchmark
gcc -O3 -mcpu=native -Wall -Wextra bench/shield_ref.c -o bin/shield-ref
cp bin/shield-ref bin/shield-ref-stripped && strip bin/shield-ref-stripped
python3 scripts/gen_corpus.py corpus_200k.bin
python3 scripts/run_bench.py corpus_200k.bin docs/evidence/results.json

# 4. Stream-filter packets through the 36.05 KiB production static ELF
taskset -c 15 ./bin/omega-shield --inspect < corpus_200k.bin
```

## Honest Caveats

See [docs/evidence/RECEIPT.md](docs/evidence/RECEIPT.md#honest-caveats--limits) for the complete list, including: single-core CPU-15 pinning, userspace framed corpus vs kernel XDP/DPDK NIC ingress, unmodified scalar `seed/ng/sha256.om` (vs C inlining and Python/OpenSSL ARMv8 SHA2 hardware instructions), `monons` syscall overhead in single-packet `p50`/`p99` histograms, and fixed 256-state DFA / 32,768-slot in-RAM forensic slab bounds.
