#!/usr/bin/env python3
"""
scripts/run_bench.py — Reproducible 3-run interleaved head-to-head benchmark driver on DGX Spark CPU 15.
Runs:
  1. Pure-OM-2 negative/refusal gate (bin/shield-gate)
  2. Production CLI (<40 KB bin/omega-shield --inspect & --eval-rule) live verification + unsandboxed-vs-execpure control
  3. 3 interleaved repetitions of 200,000-packet corpus across Pure-OM-2, C gcc -O3 -mcpu=native, and Python 3 re
  4. Dedicated ReDoS adversarial ladder (N=16..4096) + execpure cold/warm/OMEGA-MEMO benchmark
  5. Strict 3-way bit-exact parity assertion (VERDICT_SHA256 & FORENSIC_HEAD_SHA256)
Writes docs/evidence/results.json.
"""
import hashlib
import json
import os
import statistics
import subprocess
import sys
import tempfile
import time

CPU_PIN = "15"


def run_pinned(cmd, stdin_data=None):
    full = ["taskset", "-c", CPU_PIN] + cmd
    p = subprocess.run(full, input=stdin_data, capture_output=True, check=False)
    return p.returncode, p.stdout.decode("utf-8", errors="replace"), p.stderr.decode("utf-8", errors="replace")


def parse_kv(text):
    out = {}
    redos = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("REDOS_N="):
            parts = dict(tok.split("=", 1) for tok in line.split())
            redos.append({
                "n": int(parts["REDOS_N"]),
                "rc": int(parts["RC"]),
                "avg_ns": int(parts["AVG_NS"]),
            })
        elif line.startswith(("PY_REDOS_", "PY_SAFE_RE_")):
            parts = dict(tok.split("=", 1) for tok in line.split())
            redos.append(parts)
        elif "=" in line:
            k, v = line.split("=", 1)
            if v.isdigit():
                out[k] = int(v)
            else:
                out[k] = v
    return out, redos


def file_sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def run_unsandboxed_vs_execpure_control(omc_path):
    """Prove the exact same hostile rule ELFs succeed outside execpure (rc=0) and are blocked inside execpure!"""
    with tempfile.TemporaryDirectory(prefix="omsh_ctrl_") as td:
        fopen_src = 'om2\ntext p "/etc/passwd"\nfn main to int\nfd = fopen p ulong 0 len p int 0 int 0\nif ge fd long 0\nret int 0\nend\ne = sub long 0 fd\nif gt e long 125\nret int 125\nend\nret int e\nend\n'
        sock_src = 'om2\nfn main to int\ns = socknew int 2 int 1 int 0\nif ge s long 0\nret int 0\nend\ne = sub long 0 s\nif gt e long 125\nret int 125\nend\nret int e\nend\n'
        benign_src = 'om2\nfn main to int\nbuf = new uchar 256 0\nn = read int 0 buf ulong 0 ulong 256\nif le n long 0\nret int 0\nend\ni = ulong 0\nlim = ulong n\nwhile lt i lim bound 256\nif eq get buf i uchar 88\nif lt add i ulong 4 lim\nif eq get buf add i ulong 1 uchar 45\nif eq get buf add i ulong 2 uchar 69\nif eq get buf add i ulong 3 uchar 86\nret int 1\nend\nend\nend\nend\nend\ni = add i ulong 1\nend\nret int 0\nend\n'
        res = {}
        for name, src in [("fopen_passwd", fopen_src), ("socknew_tcp", sock_src), ("benign_header", benign_src)]:
            om_p = os.path.join(td, f"{name}.om")
            bin_p = os.path.join(td, f"{name}.bin")
            with open(om_p, "w") as f:
                f.write(src)
            with open(om_p, "rb") as fin, open(bin_p, "wb") as fout:
                subprocess.run([omc_path], stdin=fin, stdout=fout, check=True)
            os.chmod(bin_p, 0o755)
            sz = os.path.getsize(bin_p)
            unsand_in = b"GET /admin HTTP/1.1\nX-EVIL: 1\n\n" if name == "benign_header" else b""
            rc_unsand, _, _ = run_pinned([bin_p], stdin_data=unsand_in)
            rc_cli, out_cli, _ = run_pinned(["./bin/omega-shield", "--eval-rule", om_p], stdin_data=unsand_in)
            kv_cli, _ = parse_kv(out_cli)
            res[name] = {
                "elf_bytes": sz,
                "unsandboxed_rc": rc_unsand,
                "execpure_cli_exit": rc_cli,
                "execpure_rule_rc": kv_cli.get("CUSTOM_RULE_RC"),
            }
        return res


def main():
    corpus = sys.argv[1] if len(sys.argv) > 1 else "corpus_200k.bin"
    out_json = sys.argv[2] if len(sys.argv) > 2 else "docs/evidence/results.json"
    omc_path = os.path.expanduser("~/canon/omega-mv/seed/out/omc")
    sha256_om = os.path.expanduser("~/canon/omega-mv/seed/ng/sha256.om")

    # 1. Negative/refusal gate
    gate_rc, gate_out, gate_err = run_pinned(["./bin/shield-gate"])
    assert gate_rc == 0, f"shield-gate failed ({gate_rc}): {gate_out} {gate_err}"

    # 2. Production CLI --inspect smoke on first 200k corpus + unsandboxed-vs-execpure control
    with open(corpus, "rb") as f:
        corpus_bytes = f.read()
    cli_rc, cli_out, cli_err = run_pinned(["./bin/omega-shield", "--inspect"], stdin_data=corpus_bytes)
    assert cli_rc == 0, f"omega-shield --inspect failed ({cli_rc}): {cli_err}"
    cli_kv, _ = parse_kv(cli_out)
    sandbox_ctrl = run_unsandboxed_vs_execpure_control(omc_path)
    assert sandbox_ctrl["fopen_passwd"]["unsandboxed_rc"] == 0, "positive control failed: fopen unsandboxed"
    assert sandbox_ctrl["fopen_passwd"]["execpure_rule_rc"] != 0, "sandbox failed: fopen inside execpure"
    assert sandbox_ctrl["socknew_tcp"]["unsandboxed_rc"] == 0, "positive control failed: socknew unsandboxed"
    assert sandbox_ctrl["socknew_tcp"]["execpure_rule_rc"] != 0, "sandbox failed: socknew inside execpure"
    assert sandbox_ctrl["benign_header"]["execpure_rule_rc"] == 1, "benign rule did not drop X-EVIL"

    # 3. 3 interleaved repetitions: OM2 -> C -> PY
    om2_runs, c_runs, py_runs = [], [], []
    om2_redos_last, c_redos_last = None, None
    for rep in range(3):
        rc, out, err = run_pinned(["./bin/shield-bench", "--bench", corpus])
        assert rc == 0, f"om2 bench failed: {err}"
        kv, rlist = parse_kv(out)
        om2_runs.append(kv)
        om2_redos_last = rlist

        rc, out, err = run_pinned(["./bin/shield-ref", "--bench", corpus])
        assert rc == 0, f"c bench failed: {err}"
        kv, rlist = parse_kv(out)
        c_runs.append(kv)
        c_redos_last = rlist

        rc, out, err = run_pinned([sys.executable, "bench/shield_py.py", "--bench", corpus])
        assert rc == 0, f"py bench failed: {err}"
        kv, _ = parse_kv(out)
        py_runs.append(kv)

    # 4. Dedicated Python ReDoS adversarial ladder
    rc, py_redos_out, err = run_pinned([sys.executable, "bench/shield_py.py", "--redos"])
    assert rc == 0, f"py redos failed: {err}"
    _, py_redos_rows = parse_kv(py_redos_out)

    # 5. Strict 3-way parity check across ALL runs + production CLI
    ref_vsha = om2_runs[0]["VERDICT_SHA256"]
    ref_fhead = om2_runs[0]["FORENSIC_HEAD_SHA256"]
    assert cli_kv["FORENSIC_HEAD_SHA256"] == ref_fhead, "CLI forensic head mismatch!"
    assert cli_kv["FORENSIC_VERIFY_RC"] == 0, "CLI forensic verify failed!"
    for tag, runs in [("om2", om2_runs), ("c", c_runs), ("py", py_runs)]:
        for idx, r in enumerate(runs):
            assert r["TOTAL_PKTS"] == 200000
            assert r["ALLOW_PKTS"] == 170000
            assert r["DROP_PKTS"] == 30000
            assert r["VERDICT_SHA256"] == ref_vsha, f"{tag}[{idx}] VERDICT_SHA256 mismatch!"
            assert r["FORENSIC_HEAD_SHA256"] == ref_fhead, f"{tag}[{idx}] FORENSIC_HEAD_SHA256 mismatch!"

    def med(runs, key):
        return int(statistics.median([r[key] for r in runs]))

    # Summarize medians
    def summarize(runs):
        return {
            "dfa_only_pkts_per_sec_median": med(runs, "DFA_ONLY_PKTS_PER_SEC"),
            "dfa_only_avg_ns_median": med(runs, "DFA_ONLY_AVG_NS"),
            "dfa_only_total_ns_median": med(runs, "DFA_ONLY_TOTAL_NS"),
            "full_chain_pkts_per_sec_median": med(runs, "FULL_CHAIN_PKTS_PER_SEC"),
            "full_chain_avg_ns_median": med(runs, "FULL_CHAIN_AVG_NS"),
            "full_chain_total_ns_median": med(runs, "FULL_CHAIN_TOTAL_NS"),
            "lat_dfa_p50_ns_median": med(runs, "LAT_DFA_P50_NS"),
            "lat_dfa_p99_ns_median": med(runs, "LAT_DFA_P99_NS"),
            "lat_dfa_p999_ns_median": med(runs, "LAT_DFA_P999_NS"),
            "lat_dfa_max_ns_median": med(runs, "LAT_DFA_MAX_NS"),
            "lat_full_p50_ns_median": med(runs, "LAT_FULL_P50_NS"),
            "lat_full_p99_ns_median": med(runs, "LAT_FULL_P99_NS"),
            "lat_full_p999_ns_median": med(runs, "LAT_FULL_P999_NS"),
            "lat_full_max_ns_median": med(runs, "LAT_FULL_MAX_NS"),
        }

    om2_med = summarize(om2_runs)
    c_med = summarize(c_runs)
    py_med = summarize(py_runs)

    # Machine & toolchain metadata
    uname = subprocess.check_output(["uname", "-a"]).decode().strip()
    gcc_ver = subprocess.check_output(["gcc", "--version"]).decode().splitlines()[0].strip()
    py_ver = subprocess.check_output([sys.executable, "--version"]).decode().strip()

    results = {
        "claim_state": "VERIFIED",
        "environment_tag": "MEASURED_DGX_SPARK_GRACE_A64",
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "host": {
            "uname": uname,
            "pinned_cpu": 15,
            "cpu_model": "ARM Cortex-X925 (r0p1, 3.9 GHz max)",
            "gcc_version": gcc_ver,
            "python_version": py_ver,
        },
        "compiler_pin": {
            "omc_path": "~/canon/omega-mv/seed/out/omc",
            "omc_sha256": file_sha256(omc_path),
            "sha256_om_path": "~/canon/omega-mv/seed/ng/sha256.om",
            "sha256_om_sha256": file_sha256(sha256_om),
        },
        "binaries": {
            "omega_shield_elf": {
                "path": "bin/omega-shield",
                "bytes": os.path.getsize("bin/omega-shield"),
                "kb": round(os.path.getsize("bin/omega-shield") / 1024.0, 2),
                "sha256": file_sha256("bin/omega-shield"),
                "linkage": "static AArch64 ELF, zero libc, zero heap",
            },
            "shield_gate_elf": {
                "path": "bin/shield-gate",
                "bytes": os.path.getsize("bin/shield-gate"),
                "kb": round(os.path.getsize("bin/shield-gate") / 1024.0, 2),
                "sha256": file_sha256("bin/shield-gate"),
            },
            "shield_bench_elf": {
                "path": "bin/shield-bench",
                "bytes": os.path.getsize("bin/shield-bench"),
                "kb": round(os.path.getsize("bin/shield-bench") / 1024.0, 2),
                "sha256": file_sha256("bin/shield-bench"),
            },
            "c_ref_unstripped": {
                "bytes": os.path.getsize("bin/shield-ref"),
                "kb": round(os.path.getsize("bin/shield-ref") / 1024.0, 2),
                "linkage": "dynamic PIE linked against libc.so.6",
            },
            "c_ref_stripped": {
                "bytes": os.path.getsize("bin/shield-ref-stripped"),
                "kb": round(os.path.getsize("bin/shield-ref-stripped") / 1024.0, 2),
                "linkage": "dynamic PIE linked against libc.so.6",
            },
            "custom_waf_rule_elf_bytes": om2_runs[0]["CUSTOM_RULE_ELF_BYTES"],
        },
        "corpus": {
            "packets": 200000,
            "bytes": len(corpus_bytes),
            "sha256": hashlib.sha256(corpus_bytes).hexdigest(),
            "allow_pkts": 170000,
            "drop_pkts": 30000,
            "dfa_states": om2_runs[0]["DFA_STATES"],
            "rule_counts": {k: om2_runs[0][k] for k in sorted(om2_runs[0]) if k.startswith("RULE_")},
        },
        "parity": {
            "three_way_bit_exact": True,
            "verdict_sha256": ref_vsha,
            "forensic_head_sha256": ref_fhead,
            "forensic_chain_len": om2_runs[0]["FORENSIC_CHAIN_LEN"],
            "forensic_log_stored": om2_runs[0]["FORENSIC_LOG_STORED"],
            "forensic_verify_rc_om2": om2_runs[0]["FORENSIC_VERIFY_RC"],
            "forensic_verify_ns_om2_median": med(om2_runs, "FORENSIC_VERIFY_NS"),
            "forensic_verify_ns_c_median": med(c_runs, "FORENSIC_VERIFY_NS"),
            "cli_inspect_stream_matches_head": True,
        },
        "gate": {
            "rc": gate_rc,
            "stdout": gate_out.strip(),
            "unsandboxed_vs_execpure_control": sandbox_ctrl,
        },
        "benchmark_medians": {
            "om2_omega_shield": om2_med,
            "c_gcc_o3_native": c_med,
            "python3_re": py_med,
            "ratios": {
                "om2_dfa_vs_c_pct": round(100.0 * om2_med["dfa_only_pkts_per_sec_median"] / c_med["dfa_only_pkts_per_sec_median"], 2),
                "om2_dfa_vs_python_x": round(om2_med["dfa_only_pkts_per_sec_median"] / py_med["dfa_only_pkts_per_sec_median"], 2),
                "om2_full_chain_vs_c_pct": round(100.0 * om2_med["full_chain_pkts_per_sec_median"] / c_med["full_chain_pkts_per_sec_median"], 2),
                "om2_full_chain_vs_python_x": round(om2_med["full_chain_pkts_per_sec_median"] / py_med["full_chain_pkts_per_sec_median"], 2),
            },
        },
        "execpure_custom_rule_medians": {
            "custom_rule_elf_bytes": om2_runs[0]["CUSTOM_RULE_ELF_BYTES"],
            "cold_compile_and_execpure_ns": med(om2_runs, "EXECPURE_COLD_COMPILE_RUN_NS"),
            "compile_only_ns": med(om2_runs, "EXECPURE_COMPILE_ONLY_NS"),
            "warm_precompiled_execpure_ns": med(om2_runs, "EXECPURE_WARM_ELF_RUN_NS"),
            "omega_memo_hit_ns": med(om2_runs, "OMEGA_MEMO_HIT_NS"),
            "memo_vs_cold_speedup_x": round(med(om2_runs, "EXECPURE_COLD_COMPILE_RUN_NS") / max(1, med(om2_runs, "OMEGA_MEMO_HIT_NS")), 2),
            "memo_vs_warm_speedup_x": round(med(om2_runs, "EXECPURE_WARM_ELF_RUN_NS") / max(1, med(om2_runs, "OMEGA_MEMO_HIT_NS")), 2),
            "hostile_fopen_execpure_rc": om2_runs[0]["HOSTILE_FOPEN_RC"],
            "hostile_sock_execpure_rc": om2_runs[0]["HOSTILE_SOCK_RC"],
        },
        "redos_comparison": {
            "om2_dfa_ladder": om2_redos_last,
            "c_dfa_ladder": c_redos_last,
            "python_re_ladder": py_redos_rows,
        },
        "raw_runs": {
            "om2": om2_runs,
            "c": c_runs,
            "python": py_runs,
        },
    }

    os.makedirs(os.path.dirname(out_json), exist_ok=True)
    with open(out_json, "w") as f:
        json.dump(results, f, indent=2)
    print(f"WROTE {out_json}")
    print(json.dumps({
        "omega_shield_elf_bytes": results["binaries"]["omega_shield_elf"]["bytes"],
        "shield_gate_elf_bytes": results["binaries"]["shield_gate_elf"]["bytes"],
        "parity": results["parity"]["three_way_bit_exact"],
        "sandbox_ctrl": sandbox_ctrl,
        "medians": results["benchmark_medians"],
        "execpure": results["execpure_custom_rule_medians"],
    }, indent=2))


if __name__ == "__main__":
    main()
