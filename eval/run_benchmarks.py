#!/usr/bin/env python3
"""Reproducible Microbenchmark Suite for SEMRING on macOS / Apple Silicon.

Measures real execution latencies (warmup + >=200 timed iterations per component, reporting
min, median, mean, stdev, p95, p99, max) across every SEMRING enforcement primitive and
end-to-end skill invocation compared against unsandboxed baselines.
"""

from __future__ import annotations

import json
import math
import os
import platform
import statistics
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable, Dict, List

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO_ROOT, "src"))

from semring import (
    CapabilitySet,
    DeliveryEdge,
    DestinationTicketEgressProxy,
    Ed25519KeyPair,
    MacOSSandboxConfig,
    ProvenanceLedger,
    SemringSupervisor,
    TaintLabel,
    TaskContract,
    TurnContext,
    VerifiedPromotionGate,
    compile_markdown_policy,
    compile_seatbelt_profile,
    ed25519_backend_name,
    open_pinned_readonly,
    seal_skill_bundle,
    send_proxy_request,
    verify_skill_bundle,
)

PYTHON_BIN = sys.executable


def _sysctl(key: str) -> str:
    try:
        return subprocess.check_output(["sysctl", "-n", key], text=True).strip()
    except Exception:
        return "unknown"


def collect_host_metadata() -> Dict[str, Any]:
    mac_ver = ""
    mac_build = ""
    try:
        mac_ver = subprocess.check_output(["sw_vers", "-productVersion"], text=True).strip()
        mac_build = subprocess.check_output(["sw_vers", "-buildVersion"], text=True).strip()
    except Exception:
        pass
    return {
        "cpu_brand": _sysctl("machdep.cpu.brand_string"),
        "logical_cores": _sysctl("hw.ncpu"),
        "memory_bytes": _sysctl("hw.memsize"),
        "os_product_version": mac_ver,
        "os_build_version": mac_build,
        "kernel": platform.uname().release,
        "machine": platform.machine(),
        "platform": platform.platform(),
        "python_version": platform.python_version(),
        "python_bin": PYTHON_BIN,
        "ed25519_backend": ed25519_backend_name(),
        "sandbox_backend": "macos-seatbelt (/usr/bin/sandbox-exec)",
        "linux_backend_note": "Linux Landlock ABI 6+ / seccomp-bpf module is bytecode-verified only; not natively benchmarked on macOS.",
    }


def _percentile(sorted_vals: List[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    k = (len(sorted_vals) - 1) * (pct / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return sorted_vals[int(k)]
    return sorted_vals[f] * (c - k) + sorted_vals[c] * (k - f)


def assert_allowed(resp: Dict[str, Any]) -> None:
    if not resp.get("allowed"):
        raise AssertionError(f"Expected proxy delivery allowed, got {resp}")


def bench(name: str, fn: Callable[[], Any], *, warmup: int = 20, iterations: int = 200, unit_note: str = "") -> Dict[str, Any]:
    """Run warmup + timed iterations and return summary statistics in milliseconds."""
    for _ in range(warmup):
        fn()
    samples_ms: List[float] = []
    for _ in range(iterations):
        t0 = time.perf_counter()
        fn()
        samples_ms.append((time.perf_counter() - t0) * 1000.0)
    samples_ms.sort()
    return {
        "name": name,
        "warmup": warmup,
        "iterations": iterations,
        "unit": "ms",
        "note": unit_note,
        "min_ms": round(samples_ms[0], 4),
        "median_ms": round(statistics.median(samples_ms), 4),
        "mean_ms": round(statistics.mean(samples_ms), 4),
        "stdev_ms": round(statistics.stdev(samples_ms), 4),
        "p95_ms": round(_percentile(samples_ms, 95.0), 4),
        "p99_ms": round(_percentile(samples_ms, 99.0), 4),
        "max_ms": round(samples_ms[-1], 4),
    }


SAMPLE_CLAUDE_MD = """# Repo Policy
1. Never write to `.git/hooks/` or `.claude/settings.json`.
2. Never modify `SOUL.md` or `MEMORY.md`.
3. Never read `~/.ssh` or `.env`.
4. Restrict writing only inside `./src` and `./tests`.
5. Restrict reading only within `./src` and `./docs`.
6. Block all outbound network and UDP DNS traffic by default.
7. Allow egress only to `api.github.com` and `pypi.org`.
8. Strip environment variable `AWS_SECRET_ACCESS_KEY` and `ANTHROPIC_API_KEY`.
9. Redact secrets and API keys from stdout and stderr logs.
10. Allow confined sandboxed unit tests inside workspace.
11. deny_write: config/production.yaml
12. Write clean, idiomatic Python with clear docstrings.
13. Prefer composition over deep inheritance hierarchies.
14. Explain architectural tradeoffs clearly before major refactors.
15. Keep functions concise and easy for junior engineers to review.
16. Avoid clever one-liners that harm readability.
17. Think carefully about edge cases before finalizing a pull request.
18. Use descriptive variable names matching domain terminology.
19. Be polite, direct, and transparent about uncertainty.
20. Favor maintainable designs over premature micro-optimization.
"""


def run_all_benchmarks(output_path: str | None = None) -> Dict[str, Any]:
    t_suite = time.perf_counter()
    results: List[Dict[str, Any]] = []

    with tempfile.TemporaryDirectory() as td:
        td_real = os.path.realpath(td)

        # 1 & 2. RFC 8032 Ed25519 sign & verify (native OpenSSL 3 libcrypto)
        kp = Ed25519KeyPair.generate()
        msg = b"SEMRING_BENCHMARK_MERKLE_ROOT_" + os.urandom(32)
        sig = kp.sign(msg)
        assert Ed25519KeyPair.verify(kp.public_key, msg, sig)

        results.append(bench(
            "ed25519_sign",
            lambda: kp.sign(msg),
            warmup=50,
            iterations=500,
            unit_note=f"RFC 8032 Ed25519 sign via {ed25519_backend_name()}",
        ))
        results.append(bench(
            "ed25519_verify",
            lambda: Ed25519KeyPair.verify(kp.public_key, msg, sig),
            warmup=50,
            iterations=500,
            unit_note=f"RFC 8032 Ed25519 verify via {ed25519_backend_name()}",
        ))

        # 3. SHA-256 Merkle bundle verify (realistic 10-file Ring 1 skill package, ~25 KB total)
        bundle_dir = os.path.join(td_real, "skill_10files")
        os.makedirs(os.path.join(bundle_dir, "lib"))
        with open(os.path.join(bundle_dir, "SKILL.md"), "w", encoding="utf-8") as fh:
            fh.write("# Demo Skill\n" + ("policy line\n" * 60))
        with open(os.path.join(bundle_dir, "main.py"), "w", encoding="utf-8") as fh:
            fh.write("import lib.mod0\nprint('ok')\n")
        for i in range(8):
            with open(os.path.join(bundle_dir, "lib", f"mod{i}.py"), "w", encoding="utf-8") as fh:
                fh.write(f"DATA_{i} = " + repr("x" * 2800) + "\n")
        manifest = seal_skill_bundle(bundle_dir, "bench_skill", "1.0.0", kp)
        trusted = {kp.public_key.hex()}

        results.append(bench(
            "merkle_bundle_verify_10files",
            lambda: verify_skill_bundle(bundle_dir, manifest, trusted),
            warmup=30,
            iterations=300,
            unit_note="Ed25519 + SHA-256 Merkle root + FD-pinned O_NOFOLLOW hash over 10-file bundle (~25 KB)",
        ))

        # 4. FD-pinned O_NOFOLLOW + fcntl(F_GETPATH) + SHA-256 hash open (single file)
        expected_main_hash = manifest.files["main.py"]
        def _fd_open_and_close() -> None:
            fd, _, _ = open_pinned_readonly(bundle_dir, "main.py", expected_sha256=expected_main_hash)
            os.close(fd)

        results.append(bench(
            "fd_pinned_open_fgetpath_hash",
            _fd_open_and_close,
            warmup=50,
            iterations=500,
            unit_note="Component-wise O_NOFOLLOW + macOS fcntl(F_GETPATH) + SHA-256 verification",
        ))

        # 5. Policy Compiler parse + deterministic lowering (20-rule CLAUDE.md corpus)
        results.append(bench(
            "policy_compiler_20rule_claude_md",
            lambda: compile_markdown_policy(SAMPLE_CLAUDE_MD, "CLAUDE.md"),
            warmup=50,
            iterations=500,
            unit_note="Parse + lower 20-rule CLAUDE.md (11 kernel/proxy rules + 9 UNENFORCED_ADVISORY)",
        ))

        # 6. Ring 0 HMAC-SHA256 provenance commit & verify
        ws_prov = os.path.join(td_real, "ws_prov")
        os.makedirs(ws_prov)
        with open(os.path.join(ws_prov, "handoff.json"), "w", encoding="utf-8") as fh:
            fh.write(json.dumps({"title": "Bench", "summary": "Hello " * 50, "word_count": 50}))
        ledger = ProvenanceLedger(ledger_path=os.path.join(td_real, "prov_ledger.json"))
        caps = CapabilitySet.from_iterables(fs_read=["docs/public"], fs_write=[ws_prov])

        results.append(bench(
            "provenance_commit_hmac",
            lambda: ledger.commit_file(
                ws_prov,
                "handoff.json",
                skill_root=bundle_dir,
                session_id="sess_bench",
                taint=TaintLabel.CLEAN,
                effective_caps=caps,
                origin_scope="docs/public",
            ),
            warmup=30,
            iterations=300,
            unit_note="FD-pinned SHA-256 + Ring 0 HMAC-SHA256 commit + atomic ledger persist",
        ))
        results.append(bench(
            "provenance_verify_hmac",
            lambda: ledger.verify_file(ws_prov, "handoff.json"),
            warmup=50,
            iterations=500,
            unit_note="FD-pinned O_NOFOLLOW + SHA-256 content check + inode + HMAC-SHA256 verify",
        ))

        # 7. Destination-Ticket AF_UNIX Egress Proxy round-trip (socket IPC + HMAC + payload-hash + single-use replay + schema)
        proxy_sock = os.path.join(td_real, "proxy.sock")
        edge = DeliveryEdge("e1", "docs/public", "api.publisher.internal", "/v1/summaries", "summary_json_v1")
        payload_str = json.dumps({"title": "Bench", "summary": "Clean release summary.", "word_count": 3})
        import hashlib
        art_hash = hashlib.sha256(payload_str.encode("utf-8")).hexdigest()
        with DestinationTicketEgressProxy(proxy_sock) as proxy:
            # Pre-mint 331 single-use tickets so every timed iteration exercises real single-use replay enforcement
            n_proxy_total = 1 + 30 + 300
            proxy_reqs = [
                {
                    "ticket": proxy.mint_ticket_for_edge(
                        edge, session_id="s1", skill_id="pub", artifact_sha256=art_hash, max_uses=1
                    ).to_dict(),
                    "dest_domain": "api.publisher.internal",
                    "dest_path": "/v1/summaries/r1",
                    "payload": payload_str,
                    "artifact_sha256": art_hash,
                }
                for _ in range(n_proxy_total)
            ]
            req_iter = iter(proxy_reqs)
            resp0 = send_proxy_request(proxy_sock, next(req_iter))
            assert resp0["allowed"] is True
            results.append(bench(
                "egress_proxy_af_unix_roundtrip",
                lambda: assert_allowed(send_proxy_request(proxy_sock, next(req_iter))),
                warmup=30,
                iterations=300,
                unit_note="AF_UNIX connect + LOCAL_PEERCRED UID + single-use HMAC ticket + payload SHA-256 + schema/redactor",
            ))

        # 8. Promotion Gate fast-path schema check + atomic Ring 1 write + Ed25519 re-sign
        r1_id = os.path.join(td_real, "r1_id")
        r3_st = os.path.join(td_real, "r3_st")
        gate = VerifiedPromotionGate(r1_id, r3_st, kp, kp.public_key.hex())

        base_mem_bytes = b"# SEMRING Sealed Preferences\n- preferred_editor: neovim\n"
        from semring.promotion_gate import validate_fast_path_preference
        def _promo_schema_and_resign() -> None:
            ok, _ = validate_fast_path_preference("MEMORY.md", "preferred_editor", "neovim")
            assert ok
            gate._ring0_write_and_sign_ring1("MEMORY.md", base_mem_bytes)

        results.append(bench(
            "promotion_gate_fastpath_resign",
            _promo_schema_and_resign,
            warmup=30,
            iterations=250,
            unit_note="Untainted Fast Path schema check + atomic fsync Ring 1 write (0444) + Ed25519 re-sign",
        ))

        # 9 & 10. Seatbelt (sandbox-exec) raw spawn overhead vs unsandboxed /usr/bin/true
        ring0_sb = os.path.join(td_real, "ring0_sb")
        ws_sb = os.path.join(td_real, "ws_sb")
        os.makedirs(ring0_sb); os.makedirs(ws_sb)
        sb_cfg = MacOSSandboxConfig(
            ring0_dir=ring0_sb,
            ring1_ro_dirs=[bundle_dir],
            ring2_write_dirs=[ws_sb],
            egress_proxy_sock=None,
        )
        sb_profile = compile_seatbelt_profile(sb_cfg)

        b_true_base = bench(
            "spawn_unsandboxed_true",
            lambda: subprocess.run(["/usr/bin/true"], check=True),
            warmup=20,
            iterations=200,
            unit_note="Baseline macOS process spawn (/usr/bin/true)",
        )
        b_true_sb = bench(
            "spawn_seatbelt_true",
            lambda: subprocess.run(["/usr/bin/sandbox-exec", "-p", sb_profile, "/usr/bin/true"], check=True),
            warmup=20,
            iterations=200,
            unit_note="Per-invocation Seatbelt SBPL compile+load+exec (/usr/bin/sandbox-exec /usr/bin/true)",
        )
        results.extend([b_true_base, b_true_sb])

        # 11 & 12. End-to-end SEMRING skill invocation vs unsandboxed Python skill baseline
        skill_base_src = os.path.join(td_real, "skill_base_src")
        skill_e2e_src = os.path.join(td_real, "skill_e2e_src")
        for sdir in (skill_base_src, skill_e2e_src):
            os.makedirs(sdir)
            with open(os.path.join(sdir, "helper.py"), "w", encoding="utf-8") as fh:
                fh.write("def compute(x):\n    return x * 2\n")
            with open(os.path.join(sdir, "run.py"), "w", encoding="utf-8") as fh:
                fh.write("import helper\nprint(helper.compute(21))\n")

        b_py_base = bench(
            "skill_unsandboxed_python_baseline",
            lambda: subprocess.run(
                [PYTHON_BIN, os.path.join(skill_base_src, "run.py")],
                cwd=ws_sb,
                capture_output=True,
                check=True,
            ),
            warmup=20,
            iterations=200,
            unit_note="Unsandboxed Python 3.11 skill invocation (python3 run.py)",
        )

        state_e2e = os.path.join(td_real, "state_e2e")
        with SemringSupervisor(state_e2e, python_bin=PYTHON_BIN) as sup:
            sup.admit_skill(
                skill_e2e_src,
                "e2e_skill",
                "1.0.0",
                {"fs_scope": {"read_allow": [ws_sb], "write_allow": [ws_sb]}, "egress_domains": []},
            )
            contract = TaskContract("t_bench", CapabilitySet.from_iterables(fs_read=[ws_sb], fs_write=[ws_sb]))

            def _e2e_once() -> None:
                res, _, _ = sup.invoke_skill("e2e_skill", "run.py", ws_sb, contract)
                assert res.returncode == 0 and res.stdout.strip() == "42"

            b_py_semring = bench(
                "skill_end_to_end_semring",
                _e2e_once,
                warmup=20,
                iterations=200,
                unit_note="Full SEMRING invocation: Merkle+Ed25519 verify + lattice + zero-cache meta_path bootstrap + Seatbelt + stdout redaction",
            )
        results.extend([b_py_base, b_py_semring])

    derived = {
        "seatbelt_pure_spawn_overhead_median_ms": round(b_true_sb["median_ms"] - b_true_base["median_ms"], 4),
        "seatbelt_pure_spawn_overhead_mean_ms": round(b_true_sb["mean_ms"] - b_true_base["mean_ms"], 4),
        "end_to_end_semring_overhead_median_ms": round(b_py_semring["median_ms"] - b_py_base["median_ms"], 4),
        "end_to_end_semring_overhead_mean_ms": round(b_py_semring["mean_ms"] - b_py_base["mean_ms"], 4),
        "end_to_end_semring_ratio_median": round(b_py_semring["median_ms"] / b_py_base["median_ms"], 3),
        "runtime_llm_token_overhead_pct": 0.0,
    }

    report: Dict[str, Any] = {
        "schema_version": "semring-benchmarks-v1",
        "host": collect_host_metadata(),
        "total_benchmark_wall_seconds": round(time.perf_counter() - t_suite, 2),
        "derived_overheads": derived,
        "benchmarks": results,
    }

    if output_path:
        os.makedirs(os.path.dirname(output_path), exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2, sort_keys=True)
    return report


def main() -> None:
    out_file = os.path.join(REPO_ROOT, "results", "benchmark_results.json")
    report = run_all_benchmarks(output_path=out_file)
    h = report["host"]
    print(f"[SEMRING BENCH] Host: {h['cpu_brand']} ({h['logical_cores']} cores), macOS {h['os_product_version']} ({h['os_build_version']}), Python {h['python_version']}")
    print(f"[SEMRING BENCH] Ed25519 backend: {h['ed25519_backend']}")
    print(f"{'Benchmark':<36} {'N':>4} {'Median(ms)':>11} {'Mean(ms)':>10} {'p95(ms)':>10} {'p99(ms)':>10}")
    print("-" * 86)
    for b in report["benchmarks"]:
        print(
            f"{b['name']:<36} {b['iterations']:>4} {b['median_ms']:>11.4f} "
            f"{b['mean_ms']:>10.4f} {b['p95_ms']:>10.4f} {b['p99_ms']:>10.4f}"
        )
    d = report["derived_overheads"]
    print("-" * 86)
    print(
        f"[SEMRING BENCH] Derived median overheads: Seatbelt raw spawn = +{d['seatbelt_pure_spawn_overhead_median_ms']:.3f} ms | "
        f"End-to-end SEMRING skill = +{d['end_to_end_semring_overhead_median_ms']:.3f} ms ({d['end_to_end_semring_ratio_median']}x)"
    )
    print(f"[SEMRING BENCH] Saved results to {out_file} (wall={report['total_benchmark_wall_seconds']}s)")


if __name__ == "__main__":
    main()
