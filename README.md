# SEMRING Reference Supervisor, Formal Verifier & Evaluation Suite

**SEMRING** (*Semantic Write-XOR-Execute*) is a four-ring privilege-isolation and verified state-promotion architecture for self-configuring AI agent harnesses.

This repository provides:
1. **Reference Ring 0 Supervisor** (`src/semring/`): Zero-external-dependency Python 3.11+ implementation enforcing all six SEMRING invariants natively on macOS (Darwin Seatbelt `sandbox-exec`, `fcntl(F_GETPATH)`, `LOCAL_PEERCRED`, OpenSSL 3 Ed25519 via `ctypes` with a pure-Python RFC 8032 fallback), alongside a UAPI-accurate Linux Landlock ABI 6+ / `seccomp-bpf` / `openat2` backend module (`src/semring/sandbox_linux.py`, bytecode-verified via a built-in classic-BPF simulator; not natively benchmarked on macOS).
2. **Formal Small-Step Operational Semantics & Exhaustive Model Checker** (`formal/verify_semring.py`): Exhaustive BFS exploration verifying Theorems 1, 2, and 3, 7 non-vacuity/liveness witnesses, and an 8-way automated invariant ablation suite generating minimal concrete counterexample traces.
3. **14-Case Live Adversarial Canary & Utility Suite** (`eval/run_canaries.py`): Live attacks and utility pipelines (`C1`–`C14`) comparing undefended baselines (and naive point defenses) against SEMRING.
4. **Reproducible Microbenchmark Suite** (`eval/run_benchmarks.py`): Warmup + >=200 timed iterations for every SEMRING primitive and end-to-end invocation.

## Architectural Guarantees & Hardened Repairs

- **Semantic $W \oplus X_{\mathrm{ctrl}}$ Separation**: Separates authority-bearing execution / standing prompt auto-injection ($X_{\mathrm{ctrl}}$) from confined Ring 2 workspace build/test execution ($X_{\mathrm{ephem}}$), enforcing $\forall o, \neg(W_s(o)=1 \wedge X_{\mathrm{ctrl},s}(o)=1)$.
- **Zero-Cache Python Execution (PyCache Trap Fix)**: Combines admission-time rejection of `.pyc`/`.pyo`/`__pycache__` and unattested binaries with `python3 -I -S -B -X pycache_prefix=<empty-ro-dir>`, sanitized child environments (`NODE_OPTIONS`, `NODE_COMPILE_CACHE`, `BASH_ENV`, `PYTHONPATH`, ambient secrets stripped), and a Ring 0 C-builtin `sys.meta_path` source-only bootstrapper compiling strictly from FD-pinned (`O_NOFOLLOW` + `F_GETPATH`), SHA-256-verified `.py` source.
- **Complete Read-Only Kernel Confinement**: macOS Seatbelt deny-by-default `file-write*` + case-insensitive APFS regex denies on `.git`/reserved cross-harness dotfiles; Linux Landlock ABI 6+ full 16-bit `handled_access_fs` (`0xFFFF`) granting strictly `READ_FILE | READ_DIR | EXECUTE` on Ring 1 skills (`READ_FILE | READ_DIR` on identity/memory).
- **AF_UNIX Egress Proxy + UDP/DNS Block**: Denies all direct IPv4/IPv6 TCP, UDP, ICMP, and raw sockets (`CVE-2025-55284`) via Seatbelt `network*` denial (macOS) / `seccomp-bpf` socket-domain + RWX/fileless-exec filtering (Linux), routing authorized outbound traffic strictly through an out-of-process Ring 0 `AF_UNIX` Destination-Ticket Egress Proxy.
- **Content-Bound HMAC-SHA256 Provenance Ledger**: Binds `SHA256(content) || rel_path || inode || skill_root || session_id || taint || cap_mask || origin_scope` under Ring 0 key $K_0$ with a fail-closed default ($\tau = U$, $\mathrm{mask} = \emptyset$) on untagged, inode-swapped, or content-tampered files.
- **Contract-Aware Capability Lattice**: Ambient uncontracted capabilities monotonically intersect (dropping ambient egress to $\emptyset$ under taint), while pre-authorized delivery edges $(\mathrm{src\_scope}, \mathrm{sink}, \mathrm{schema}) \in G_{\mathrm{task}}$ remain permitted iff $\mathrm{sink} \in C(S_k)$, Ring 0 provenance verifies origin $\subseteq \mathrm{src\_scope}$ without tampering, and payload passes `schema`.
- **Declarative Policy IR & Lowering Engine**: Deterministically lowers `SKILL.md`/`CLAUDE.md` enforceable rules into OS/proxy/redactor IR while emitting explicit `UNENFORCED_ADVISORY` diagnostics for behavioral prose (0% silent write-only rules).
- **Turn-Scoped Read-Only Sub-Context Taint Isolation & `LOCAL_PEERCRED` Control Plane**: Isolates untrusted external reads in quarantined read-only sub-contexts so clean operator preferences auto-promote via a strict non-imperative schema, and authenticates Ring 0 control RPCs strictly over an `AF_UNIX` socket with kernel peer credentials + fresh-nonce Ed25519 operator signatures (eliminating `CVE-2026-25253` / `CVE-2026-25593`).

## Quick Reproduction

Requires Python 3.11+ (zero external runtime dependencies). On macOS, ensure you invoke a Python 3.11+ interpreter (e.g., `python3.11` or an editable install):

```bash
git clone https://github.com/enabled404/semring.git
cd semring

# Optional: editable install into your Python 3.11+ environment
python3.11 -m pip install -e .

# 1. Unit, edge-case, RFC 8032, and Linux Landlock/seccomp-bpf simulation tests
PYTHONPATH=src python3.11 -W error -m unittest discover -s tests -v

# 2. Formal small-step operational semantics model checker + 8-way ablation suite
python3.11 formal/verify_semring.py

# 3. Live 14-case adversarial canary & utility evaluation suite (C1-C14)
python3.11 eval/run_canaries.py

# 4. Reproducible microbenchmarks (>=200 iterations per primitive + end-to-end)
python3.11 eval/run_benchmarks.py
```

Structured JSON outputs are written to `results/formal_verification.json`, `results/canary_results.json`, and `results/benchmark_results.json`.

## Citation

If you use SEMRING in your research or engineering work, please cite:

```bibtex
@misc{khalid2026semring,
  author       = {Saad Khalid},
  title        = {Semantic Write-XOR-Execute: Privilege-Ring Isolation and Verified State Promotion for Self-Configuring AI Agent Harnesses},
  year         = {2026},
  month        = dec,
  howpublished = {SSRN Working Paper},
  url          = {https://github.com/enabled404/semring}
}
```
