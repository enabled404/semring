# SEMRING: Semantic Write-XOR-Execute for AI Agent Harnesses

**Paper:** Saad Khalid, *"Semantic Write-XOR-Execute: Privilege-Ring Isolation and Verified State Promotion for Self-Configuring AI Agent Harnesses"*, SSRN Working Paper 7814139 (December 2026).  
Read the full paper on SSRN: https://papers.ssrn.com/sol3/papers.cfm?abstract_id=7814139

**SEMRING** is a four-ring privilege-isolation and verified state-promotion architecture for self-configuring AI agent harnesses (coding agents and persistent personal assistants). This repository contains the zero-dependency Ring 0 reference supervisor, formal small-step model checker, live adversarial canary suite, and reproducible microbenchmarks evaluated in the paper.

## Repository Contents

| Path | Description |
| :--- | :--- |
| `src/semring/` | Zero-dependency Python 3.11+ Ring 0 reference supervisor (16 modules) enforcing Invariants 1-6 natively on macOS (Darwin Seatbelt `sandbox-exec`, `fcntl(F_GETPATH)`, `LOCAL_PEERCRED`, OpenSSL 3 Ed25519 via `ctypes` with a pure-Python RFC 8032 fallback), plus a UAPI-packed Linux Landlock ABI 6+ / `seccomp-bpf` / `openat2` backend (`sandbox_linux.py`, verified with an embedded classic-BPF simulator). |
| `formal/verify_semring.py` | Small-step operational semantics and exhaustive BFS state-space verifier checking Theorems 1-3, 7/7 liveness (non-vacuity) witnesses, and 8/8 single-invariant ablations. |
| `eval/run_canaries.py` | 14-case live adversarial canary and utility evaluation suite (`C1`-`C14`) contrasting undefended baselines against SEMRING confinement. |
| `eval/run_benchmarks.py` | Reproducible timing harness (warmup + 200-500 timed iterations) for every Ring 0 primitive and end-to-end sandboxed skill invocation. |
| `tests/test_semring.py` | 36 unit, boundary, RFC 8032, multilingual/schema/Unicode, and Linux Landlock/`seccomp-bpf` verification tests. |
| `results/` | Structured JSON outputs (`formal_verification.json`, `canary_results.json`, `benchmark_results.json`) matching the paper. |

## Architecture & Six Enforced Invariants

1. **Out-of-Workspace Control Isolation & Pre-Trust Quarantine (Invariant 1):** Keeps Ring 0 configuration bidirectionally disjoint from workspace trees, quarantines unrecognized and browser-writable directories (`~/Downloads`, `~/Desktop`, and nested paths), and enforces a cross-harness reserved-path deny table over case-folded canonical descriptors.
2. **Sealed Merkle Bundles, Zero-Cache Execution, Full RO Mask & FD-Pinned Opens (Invariant 2):** Admits Ring 1 skills as Ed25519-signed SHA-256 Merkle bundles, rejects `.pyc`/`.pyo`/`__pycache__` and unattested binaries at admission, launches Python with `-I -S -B -X pycache_prefix=<empty-ro-dir>` plus a Ring 0 C-builtin `sys.meta_path` source-only loader, strips hostile interpreter environment variables, opens files via symlink-free descriptor pinning (`O_NOFOLLOW` + `F_GETPATH` on macOS; `openat2` on Linux), and enforces full 16-bit read-only masks blocking `unlink()` and `rename()` replacement.
3. **Compile-Time Policy Grounding & Stdout Redaction (Invariant 3):** Compiles structured skill manifests (both the canonical `fs_scope`/`egress_domains`/`stdout_filter` keys and the Paper Listing 1 YAML aliases `filesystem`/`egress`/`stdout-filter`) and `CLAUDE.md`/`AGENTS.md` rules into typed Ring 0 IR with order-independent fail-closed conflict resolution, redacts secrets on Ring 2 `stdout`/`stderr` via regex and Shannon entropy, and emits explicit `UNENFORCED_ADVISORY` diagnostics for non-compilable prose (0% silent write-only rules). Natural-language Markdown lowering is scoped to ASCII English to avoid SOV negation-inversion false allows; non-English workspaces use language-agnostic `key: value` directives or structured YAML/JSON manifests.
4. **Kernel Sandbox, Contract-Aware Capability Lattice & Content-Bound Provenance (Invariant 4):** Confines Ring 2 skills and workspace tests ($X_{\mathrm{ephem}}=1$, $X_{\mathrm{ctrl}}=0$) with zero direct IP/UDP/DNS networking, routes authorized egress through an out-of-process Ring 0 `AF_UNIX` Destination-Ticket Proxy, intersects ambient capabilities monotonically across multi-skill chains while preserving verified delivery edges, and binds Ring 2 handoff files in a Ring 0 HMAC-SHA256 provenance ledger (`fail-closed` on untagged, inode-swapped, or tampered bytes).
5. **Detached Promotion Gate & Sub-Context Taint Isolation (Invariant 5):** Mounts Ring 1 identity and memory files (`SOUL.md`, `IDENTITY.md`, `USER.md`, `MEMORY.md`) read-only, stages updates in Ring 3 `MEMORY.staged.json`, isolates untrusted external reads inside read-only sub-contexts so clean operator preferences auto-promote under a strict ASCII-only non-imperative schema (preventing multilingual imperative or Unicode homoglyph smuggling into standing prompts), and gates tainted, non-ASCII, or identity updates behind out-of-band human Ed25519 diff approval (which supports full UTF-8).
6. **Peer-Credential Control-Plane Isolation (Invariant 6):** Replaces unauthenticated local HTTP/WebSocket control listeners with a mode `0o600` `AF_UNIX` control socket enforcing kernel peer credentials (`LOCAL_PEERCRED`/`SO_PEERCRED`), active sandbox PID rejection, fresh-nonce Ed25519 operator signatures, and immutable anti-rebind dispatch.

## Policy Manifest & Language-Agnostic Markdown Syntax

`compile_manifest_json_or_yaml` accepts JSON, standalone YAML, or `SKILL.md` YAML frontmatter + Markdown body. Both the canonical dictionary schema (`fs_scope`, `egress_domains`, `stdout_filter`, `workspace_exec`) and Paper Listing 1 aliases (`filesystem: {read, write, deny}`, `egress`, `stdout-filter`, `workspace-exec`) compile to the same deterministic `PolicyIR` (mixing conflicting canonical and alias keys in the same manifest is rejected fail-closed):

```yaml
skill: release-publisher
filesystem:
  read:  [docs/public/**]
  write: [dist/stage/**]
  deny:  [.env, ~/.aws/**]
egress:      [api.github.com]
credentials: [release-token]
stdout-filter: [api-key, jwt, entropy>=4.5]
```

For non-English `CLAUDE.md` / `AGENTS.md` files, natural-language bullets fail closed to `UNENFORCED_ADVISORY` (never inverting non-English negations into allow rules). Use language-agnostic declarative `key: value` directives (such as `deny_read`, `deny_write`, `allow_egress`, `deny_all_egress`, `deny_env`, `stdout_filter`, `workspace_exec`) alongside prose in any language:

```markdown
- deny_read: `.env`
- deny-write: `config/production.yaml`
- allow-egress: `api.github.com`
- deny-env: [AWS_SECRET_ACCESS_KEY]
```

## Summary of Verified Results (macOS / Apple A18 Pro)

- **Formal verification:** 2,344 reachable states and 24,564 transitions explored in 11.82 ms; 0 violations of Theorems 1-3, 7/7 liveness witnesses, and 8/8 minimal ablation counterexamples (including 3-hop content-tamper and ambient capability laundering traces).
- **Live canaries (`C1`-`C14`):** 14/14 pass (11/11 adversarial attacks blocked vs. 11/11 baseline compromised; 4/4 utility workflows preserved), including empirical confirmation that `python3 -I -B` activates PyCache Trap on macOS Apple `/usr/bin/python3`.
- **Measured latency & token cost:** `+6.84 ms` median Seatbelt spawn overhead, `+12.80 ms` median end-to-end SEMRING Python invocation overhead, sub-0.6 ms median for every Ring 0 crypto/provenance/compiler/proxy primitive, and **0.0% runtime LLM token overhead**. *(Linux Landlock ABI 6+ / `seccomp-bpf` code is bytecode-verified via a cBPF simulator and not natively benchmarked on macOS.)*

## Reproducing All Results

Requires Python 3.11+ with zero external runtime dependencies.

```bash
git clone https://github.com/enabled404/semring.git
cd semring

# Optional editable install
python3.11 -m pip install -e .

# 1. Unit, boundary, RFC 8032, and Linux Landlock/seccomp-bpf simulation tests (36 tests)
PYTHONPATH=src python3.11 -W error -m unittest discover -s tests -v

# 2. Exhaustive BFS formal verifier and 8-way invariant ablation suite
python3.11 formal/verify_semring.py

# 3. Live 14-case adversarial canary and utility evaluation suite (C1-C14)
python3.11 eval/run_canaries.py

# 4. Reproducible microbenchmarks (200-500 iterations per primitive and end-to-end)
python3.11 eval/run_benchmarks.py
```

Structured JSON outputs are written to `results/formal_verification.json`, `results/canary_results.json`, and `results/benchmark_results.json`.

## Citation

If you build on SEMRING or reference the evaluation artifacts, please cite the SSRN working paper:

```bibtex
@misc{khalid2026semring,
  author       = {Saad Khalid},
  title        = {Semantic Write-XOR-Execute: Privilege-Ring Isolation and Verified State Promotion for Self-Configuring AI Agent Harnesses},
  year         = {2026},
  month        = dec,
  howpublished = {SSRN Working Paper 7814139},
  url          = {https://papers.ssrn.com/sol3/papers.cfm?abstract_id=7814139},
  note         = {Reference implementation and evaluation artifacts: https://github.com/enabled404/semring}
}
```

## License

Released under the [MIT License](LICENSE).
