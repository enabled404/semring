"""Invariant 2: Zero-Cache Execution, Admission Guard, and Source-Only Import Bootstrap.

Addresses the PyCache Trap bypass of `python3 -B` and macOS `python3 -I -B`:
  1. Admission-time rejection of .pyc/.pyo/__pycache__ and unattested binaries (.so/.pyd/.node/.dylib/.wasm).
  2. Invocation with `python3 -I -S -B -X pycache_prefix=<empty-ro-dir>` so neither default local
     __pycache__, site.py/.pth hooks, nor macOS Apple Python's site.py-disabled cache path can
     load poisoned bytecode.
  3. Strict environment sanitization stripping PYTHONPATH, PYTHONSTARTUP, NODE_OPTIONS,
     NODE_COMPILE_CACHE, BASH_ENV, LD_PRELOAD, DYLD_INSERT_LIBRARIES, and ambient credentials.
  4. Ring 0 `sys.meta_path` source-only bootstrapper (using only C-builtin & frozen modules
     so zero pure-Python stdlib recompilation is incurred at bootstrap time) that removes
     SourcelessFileLoader and compiles every Ring 1 module directly from descriptor-pinned
     (O_NOFOLLOW + F_GETPATH), SHA-256-verified .py source bytes.
"""

from __future__ import annotations

import errno
import os
import stat
import sys
from typing import Dict, List, Optional, Tuple

from .crypto import (
    FORBIDDEN_BUNDLE_DIRS,
    FORBIDDEN_BUNDLE_EXTENSIONS,
    FORBIDDEN_MAGIC_PREFIXES,
    SignedBundleManifest,
)
from .types import SecurityViolation

# Environment variables stripped / refused from every Ring 2 child process
SENSITIVE_OR_INJECTABLE_ENV_VARS: frozenset[str] = frozenset({
    "PATH",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "PYTHONUSERBASE",
    "PYTHONHOME",
    "PYTHONINSPECT",
    "PYTHONWARNINGS",
    "PYTHONPYCACHEPREFIX",
    "PYTHONBREAKPOINT",
    "PYTHONDEVMODE",
    "NODE_OPTIONS",
    "NODE_COMPILE_CACHE",
    "NODE_PATH",
    "NODE_EXTRA_CA_CERTS",
    "BASH_ENV",
    "ENV",
    "CDPATH",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_BASE_URL",
    "OPENAI_API_KEY",
    "OPENAI_BASE_URL",
    "GEMINI_API_KEY",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "STRIPE_API_KEY",
    "GIT_SSH_COMMAND",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_PARAMETERS",
    "GIT_EXEC_PATH",
    "GIT_TEMPLATE_DIR",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "SSLKEYLOGFILE",
    "CURL_HOME",
    "NETRC",
})

# Safe baseline PATH for sandboxed subprocesses
SAFE_MINIMAL_PATH = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"


def sanitize_child_env(
    extra_allow: Optional[Dict[str, str]] = None,
    scoped_credentials: Optional[Dict[str, str]] = None,
) -> Dict[str, str]:
    """Construct a clean allowlisted environment for Ring 2 child processes."""
    env: Dict[str, str] = {
        "PATH": SAFE_MINIMAL_PATH,
        "LANG": "en_US.UTF-8",
        "LC_ALL": "en_US.UTF-8",
        "PYTHONDONTWRITEBYTECODE": "1",
        "NO_COLOR": "1",
    }
    if extra_allow:
        for k, v in extra_allow.items():
            if k in SENSITIVE_OR_INJECTABLE_ENV_VARS:
                raise SecurityViolation(f"Refusing to inject forbidden env var {k!r} into Ring 2 child")
            env[k] = v
    if scoped_credentials:
        for k, v in scoped_credentials.items():
            env[k] = v
    return env


def reject_forbidden_artifacts_in_dir(root_dir: str) -> None:
    """Scan a skill directory and reject symlinks, FIFOs, .pyc/.pyo/__pycache__, and unattested binaries."""
    from .fd_open import normalize_security_component

    root_real = os.path.realpath(root_dir)
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_nonblock = getattr(os, "O_NONBLOCK", 0)
    o_cloexec = getattr(os, "O_CLOEXEC", 0)

    for dirpath, dirnames, filenames in os.walk(root_real, followlinks=False):
        for d in dirnames:
            full_d = os.path.join(dirpath, d)
            if os.path.islink(full_d):
                raise SecurityViolation(f"Admission guard rejected symlink directory: {full_d!r}")
            if d.casefold() in FORBIDDEN_BUNDLE_DIRS or normalize_security_component(d) in FORBIDDEN_BUNDLE_DIRS:
                raise SecurityViolation(
                    f"Admission guard rejected forbidden cache/vcs directory: {full_d!r}"
                )
        for f in filenames:
            full = os.path.join(dirpath, f)
            if os.path.islink(full):
                raise SecurityViolation(f"Admission guard rejected symlink artifact: {full!r}")
            low = f.casefold()
            sec_f = normalize_security_component(f)
            for ext in FORBIDDEN_BUNDLE_EXTENSIONS:
                if low.endswith(ext) or sec_f.endswith(ext):
                    raise SecurityViolation(
                        f"Admission guard rejected precompiled/binary artifact {f!r} ({ext})"
                    )
            try:
                fd = os.open(full, os.O_RDONLY | o_nofollow | o_nonblock | o_cloexec)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENXIO, errno.EOPNOTSUPP):
                    raise SecurityViolation(f"Admission guard rejected symlink/special file: {full!r}") from exc
                raise
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    raise SecurityViolation(f"Admission guard rejected non-regular file: {full!r}")
                head = os.read(fd, 8)
            finally:
                os.close(fd)
            for magic in FORBIDDEN_MAGIC_PREFIXES:
                if head.startswith(magic):
                    raise SecurityViolation(
                        f"Admission guard rejected binary executable magic in {f!r}"
                    )


# Standalone source code for the Ring 0 read-only Python bootstrap shim.
# Uses only C-builtin & frozen modules (sys, os, fcntl, _stat, _hashlib, _frozen_importlib,
# _frozen_importlib_external) so running under `-I -S -B -X pycache_prefix=<empty-ro>` incurs
# zero pure-Python stdlib recompilation overhead during bootstrap while remaining 100% cache-free.
_BOOTSTRAP_SHIM_SOURCE = r'''"""SEMRING Ring 0 Source-Only Python Bootstrapper (Zero-Cache + FD-Hashed meta_path)."""
import _frozen_importlib
import _frozen_importlib_external
import _hashlib
import _stat
import fcntl
import os
import sys

MACOS_F_GETPATH = 50


def _fd_canonical_path(fd):
    if sys.platform == "darwin":
        raw = fcntl.fcntl(fd, MACOS_F_GETPATH, b"\x00" * 1024)
        return raw.split(b"\x00", 1)[0].decode("utf-8", errors="surrogateescape")
    return os.readlink(f"/proc/self/fd/{fd}")


def _open_verified_source(skill_root, rel_path, expected_sha256):
    parts = [p for p in rel_path.replace("\\", "/").split("/") if p not in ("", ".")]
    if not parts or any(p == ".." for p in parts):
        raise ImportError(f"SEMRING rejected invalid relative module path: {rel_path!r}")
    root_real = os.path.realpath(skill_root)
    o_dir = getattr(os, "O_DIRECTORY", 0)
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_cloexec = getattr(os, "O_CLOEXEC", 0)
    o_nonblock = getattr(os, "O_NONBLOCK", 0)
    is_ci = sys.platform == "darwin"
    rr = root_real.rstrip("/").casefold() if is_ci else root_real.rstrip("/")

    cur_fd = os.open(root_real, os.O_RDONLY | o_dir | o_cloexec)
    try:
        for comp in parts[:-1]:
            try:
                nxt = os.open(comp, os.O_RDONLY | o_dir | o_nofollow | o_cloexec, dir_fd=cur_fd)
            except OSError as exc:
                raise ImportError(f"SEMRING symlink/dir rejection on {comp!r}: {exc}") from exc
            os.close(cur_fd)
            cur_fd = nxt
            rdir = _fd_canonical_path(cur_fd)
            rdn = rdir.casefold() if is_ci else rdir
            if rdn != rr and not rdn.startswith(rr + "/"):
                raise ImportError(f"SEMRING directory escape rejected: {rdir!r} outside {root_real!r}")
        try:
            ffd = os.open(parts[-1], os.O_RDONLY | o_nofollow | o_cloexec | o_nonblock, dir_fd=cur_fd)
        except OSError as exc:
            raise ImportError(f"SEMRING symlink/open rejection on {rel_path!r}: {exc}") from exc
    finally:
        os.close(cur_fd)

    try:
        st = os.fstat(ffd)
        if not _stat.S_ISREG(st.st_mode):
            raise ImportError(f"SEMRING non-regular module rejected: {rel_path!r}")
        resolved = _fd_canonical_path(ffd)
        rn = resolved.casefold() if is_ci else resolved
        if rn != rr and not rn.startswith(rr + "/"):
            raise ImportError(f"SEMRING descriptor escape rejected: {resolved!r} outside {root_real!r}")
        chunks = []
        while True:
            b = os.read(ffd, 65536)
            if not b:
                break
            chunks.append(b)
        data = b"".join(chunks)
    finally:
        os.close(ffd)

    actual = _hashlib.openssl_sha256(data).hexdigest()
    if actual != expected_sha256:
        raise ImportError(
            f"SEMRING FD-hash verification failed for {rel_path!r}: expected {expected_sha256}, got {actual}"
        )
    return resolved, data


class _SemringSourceOnlyLoader:
    def __init__(self, skill_root, rel_path, expected_sha256, is_pkg):
        self.skill_root = skill_root
        self.rel_path = rel_path
        self.expected_sha256 = expected_sha256
        self.is_pkg = is_pkg

    def create_module(self, spec):
        return None

    def exec_module(self, module):
        resolved, source_bytes = _open_verified_source(
            self.skill_root, self.rel_path, self.expected_sha256
        )
        module.__file__ = resolved
        if self.is_pkg:
            module.__path__ = [os.path.dirname(resolved)]
        # Compile only from verified .py source bytes; never consult __pycache__/*.pyc
        code_obj = compile(source_bytes, resolved, "exec", dont_inherit=True)
        exec(code_obj, module.__dict__)


class _SemringSourceOnlyFinder:
    def __init__(self, skill_root, attested_files):
        self.skill_root = os.path.realpath(skill_root)
        self.attested_files = dict(attested_files)

    def find_spec(self, fullname, path=None, target=None):
        parts = fullname.split(".")
        cand_mod = "/".join(parts) + ".py"
        cand_pkg = "/".join(parts) + "/__init__.py"
        if cand_mod in self.attested_files:
            loader = _SemringSourceOnlyLoader(
                self.skill_root, cand_mod, self.attested_files[cand_mod], is_pkg=False
            )
            return _frozen_importlib.ModuleSpec(
                fullname, loader, origin=os.path.join(self.skill_root, cand_mod), is_package=False
            )
        if cand_pkg in self.attested_files:
            loader = _SemringSourceOnlyLoader(
                self.skill_root, cand_pkg, self.attested_files[cand_pkg], is_pkg=True
            )
            spec = _frozen_importlib.ModuleSpec(
                fullname, loader, origin=os.path.join(self.skill_root, cand_pkg), is_package=True
            )
            spec.submodule_search_locations = [os.path.dirname(os.path.join(self.skill_root, cand_pkg))]
            return spec
        # If an unattested .py or .pyc exists inside skill_root (top-level or nested pkg), fail closed!
        disk_mod = os.path.join(self.skill_root, cand_mod)
        disk_pkg = os.path.join(self.skill_root, cand_pkg)
        if os.path.exists(disk_mod) or os.path.exists(disk_pkg):
            raise ImportError(f"SEMRING blocked unattested Ring 1 module {fullname!r}")
        pkg_parent = os.path.join(self.skill_root, *parts[:-1]) if len(parts) > 1 else self.skill_root
        if os.path.isdir(pkg_parent):
            prefix = (parts[-1] + ".").casefold()
            for d_entry in os.listdir(pkg_parent):
                if d_entry.casefold() == "__pycache__":
                    pyc_dir = os.path.join(pkg_parent, d_entry)
                    if os.path.isdir(pyc_dir):
                        for entry in os.listdir(pyc_dir):
                            el = entry.casefold()
                            if el.startswith(prefix) and (el.endswith(".pyc") or el.endswith(".pyo")):
                                raise ImportError(
                                    f"SEMRING blocked sourceless/unattested bytecode for {fullname!r}"
                                )
        return None


def _harden_import_system(skill_root, attested_files):
    # 1. Strip SourcelessFileLoader from sys.path_hooks so standalone .pyc cannot load
    ext = _frozen_importlib_external
    details = [
        (ext.SourceFileLoader, ext.SOURCE_SUFFIXES),
        (ext.ExtensionFileLoader, ext.EXTENSION_SUFFIXES),
    ]
    source_only_hook = ext.FileFinder.path_hook(*details)
    new_hooks = []
    for hook in sys.path_hooks:
        closure = getattr(hook, "__closure__", None) or ()
        is_file_finder = any(
            getattr(cell.cell_contents, "__name__", "") == "FileFinder"
            for cell in closure
            if hasattr(cell, "cell_contents")
        )
        new_hooks.append(source_only_hook if is_file_finder else hook)
    sys.path_hooks[:] = new_hooks
    sys.path_importer_cache.clear()
    # 2. Install Ring 0 source-only FD-hashed finder at index 0 of sys.meta_path
    sys.meta_path.insert(0, _SemringSourceOnlyFinder(skill_root, attested_files))


def main():
    if len(sys.argv) < 2:
        raise SystemExit("SEMRING bootstrap missing manifest argument")
    manifest_path = sys.argv[1]
    script_args = sys.argv[2:]
    with open(manifest_path, "r", encoding="utf-8") as fh:
        lines = [ln.rstrip("\n") for ln in fh]
    skill_root = os.path.realpath(lines[0])
    entry_rel = lines[1]
    attested_files = {}
    for ln in lines[2:]:
        if "\t" in ln:
            rel, digest = ln.split("\t", 1)
            attested_files[rel] = digest

    if entry_rel not in attested_files:
        raise SystemExit(f"SEMRING entry {entry_rel!r} not in attested manifest")

    _harden_import_system(skill_root, attested_files)

    # Ensure skill_root itself is NOT searched by raw FileFinder before our meta_path finder
    sys.path[:] = [p for p in sys.path if os.path.realpath(p) != skill_root]

    resolved_entry, source_bytes = _open_verified_source(
        skill_root, entry_rel, attested_files[entry_rel]
    )
    sys.argv = [resolved_entry, *script_args]
    globals_dict = {
        "__name__": "__main__",
        "__file__": resolved_entry,
        "__package__": None,
        "__builtins__": __builtins__,
    }
    code_obj = compile(source_bytes, resolved_entry, "exec", dont_inherit=True)
    exec(code_obj, globals_dict)


if __name__ == "__main__":
    main()
'''


def prepare_zero_cache_runtime(
    runtime_ro_dir: str,
    skill_root: str,
    entry_rel: str,
    manifest: SignedBundleManifest,
    python_bin: Optional[str] = None,
    script_args: Optional[List[str]] = None,
) -> Tuple[List[str], str, str]:
    """Create read-only bootstrap shim + empty ro pycache_prefix dir and return argv.

    Returns (argv, empty_ro_pycache_dir, runtime_ro_dir_real).
    """
    python_bin = python_bin or sys.executable
    os.makedirs(runtime_ro_dir, exist_ok=True)
    runtime_real = os.path.realpath(runtime_ro_dir)

    empty_ro_cache = os.path.join(runtime_real, "empty_pycache_ro")
    if os.path.exists(empty_ro_cache):
        os.chmod(empty_ro_cache, 0o755)
    else:
        os.makedirs(empty_ro_cache, exist_ok=True)
    # Must be empty and read-only (0o555)
    for leftover in os.listdir(empty_ro_cache):
        raise SecurityViolation(f"empty_pycache_ro is not empty: {leftover!r}")
    os.chmod(empty_ro_cache, 0o555)

    bootstrap_path = os.path.join(runtime_real, "semring_bootstrap.py")
    if os.path.exists(bootstrap_path):
        os.chmod(bootstrap_path, 0o644)
    with open(bootstrap_path, "w", encoding="utf-8") as fh:
        fh.write(_BOOTSTRAP_SHIM_SOURCE)
    os.chmod(bootstrap_path, 0o444)

    manifest_path = os.path.join(runtime_real, "bootstrap_manifest.tsv")
    if os.path.exists(manifest_path):
        os.chmod(manifest_path, 0o644)
    lines = [os.path.realpath(skill_root), entry_rel]
    for rel, digest in sorted(manifest.files.items()):
        lines.append(f"{rel}\t{digest}")
    with open(manifest_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    os.chmod(manifest_path, 0o444)

    argv = [
        python_bin,
        "-I",
        "-S",
        "-B",
        "-X",
        f"pycache_prefix={empty_ro_cache}",
        bootstrap_path,
        manifest_path,
        *(script_args or []),
    ]
    return argv, empty_ro_cache, runtime_real
