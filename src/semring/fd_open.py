"""Descriptor-pinned, symlink-free file opening and canonical path enforcement.

Closes SymJack, CVE-2026-88968 (TOCTOU symlink race), and CVE-2025-59944 (case-folding bypass)
by walking path components with O_NOFOLLOW + dir_fd, verifying the already-open file descriptor
via macOS fcntl(F_GETPATH) (or Linux /proc/self/fd), and hashing directly from the open FD.
"""

from __future__ import annotations

import errno
import fcntl
import hashlib
import os
import platform
import stat
import unicodedata
from typing import Optional, Tuple

from .types import SecurityViolation

# macOS F_GETPATH ioctl/fcntl constant (<sys/fcntl.h>) and PATH_MAX (<sys/syslimits.h>)
MACOS_F_GETPATH = 50
MAX_PATH_BUF = 1024


def normalize_component(name: str) -> str:
    """Case-fold and Unicode-NFC normalize a path component for filesystem equivalence checks."""
    return unicodedata.normalize("NFC", unicodedata.normalize("NFC", name).casefold())


def normalize_security_component(name: str) -> str:
    """Fail-closed Unicode fold for security deny tables (NFKC + strip Cf format chars + casefold).

    Closes HFS+/APFS ignorable-codepoint (e.g., U+200B zero-width space, U+FEFF BOM, U+00AD soft
    hyphen) and fullwidth/compatibility dot confusable bypasses against reserved-path deny tables.
    """
    compat = unicodedata.normalize("NFKC", name)
    stripped = "".join(ch for ch in compat if unicodedata.category(ch) != "Cf")
    return unicodedata.normalize("NFC", stripped.casefold())


def normalize_relpath(rel_path: str) -> str:
    """Validate and split/rejoin a relative path without resolving symlinks."""
    if not rel_path or "\x00" in rel_path:
        raise SecurityViolation(f"Invalid empty or NUL-containing path: {rel_path!r}")
    if os.path.isabs(rel_path) or rel_path.startswith("/") or rel_path.startswith("\\"):
        raise SecurityViolation(f"Absolute path forbidden for pinned relative open: {rel_path!r}")
    parts = [p for p in rel_path.replace("\\", "/").split("/") if p not in ("", ".")]
    if not parts:
        raise SecurityViolation(f"Path resolves to root directory: {rel_path!r}")
    for part in parts:
        if part == ".." or normalize_security_component(part) == "..":
            raise SecurityViolation(f"Parent traversal ('..') forbidden in pinned open: {rel_path!r}")
    return "/".join(parts)


def get_fd_canonical_path(fd: int) -> str:
    """Resolve the kernel's canonical path for an already-open file descriptor."""
    sys_name = platform.system()
    if sys_name == "Darwin":
        raw = fcntl.fcntl(fd, MACOS_F_GETPATH, b"\x00" * MAX_PATH_BUF)
        return raw.split(b"\x00", 1)[0].decode("utf-8", errors="surrogateescape")
    if sys_name == "Linux":
        return os.readlink(f"/proc/self/fd/{fd}")
    raise NotImplementedError(f"get_fd_canonical_path unsupported on {sys_name}")


def _assert_within_root(resolved_path: str, root_real: str) -> None:
    """Verify resolved_path is strictly beneath root_real (case-folded on macOS/Windows)."""
    is_ci = platform.system() in ("Darwin", "Windows")
    r_norm = normalize_component(resolved_path) if is_ci else resolved_path
    root_norm = normalize_component(root_real.rstrip("/")) if is_ci else root_real.rstrip("/")
    if r_norm != root_norm and not r_norm.startswith(root_norm + "/"):
        raise SecurityViolation(
            f"Descriptor escape detected: resolved {resolved_path!r} outside root {root_real!r}"
        )


def open_pinned_readonly(
    root_dir: str,
    rel_path: str,
    expected_sha256: Optional[str] = None,
    max_bytes: int = 32 * 1024 * 1024,
) -> Tuple[int, str, bytes]:
    """Open `root_dir/rel_path` component-wise with O_NOFOLLOW, verify F_GETPATH + hash.

    Returns (fd, resolved_canonical_path, content_bytes). Caller MUST close `fd`.
    """
    clean_rel = normalize_relpath(rel_path)
    parts = clean_rel.split("/")
    root_real = os.path.realpath(root_dir)

    o_dir = getattr(os, "O_DIRECTORY", 0)
    o_cloexec = getattr(os, "O_CLOEXEC", 0)
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_nonblock = getattr(os, "O_NONBLOCK", 0)

    cur_fd = os.open(root_real, os.O_RDONLY | o_dir | o_cloexec)
    try:
        for comp in parts[:-1]:
            try:
                next_fd = os.open(comp, os.O_RDONLY | o_dir | o_nofollow | o_cloexec, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise SecurityViolation(
                        f"Symlink or non-directory component {comp!r} rejected in {rel_path!r}"
                    ) from exc
                raise
            os.close(cur_fd)
            cur_fd = next_fd
            resolved_dir = get_fd_canonical_path(cur_fd)
            _assert_within_root(resolved_dir, root_real)

        leaf = parts[-1]
        try:
            # O_NONBLOCK prevents hanging on attacker-planted FIFOs before fstat(S_ISREG) check
            file_fd = os.open(leaf, os.O_RDONLY | o_nofollow | o_cloexec | o_nonblock, dir_fd=cur_fd)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise SecurityViolation(
                    f"Symlink leaf {leaf!r} rejected during FD-pinned open of {rel_path!r}"
                ) from exc
            if exc.errno in (errno.ENXIO, errno.EOPNOTSUPP):
                raise SecurityViolation(
                    f"Special file / FIFO {leaf!r} rejected during FD-pinned open of {rel_path!r}"
                ) from exc
            raise
    finally:
        os.close(cur_fd)

    try:
        st = os.fstat(file_fd)
        if not stat.S_ISREG(st.st_mode):
            raise SecurityViolation(
                f"Non-regular file rejected during FD-pinned open: {rel_path!r} (mode={oct(st.st_mode)})"
            )
        if st.st_size > max_bytes:
            raise SecurityViolation(
                f"File exceeds maximum pinned read size ({st.st_size} > {max_bytes}): {rel_path!r}"
            )
        resolved = get_fd_canonical_path(file_fd)
        _assert_within_root(resolved, root_real)

        # Read directly from the pinned FD (eliminating TOCTOU between check and read)
        chunks = []
        total = 0
        while True:
            buf = os.read(file_fd, 65536)
            if not buf:
                break
            total += len(buf)
            if total > max_bytes:
                raise SecurityViolation(f"File grew past max_bytes during read: {rel_path!r}")
            chunks.append(buf)
        data = b"".join(chunks)

        if expected_sha256 is not None:
            actual_digest = hashlib.sha256(data).hexdigest()
            if actual_digest != expected_sha256:
                raise SecurityViolation(
                    f"FD-pinned SHA-256 mismatch for {rel_path!r}: "
                    f"expected {expected_sha256}, got {actual_digest}"
                )

        # Rewind FD in case caller passes it to another consumer
        os.lseek(file_fd, 0, os.SEEK_SET)
        return file_fd, resolved, data
    except Exception:
        os.close(file_fd)
        raise


def write_pinned_workspace_file(
    root_dir: str,
    rel_path: str,
    data: bytes,
    allow_create_dirs: bool = True,
) -> Tuple[str, int, str]:
    """Safely write a file inside Ring 2 workspace using component-wise O_NOFOLLOW traversal.

    Rejects symlinks, parent traversal, and cross-harness reserved control paths (Invariant 1).
    Returns (resolved_path, inode, sha256_hex).
    """
    from .quarantine import assert_not_reserved_control_path

    clean_rel = normalize_relpath(rel_path)
    assert_not_reserved_control_path(clean_rel)

    parts = clean_rel.split("/")
    root_real = os.path.realpath(root_dir)
    o_dir = getattr(os, "O_DIRECTORY", 0)
    o_cloexec = getattr(os, "O_CLOEXEC", 0)
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_nonblock = getattr(os, "O_NONBLOCK", 0)

    cur_fd = os.open(root_real, os.O_RDONLY | o_dir | o_cloexec)
    try:
        for comp in parts[:-1]:
            try:
                next_fd = os.open(comp, os.O_RDONLY | o_dir | o_nofollow | o_cloexec, dir_fd=cur_fd)
            except FileNotFoundError:
                if not allow_create_dirs:
                    raise
                os.mkdir(comp, 0o755, dir_fd=cur_fd)
                next_fd = os.open(comp, os.O_RDONLY | o_dir | o_nofollow | o_cloexec, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise SecurityViolation(
                        f"Symlink escape attempt blocked at directory {comp!r} in {rel_path!r}"
                    ) from exc
                raise
            os.close(cur_fd)
            cur_fd = next_fd
            _assert_within_root(get_fd_canonical_path(cur_fd), root_real)

        leaf = parts[-1]
        try:
            # Open WITHOUT O_TRUNC and WITH O_NONBLOCK so FIFOs cannot hang and unexpected
            # targets are never truncated prior to S_ISREG + F_GETPATH + reserved-path checks.
            flags = os.O_WRONLY | os.O_CREAT | o_nofollow | o_cloexec | o_nonblock
            out_fd = os.open(leaf, flags, 0o644, dir_fd=cur_fd)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise SecurityViolation(
                    f"Symlink target {leaf!r} blocked during pinned workspace write ({rel_path!r})"
                ) from exc
            if exc.errno in (errno.ENXIO, errno.EISDIR, errno.EOPNOTSUPP):
                raise SecurityViolation(
                    f"Non-regular target {leaf!r} blocked during pinned workspace write ({rel_path!r})"
                ) from exc
            raise
    finally:
        os.close(cur_fd)

    try:
        st = os.fstat(out_fd)
        if not stat.S_ISREG(st.st_mode):
            raise SecurityViolation(f"Refusing to write to non-regular file: {rel_path!r}")
        resolved = get_fd_canonical_path(out_fd)
        _assert_within_root(resolved, root_real)

        # Double-check canonical resolved relative path against reserved control paths
        # (NFC-normalize both paths on Darwin so HFS+ NFD responses never skew os.path.relpath)
        if platform.system() == "Darwin":
            rel_resolved = os.path.relpath(
                unicodedata.normalize("NFC", resolved),
                unicodedata.normalize("NFC", root_real),
            ).replace("\\", "/")
        else:
            rel_resolved = os.path.relpath(resolved, root_real).replace("\\", "/")
        assert_not_reserved_control_path(rel_resolved)

        # Truncate strictly AFTER descriptor verification succeeds
        os.ftruncate(out_fd, 0)
        os.lseek(out_fd, 0, os.SEEK_SET)

        view = memoryview(data)
        written = 0
        while written < len(view):
            n = os.write(out_fd, view[written:])
            written += n
        os.fsync(out_fd)
        digest = hashlib.sha256(data).hexdigest()
        return resolved, st.st_ino, digest
    finally:
        os.close(out_fd)
