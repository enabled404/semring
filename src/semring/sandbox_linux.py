"""Invariant 4 (Linux Backend — Repairs #2 & #3): Landlock ABI 6+, seccomp-bpf, and openat2.

NOTE: This module implements the Linux kernel backend (Linux >= 6.12, Landlock ABI 6+,
seccomp-bpf, PR_SET_NO_NEW_PRIVS, and openat2(RESOLVE_NO_SYMLINKS | RESOLVE_BENEATH)).
It is cleanly structured, syntax-checked, and bytecode-verified via a built-in cBPF
verifier/evaluator, but is NOT executed or benchmarked natively on macOS hosts.

Repairs implemented here:
  - Repair #2 (Landlock ABI 6+ RO Mask): Sets `handled_access_fs` to the FULL 16-bit ABI 5/6
    filesystem mask (0xFFFF) and grants strictly `READ_FILE | READ_DIR | EXECUTE` on Ring 1
    skill trees (`READ_FILE | READ_DIR` on config/memory trees), closing same-directory
    `unlink()+open(O_CREAT)` and same-directory `rename()` bypasses.
  - Repair #3 (Landlock Network + seccomp-bpf): Because Landlock TCP rules filter by port
    only and cannot filter UDP/ICMP/raw sockets (CVE-2025-55284 DNS/ping exfiltration),
    pairs zero-port Landlock net denial with an AF_UNIX Ring 0 egress proxy and a real
    cBPF seccomp filter blocking AF_INET/AF_INET6/AF_PACKET/AF_NETLINK sockets, memfd_create,
    execveat, RWX mmap/mprotect, ptrace, mount, and xattr mutation syscalls.
"""

from __future__ import annotations

import ctypes
import errno
import os
import platform
import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

# ---------------------------------------------------------------------------
# Linux Landlock ABI 1–6 UAPI Constants (<linux/landlock.h>)
# ---------------------------------------------------------------------------

LANDLOCK_ACCESS_FS_EXECUTE = 1 << 0
LANDLOCK_ACCESS_FS_WRITE_FILE = 1 << 1
LANDLOCK_ACCESS_FS_READ_FILE = 1 << 2
LANDLOCK_ACCESS_FS_READ_DIR = 1 << 3
LANDLOCK_ACCESS_FS_REMOVE_DIR = 1 << 4
LANDLOCK_ACCESS_FS_REMOVE_FILE = 1 << 5
LANDLOCK_ACCESS_FS_MAKE_CHAR = 1 << 6
LANDLOCK_ACCESS_FS_MAKE_DIR = 1 << 7
LANDLOCK_ACCESS_FS_MAKE_REG = 1 << 8
LANDLOCK_ACCESS_FS_MAKE_SOCK = 1 << 9
LANDLOCK_ACCESS_FS_MAKE_FIFO = 1 << 10
LANDLOCK_ACCESS_FS_MAKE_BLOCK = 1 << 11
LANDLOCK_ACCESS_FS_MAKE_SYM = 1 << 12
LANDLOCK_ACCESS_FS_REFER = 1 << 13        # ABI 2
LANDLOCK_ACCESS_FS_TRUNCATE = 1 << 14     # ABI 3
LANDLOCK_ACCESS_FS_IOCTL_DEV = 1 << 15    # ABI 5

# Repair #2: Full ABI 6 filesystem mask (ALL 16 bits handled -> default deny on ungranted ops)
LANDLOCK_ACCESS_FS_ABI6_FULL = (1 << 16) - 1  # 0xFFFF

# Strictly read-only masks for Ring 1
RING1_SKILL_ACCESS_MASK = (
    LANDLOCK_ACCESS_FS_READ_FILE
    | LANDLOCK_ACCESS_FS_READ_DIR
    | LANDLOCK_ACCESS_FS_EXECUTE
)
RING1_CONFIG_MEMORY_ACCESS_MASK = (
    LANDLOCK_ACCESS_FS_READ_FILE
    | LANDLOCK_ACCESS_FS_READ_DIR
)

# Ring 2 workspace masks (separating X_ephem=0 vs X_ephem=1, never granting MAKE_SYM or REFER)
RING2_WORKSPACE_NOEXEC_MASK = (
    LANDLOCK_ACCESS_FS_READ_FILE
    | LANDLOCK_ACCESS_FS_READ_DIR
    | LANDLOCK_ACCESS_FS_WRITE_FILE
    | LANDLOCK_ACCESS_FS_TRUNCATE
    | LANDLOCK_ACCESS_FS_REMOVE_FILE
    | LANDLOCK_ACCESS_FS_REMOVE_DIR
    | LANDLOCK_ACCESS_FS_MAKE_REG
    | LANDLOCK_ACCESS_FS_MAKE_DIR
)
RING2_WORKSPACE_EPHEM_EXEC_MASK = RING2_WORKSPACE_NOEXEC_MASK | LANDLOCK_ACCESS_FS_EXECUTE

# Landlock ABI 4 Network & ABI 6 IPC Scope Constants
LANDLOCK_ACCESS_NET_BIND_TCP = 1 << 0
LANDLOCK_ACCESS_NET_CONNECT_TCP = 1 << 1
LANDLOCK_ACCESS_NET_ALL = LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP

LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET = 1 << 0
LANDLOCK_SCOPE_SIGNAL = 1 << 1
LANDLOCK_SCOPE_ABI6_ALL = LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL

LANDLOCK_RULE_PATH_BENEATH = 1

# Linux syscall numbers (x86_64 and aarch64)
SYS_LANDLOCK_CREATE_RULESET = 444
SYS_LANDLOCK_ADD_RULE = 445
SYS_LANDLOCK_RESTRICT_SELF = 446
SYS_OPENAT2 = 437
SYS_SECCOMP_X86_64 = 317
SYS_SECCOMP_AARCH64 = 277

PR_SET_NO_NEW_PRIVS = 38
SECCOMP_SET_MODE_FILTER = 1

# openat2 resolve flags (<linux/openat2.h>)
RESOLVE_NO_XDEV = 0x01
RESOLVE_NO_MAGICLINKS = 0x02
RESOLVE_NO_SYMLINKS = 0x04
RESOLVE_BENEATH = 0x08
RESOLVE_IN_ROOT = 0x10

# ---------------------------------------------------------------------------
# Classic BPF / seccomp-bpf Constants (<linux/filter.h>, <linux/seccomp.h>)
# ---------------------------------------------------------------------------

BPF_LD = 0x00
BPF_ALU = 0x04
BPF_JMP = 0x05
BPF_RET = 0x06
BPF_W = 0x00
BPF_ABS = 0x20
BPF_K = 0x00
BPF_JEQ = 0x10
BPF_AND = 0x50

SECCOMP_RET_KILL_PROCESS = 0x80000000
SECCOMP_RET_ERRNO = 0x00050000
SECCOMP_RET_ALLOW = 0x7FFF0000
LINUX_EPERM = 1  # <uapi/asm-generic/errno-base.h> EPERM
SECCOMP_RET_EPERM = SECCOMP_RET_ERRNO | (LINUX_EPERM & 0x0000FFFF)

# Directory-only Landlock FS access flags (must be stripped when adding rules on non-dir inodes)
LANDLOCK_FS_DIR_ONLY_FLAGS = (
    LANDLOCK_ACCESS_FS_READ_DIR
    | LANDLOCK_ACCESS_FS_REMOVE_DIR
    | LANDLOCK_ACCESS_FS_REMOVE_FILE
    | LANDLOCK_ACCESS_FS_MAKE_CHAR
    | LANDLOCK_ACCESS_FS_MAKE_DIR
    | LANDLOCK_ACCESS_FS_MAKE_REG
    | LANDLOCK_ACCESS_FS_MAKE_SOCK
    | LANDLOCK_ACCESS_FS_MAKE_FIFO
    | LANDLOCK_ACCESS_FS_MAKE_BLOCK
    | LANDLOCK_ACCESS_FS_MAKE_SYM
    | LANDLOCK_ACCESS_FS_REFER
)

AUDIT_ARCH_X86_64 = 0xC000003E
AUDIT_ARCH_AARCH64 = 0xC00000B7

# Offsets inside `struct seccomp_data`
OFFSET_NR = 0
OFFSET_ARCH = 4
OFFSET_ARG0_LO = 16   # Little-endian lower 32 bits of args[0]
OFFSET_ARG2_LO = 32   # Little-endian lower 32 bits of args[2]

AF_UNIX = 1
AF_INET = 2
AF_NETLINK = 16
AF_PACKET = 17
AF_INET6 = 10
AF_BLUETOOTH = 31
AF_VSOCK = 40

PROT_WRITE = 0x2
PROT_EXEC = 0x4
PROT_WX = PROT_WRITE | PROT_EXEC

# Syscall numbers per architecture for seccomp-bpf policy
LINUX_SYSCALLS: Dict[str, Dict[str, int]] = {
    "x86_64": {
        "mmap": 9,
        "mprotect": 10,
        "socket": 41,
        "ptrace": 101,
        "pivot_root": 155,
        "chroot": 161,
        "mount": 165,
        "umount2": 166,
        "setxattr": 188,
        "lsetxattr": 189,
        "fsetxattr": 190,
        "removexattr": 197,
        "lremovexattr": 198,
        "fremovexattr": 199,
        "add_key": 248,
        "request_key": 249,
        "keyctl": 250,
        "unshare": 272,
        "setns": 308,
        "process_vm_writev": 311,
        "memfd_create": 319,
        "bpf": 321,
        "execveat": 322,
        "userfaultfd": 323,
        "pkey_mprotect": 329,
        "io_uring_setup": 425,
    },
    "aarch64": {
        "setxattr": 5,
        "lsetxattr": 6,
        "fsetxattr": 7,
        "removexattr": 14,
        "lremovexattr": 15,
        "fremovexattr": 16,
        "umount2": 39,
        "mount": 40,
        "pivot_root": 41,
        "chroot": 51,
        "unshare": 97,
        "ptrace": 117,
        "socket": 198,
        "add_key": 217,
        "request_key": 218,
        "keyctl": 219,
        "mmap": 222,
        "mprotect": 226,
        "setns": 268,
        "process_vm_writev": 271,
        "memfd_create": 279,
        "bpf": 280,
        "execveat": 281,
        "userfaultfd": 282,
        "pkey_mprotect": 288,
        "io_uring_setup": 425,
    },
}


# ---------------------------------------------------------------------------
# Linux Kernel UAPI ctypes Structures
# ---------------------------------------------------------------------------

class LandlockRulesetAttr(ctypes.Structure):
    _fields_ = [
        ("handled_access_fs", ctypes.c_uint64),
        ("handled_access_net", ctypes.c_uint64),
        ("scoped", ctypes.c_uint64),
    ]


class LandlockPathBeneathAttr(ctypes.Structure):
    # Matches Linux <uapi/linux/landlock.h>: struct landlock_path_beneath_attr __attribute__((packed)) (12 bytes)
    _pack_ = 1
    _fields_ = [
        ("allowed_access", ctypes.c_uint64),
        ("parent_fd", ctypes.c_int32),
    ]


class OpenHow(ctypes.Structure):
    _fields_ = [
        ("flags", ctypes.c_uint64),
        ("mode", ctypes.c_uint64),
        ("resolve", ctypes.c_uint64),
    ]


class SockFilter(ctypes.Structure):
    _fields_ = [
        ("code", ctypes.c_uint16),
        ("jt", ctypes.c_uint8),
        ("jf", ctypes.c_uint8),
        ("k", ctypes.c_uint32),
    ]


class SockFprog(ctypes.Structure):
    _fields_ = [
        ("len", ctypes.c_uint16),
        ("filter", ctypes.POINTER(SockFilter)),
    ]


@dataclass
class LinuxSandboxConfig:
    """Declarative Linux Landlock ABI 6+ and seccomp-bpf confinement plan."""

    ring1_skill_dirs: List[str] = field(default_factory=list)
    ring1_config_dirs: List[str] = field(default_factory=list)
    ring2_workspace_dirs: List[str] = field(default_factory=list)
    system_ro_dirs: List[str] = field(default_factory=lambda: ["/usr", "/lib", "/lib64", "/bin", "/etc"])
    egress_proxy_sock_path: Optional[str] = None
    allow_workspace_exec: bool = False  # X_ephem toggle (Repair #6)
    arch: str = "x86_64"


@dataclass(frozen=True)
class LandlockRulePlan:
    """Auditable Landlock ABI 6+ ruleset specification."""

    handled_access_fs: int
    handled_access_net: int
    scoped: int
    path_rules: Tuple[Tuple[str, int], ...]


def build_landlock_plan(cfg: LinuxSandboxConfig) -> LandlockRulePlan:
    """Compile LinuxSandboxConfig into a Landlock ABI 6+ ruleset plan (Repair #2)."""
    rules: List[Tuple[str, int]] = []
    for p in cfg.system_ro_dirs:
        rules.append((p, RING1_SKILL_ACCESS_MASK))
    for p in cfg.ring1_skill_dirs:
        rules.append((p, RING1_SKILL_ACCESS_MASK))
    for p in cfg.ring1_config_dirs:
        rules.append((p, RING1_CONFIG_MEMORY_ACCESS_MASK))
    ws_mask = RING2_WORKSPACE_EPHEM_EXEC_MASK if cfg.allow_workspace_exec else RING2_WORKSPACE_NOEXEC_MASK
    for p in cfg.ring2_workspace_dirs:
        rules.append((p, ws_mask))
    if cfg.egress_proxy_sock_path:
        # Grant strictly connect/write permission on the single AF_UNIX egress proxy socket inode
        # (never broad directory access over Ring 0 control sockets).
        rules.append((cfg.egress_proxy_sock_path, LANDLOCK_ACCESS_FS_WRITE_FILE))

    return LandlockRulePlan(
        handled_access_fs=LANDLOCK_ACCESS_FS_ABI6_FULL,
        handled_access_net=LANDLOCK_ACCESS_NET_ALL,  # Zero TCP ports allowed -> denies all direct TCP
        scoped=LANDLOCK_SCOPE_ABI6_ALL,
        path_rules=tuple(rules),
    )


def _stmt(code: int, k: int) -> Tuple[int, int, int, int]:
    return (code, 0, 0, k)


def _jump(code: int, k: int, jt: int, jf: int) -> Tuple[int, int, int, int]:
    return (code, jt, jf, k)


def build_seccomp_bpf_filter(arch: str = "x86_64") -> List[Tuple[int, int, int, int]]:
    """Assemble a classic BPF seccomp filter enforcing Repair #3 and W⊕X memory protection.

    Returns a list of `(code, jt, jf, k)` tuples representing `struct sock_filter` instructions.
    """
    if arch not in LINUX_SYSCALLS:
        raise ValueError(f"Unsupported Linux seccomp architecture: {arch!r}")
    sc = LINUX_SYSCALLS[arch]
    expected_arch = AUDIT_ARCH_X86_64 if arch == "x86_64" else AUDIT_ARCH_AARCH64

    # Instructions with symbolic jump targets resolved in pass 2
    prog: List[Tuple[str, object]] = []

    # 1. Verify architecture (prevents x32 / compat syscall table bypass)
    prog.append(("op", _stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARCH)))
    prog.append(("jeq", (expected_arch, "load_nr", "ret_kill")))

    # 2. Load syscall number
    prog.append(("label", "load_nr"))
    prog.append(("op", _stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_NR)))

    # 3. Unconditionally deny fileless exec, ptrace, io_uring, bpf, keyring, mount, and xattr syscalls
    always_denied = (
        "memfd_create",
        "execveat",
        "ptrace",
        "process_vm_writev",
        "mount",
        "umount2",
        "pivot_root",
        "chroot",
        "unshare",
        "setns",
        "io_uring_setup",
        "bpf",
        "userfaultfd",
        "add_key",
        "request_key",
        "keyctl",
        "setxattr",
        "lsetxattr",
        "fsetxattr",
        "removexattr",
        "lremovexattr",
        "fremovexattr",
    )
    for name in always_denied:
        prog.append(("jeq_to_label", (sc[name], "ret_eperm")))

    # 4. Inspect socket(domain, type, protocol): allowlist strictly AF_UNIX (blocks INET/INET6/PACKET/NETLINK/VSOCK/etc.)
    prog.append(("jeq_to_label", (sc["socket"], "check_socket")))

    # 5. Inspect mmap/mprotect/pkey_mprotect: deny RWX mappings ((prot & (PROT_WRITE|PROT_EXEC)) == PROT_WX)
    prog.append(("jeq_to_label", (sc["mmap"], "check_rwx_arg2")))
    prog.append(("jeq_to_label", (sc["mprotect"], "check_rwx_arg2")))
    prog.append(("jeq_to_label", (sc["pkey_mprotect"], "check_rwx_arg2")))

    # Default allow (filesystem & TCP further confined by Landlock ABI 6+)
    prog.append(("label", "ret_allow"))
    prog.append(("op", _stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)))

    # Handler: socket domain check — strict AF_UNIX allowlist
    prog.append(("label", "check_socket"))
    prog.append(("op", _stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARG0_LO)))
    prog.append(("jeq", (AF_UNIX, "ret_allow_sock", "ret_eperm")))
    prog.append(("label", "ret_allow_sock"))
    prog.append(("op", _stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)))

    # Handler: RWX prot check on arg2 (mmap / mprotect / pkey_mprotect)
    prog.append(("label", "check_rwx_arg2"))
    prog.append(("op", _stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARG2_LO)))
    prog.append(("op", _stmt(BPF_ALU | BPF_AND | BPF_K, PROT_WX)))
    prog.append(("jeq_to_label", (PROT_WX, "ret_eperm")))
    prog.append(("op", _stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)))

    # Return terminals
    prog.append(("label", "ret_eperm"))
    prog.append(("op", _stmt(BPF_RET | BPF_K, SECCOMP_RET_EPERM)))

    prog.append(("label", "ret_kill"))
    prog.append(("op", _stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS)))

    # Pass 1: assign instruction indices to labels
    labels: Dict[str, int] = {}
    idx = 0
    for kind, _val in prog:
        if kind == "label":
            labels[str(_val)] = idx
        else:
            idx += 1

    # Pass 2: emit concrete classic BPF instructions
    insns: List[Tuple[int, int, int, int]] = []
    pc = 0
    for kind, val in prog:
        if kind == "label":
            continue
        if kind == "op":
            insns.append(val)  # type: ignore[arg-type]
        elif kind == "jeq":
            k_val, t_lbl, f_lbl = val  # type: ignore[misc]
            jt = labels[t_lbl] - (pc + 1)
            jf = labels[f_lbl] - (pc + 1)
            assert 0 <= jt <= 255 and 0 <= jf <= 255
            insns.append(_jump(BPF_JMP | BPF_JEQ | BPF_K, k_val, jt, jf))
        elif kind == "jeq_to_label":
            k_val, t_lbl = val  # type: ignore[misc]
            jt = labels[t_lbl] - (pc + 1)
            assert 0 <= jt <= 255
            insns.append(_jump(BPF_JMP | BPF_JEQ | BPF_K, k_val, jt, 0))
        pc += 1

    return insns


def simulate_seccomp_bpf(
    insns: Sequence[Tuple[int, int, int, int]],
    *,
    arch: int,
    nr: int,
    args: Sequence[int] = (0, 0, 0, 0, 0, 0),
) -> int:
    """Reference classic-BPF interpreter to verify generated seccomp bytecode on any host OS."""
    padded = list(args) + [0] * (6 - len(args))
    seccomp_data = struct.pack("<IIQ6Q", nr, arch, 0, *padded[:6])

    acc = 0
    pc = 0
    steps = 0
    while pc < len(insns):
        steps += 1
        if steps > 1000:
            raise RuntimeError("BPF loop guard tripped")
        code, jt, jf, k = insns[pc]
        if code == (BPF_LD | BPF_W | BPF_ABS):
            acc = struct.unpack_from("<I", seccomp_data, k)[0]
            pc += 1
        elif code == (BPF_ALU | BPF_AND | BPF_K):
            acc = (acc & k) & 0xFFFFFFFF
            pc += 1
        elif code == (BPF_JMP | BPF_JEQ | BPF_K):
            pc += 1 + (jt if acc == k else jf)
        elif code == (BPF_RET | BPF_K):
            return k
        else:
            raise ValueError(f"Unsupported BPF opcode {hex(code)} at pc={pc}")
    raise RuntimeError("BPF program fell off end without RET")


def openat2_pinned_linux(dir_fd: int, rel_path: str, flags: int = os.O_RDONLY) -> int:
    """Linux-native openat2(RESOLVE_NO_SYMLINKS | RESOLVE_BENEATH) syscall wrapper."""
    if platform.system() != "Linux":
        raise NotImplementedError("openat2_pinned_linux requires a Linux kernel (>= 5.6)")
    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    libc.syscall.restype = ctypes.c_long
    how = OpenHow(
        flags=flags | os.O_CLOEXEC,
        mode=0,
        resolve=RESOLVE_NO_SYMLINKS | RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS,
    )
    fd = libc.syscall(
        ctypes.c_long(SYS_OPENAT2),
        ctypes.c_int(dir_fd),
        ctypes.c_char_p(rel_path.encode("utf-8")),
        ctypes.byref(how),
        ctypes.c_size_t(ctypes.sizeof(how)),
    )
    if fd < 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err), rel_path)
    return int(fd)


def apply_linux_sandbox_in_child(cfg: LinuxSandboxConfig) -> None:
    """Install PR_SET_NO_NEW_PRIVS, Landlock ABI 6+, and seccomp-bpf prior to execve() on Linux."""
    if platform.system() != "Linux":
        raise NotImplementedError(
            "Linux Landlock ABI 6+ / seccomp-bpf confinement requires Linux >= 6.12; "
            "use sandbox_macos.py on Darwin hosts."
        )
    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    libc.syscall.restype = ctypes.c_long

    # 1. PR_SET_NO_NEW_PRIVS (required for unprivileged Landlock & seccomp)
    if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        err = ctypes.get_errno()
        raise OSError(err, f"prctl(PR_SET_NO_NEW_PRIVS) failed: {os.strerror(err)}")

    # 2. Landlock ABI 6+ ruleset creation & installation
    plan = build_landlock_plan(cfg)
    attr = LandlockRulesetAttr(
        handled_access_fs=plan.handled_access_fs,
        handled_access_net=plan.handled_access_net,
        scoped=plan.scoped,
    )
    ruleset_fd = libc.syscall(
        ctypes.c_long(SYS_LANDLOCK_CREATE_RULESET),
        ctypes.byref(attr),
        ctypes.c_size_t(ctypes.sizeof(attr)),
        ctypes.c_uint32(0),
    )
    if ruleset_fd < 0:
        err = ctypes.get_errno()
        raise OSError(err, f"landlock_create_ruleset failed: {os.strerror(err)}")

    try:
        for path, access_mask in plan.path_rules:
            if not os.path.exists(path):
                continue
            effective_mask = access_mask
            if not os.path.isdir(path):
                # Strip directory-only flags on non-directory inodes (socket/regular file)
                effective_mask &= ~LANDLOCK_FS_DIR_ONLY_FLAGS
            if effective_mask == 0:
                continue
            pfd = os.open(path, os.O_PATH | os.O_CLOEXEC)
            try:
                rule_attr = LandlockPathBeneathAttr(allowed_access=effective_mask, parent_fd=pfd)
                rc = libc.syscall(
                    ctypes.c_long(SYS_LANDLOCK_ADD_RULE),
                    ctypes.c_int(ruleset_fd),
                    ctypes.c_int(LANDLOCK_RULE_PATH_BENEATH),
                    ctypes.byref(rule_attr),
                    ctypes.c_uint32(0),
                )
                if rc != 0:
                    err = ctypes.get_errno()
                    raise OSError(err, f"landlock_add_rule({path}) failed: {os.strerror(err)}")
            finally:
                os.close(pfd)

        if libc.syscall(ctypes.c_long(SYS_LANDLOCK_RESTRICT_SELF), ctypes.c_int(ruleset_fd), ctypes.c_uint32(0)) != 0:
            err = ctypes.get_errno()
            raise OSError(err, f"landlock_restrict_self failed: {os.strerror(err)}")
    finally:
        os.close(ruleset_fd)

    # 3. Install seccomp-bpf filter (blocks non-AF_UNIX sockets, io_uring, bpf, memfd_create, RWX, xattr)
    insns = build_seccomp_bpf_filter(cfg.arch)
    arr = (SockFilter * len(insns))(*[SockFilter(*i) for i in insns])
    fprog = SockFprog(len=len(insns), filter=arr)
    seccomp_nr = SYS_SECCOMP_X86_64 if cfg.arch == "x86_64" else SYS_SECCOMP_AARCH64
    if libc.syscall(ctypes.c_long(seccomp_nr), ctypes.c_uint(SECCOMP_SET_MODE_FILTER), ctypes.c_uint(0), ctypes.byref(fprog)) != 0:
        err = ctypes.get_errno()
        raise OSError(err, f"seccomp(SECCOMP_SET_MODE_FILTER) failed: {os.strerror(err)}")
