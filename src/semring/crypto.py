"""RFC 8032 Ed25519 signing/verification, SHA-256 Merkle bundles, and HMAC-SHA256.

Uses native OpenSSL 3 libcrypto via ctypes when available (~40 us/op on Apple Silicon)
with a verified pure-Python RFC 8032 Ed25519 fallback for zero-dependency portability.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import hashlib
import hmac
import json
import os
import secrets
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from .types import SecurityViolation

# Forbidden artifact suffixes inside sealed Ring 1 pure-source bundles (Invariant 2)
FORBIDDEN_BUNDLE_EXTENSIONS = frozenset({
    ".pyc",
    ".pyo",
    ".pyd",
    ".pth",
    ".pyz",
    ".so",
    ".dylib",
    ".dll",
    ".node",
    ".wasm",
    ".o",
    ".a",
})

FORBIDDEN_BUNDLE_DIRS = frozenset({"__pycache__", ".git"})

# Binary executable magic prefixes rejected in source-only Ring 1 bundles
FORBIDDEN_MAGIC_PREFIXES = (
    b"\x7fELF",            # Linux ELF
    b"\xcf\xfa\xed\xfe",   # Mach-O 64-bit LE
    b"\xfe\xed\xfa\xcf",   # Mach-O 64-bit BE
    b"\xce\xfa\xed\xfe",   # Mach-O 32-bit LE
    b"\xfe\xed\xfa\xce",   # Mach-O 32-bit BE
    b"\xca\xfe\xba\xbe",   # Mach-O universal BE / Java class
    b"\xbe\xba\xfe\xca",   # Mach-O universal LE
    b"\xca\xfe\xba\xbf",   # Mach-O 64-bit universal BE
    b"\xbf\xba\xfe\xca",   # Mach-O 64-bit universal LE
    b"MZ",                 # Windows PE
    b"\x00asm",            # WebAssembly
)


def canonical_json(obj: Any) -> bytes:
    """Deterministic UTF-8 JSON encoding for cryptographic signing and hashing."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hmac_sha256_hex(key: bytes, data: bytes) -> str:
    return hmac.new(key, data, hashlib.sha256).hexdigest()


def constant_time_equal(a: str | bytes, b: str | bytes) -> bool:
    return hmac.compare_digest(a, b)


# ---------------------------------------------------------------------------
# Native OpenSSL 3 Ed25519 Backend via ctypes
# ---------------------------------------------------------------------------

class _OpenSSLEd25519Backend:
    """Fast native RFC 8032 Ed25519 via OpenSSL 3 libcrypto EVP_PKEY API."""

    EVP_PKEY_ED25519 = 1087

    def __init__(self, lib_path: str) -> None:
        lib = ctypes.CDLL(lib_path)
        # Verify required symbols exist (excludes legacy LibreSSL 3.3)
        for sym in (
            "EVP_PKEY_new_raw_private_key",
            "EVP_PKEY_new_raw_public_key",
            "EVP_PKEY_get_raw_public_key",
            "EVP_PKEY_free",
            "EVP_MD_CTX_new",
            "EVP_MD_CTX_free",
            "EVP_DigestSignInit",
            "EVP_DigestSign",
            "EVP_DigestVerifyInit",
            "EVP_DigestVerify",
        ):
            if not hasattr(lib, sym):
                raise OSError(f"{lib_path} missing {sym}")

        lib.EVP_PKEY_new_raw_private_key.argtypes = [
            ctypes.c_int, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t,
        ]
        lib.EVP_PKEY_new_raw_private_key.restype = ctypes.c_void_p

        lib.EVP_PKEY_new_raw_public_key.argtypes = [
            ctypes.c_int, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t,
        ]
        lib.EVP_PKEY_new_raw_public_key.restype = ctypes.c_void_p

        lib.EVP_PKEY_get_raw_public_key.argtypes = [
            ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_size_t),
        ]
        lib.EVP_PKEY_get_raw_public_key.restype = ctypes.c_int

        lib.EVP_PKEY_free.argtypes = [ctypes.c_void_p]
        lib.EVP_PKEY_free.restype = None

        lib.EVP_MD_CTX_new.argtypes = []
        lib.EVP_MD_CTX_new.restype = ctypes.c_void_p

        lib.EVP_MD_CTX_free.argtypes = [ctypes.c_void_p]
        lib.EVP_MD_CTX_free.restype = None

        lib.EVP_DigestSignInit.argtypes = [
            ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
        ]
        lib.EVP_DigestSignInit.restype = ctypes.c_int

        lib.EVP_DigestSign.argtypes = [
            ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_size_t),
            ctypes.c_char_p, ctypes.c_size_t,
        ]
        lib.EVP_DigestSign.restype = ctypes.c_int

        lib.EVP_DigestVerifyInit.argtypes = [
            ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
        ]
        lib.EVP_DigestVerifyInit.restype = ctypes.c_int

        lib.EVP_DigestVerify.argtypes = [
            ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t,
            ctypes.c_char_p, ctypes.c_size_t,
        ]
        lib.EVP_DigestVerify.restype = ctypes.c_int

        self.lib = lib
        self.lib_path = lib_path
        self.name = f"openssl-libcrypto ({lib_path})"

    def public_from_seed(self, seed: bytes) -> bytes:
        if len(seed) != 32:
            raise ValueError("Ed25519 seed must be 32 bytes")
        pkey = self.lib.EVP_PKEY_new_raw_private_key(self.EVP_PKEY_ED25519, None, seed, 32)
        if not pkey:
            raise RuntimeError("EVP_PKEY_new_raw_private_key failed")
        try:
            pk_buf = ctypes.create_string_buffer(32)
            pk_len = ctypes.c_size_t(32)
            if self.lib.EVP_PKEY_get_raw_public_key(pkey, pk_buf, ctypes.byref(pk_len)) != 1:
                raise RuntimeError("EVP_PKEY_get_raw_public_key failed")
            return pk_buf.raw[: pk_len.value]
        finally:
            self.lib.EVP_PKEY_free(pkey)

    def sign(self, seed: bytes, message: bytes) -> bytes:
        if len(seed) != 32:
            raise ValueError("Ed25519 seed must be 32 bytes")
        pkey = self.lib.EVP_PKEY_new_raw_private_key(self.EVP_PKEY_ED25519, None, seed, 32)
        if not pkey:
            raise RuntimeError("EVP_PKEY_new_raw_private_key failed")
        ctx = self.lib.EVP_MD_CTX_new()
        try:
            if self.lib.EVP_DigestSignInit(ctx, None, None, None, pkey) != 1:
                raise RuntimeError("EVP_DigestSignInit failed")
            sig_buf = ctypes.create_string_buffer(64)
            sig_len = ctypes.c_size_t(64)
            if self.lib.EVP_DigestSign(ctx, sig_buf, ctypes.byref(sig_len), message, len(message)) != 1:
                raise RuntimeError("EVP_DigestSign failed")
            return sig_buf.raw[: sig_len.value]
        finally:
            self.lib.EVP_MD_CTX_free(ctx)
            self.lib.EVP_PKEY_free(pkey)

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        if len(public_key) != 32 or len(signature) != 64:
            return False
        pkey = self.lib.EVP_PKEY_new_raw_public_key(self.EVP_PKEY_ED25519, None, public_key, 32)
        if not pkey:
            return False
        ctx = self.lib.EVP_MD_CTX_new()
        try:
            if self.lib.EVP_DigestVerifyInit(ctx, None, None, None, pkey) != 1:
                return False
            rc = self.lib.EVP_DigestVerify(ctx, signature, 64, message, len(message))
            return rc == 1
        finally:
            self.lib.EVP_MD_CTX_free(ctx)
            self.lib.EVP_PKEY_free(pkey)


# ---------------------------------------------------------------------------
# Pure-Python RFC 8032 Ed25519 Fallback (Reference Arithmetic)
# ---------------------------------------------------------------------------

class _PurePythonEd25519Backend:
    """Zero-dependency pure-Python RFC 8032 Ed25519 fallback."""

    name = "pure-python-rfc8032"
    _P = (1 << 255) - 19
    _L = (1 << 252) + 27742317777372353535851937790883648493
    _D = (-121665 * pow(121666, _P - 2, _P)) % _P
    _I = pow(2, (_P - 1) // 4, _P)

    @classmethod
    def _xrecover(cls, y: int) -> int:
        p = cls._P
        xx = (y * y - 1) * pow(cls._D * y * y + 1, p - 2, p) % p
        x = pow(xx, (p + 3) // 8, p)
        if (x * x - xx) % p != 0:
            x = (x * cls._I) % p
        if x % 2 != 0:
            x = p - x
        return x

    @classmethod
    def _base_point(cls) -> Tuple[int, int, int, int]:
        p = cls._P
        by = (4 * pow(5, p - 2, p)) % p
        bx = cls._xrecover(by)
        return (bx, by, 1, (bx * by) % p)

    @classmethod
    def _point_add(
        cls, P: Tuple[int, int, int, int], Q: Tuple[int, int, int, int]
    ) -> Tuple[int, int, int, int]:
        p = cls._P
        A = ((P[1] - P[0]) * (Q[1] - Q[0])) % p
        B = ((P[1] + P[0]) * (Q[1] + Q[0])) % p
        C = (2 * P[3] * Q[3] * cls._D) % p
        D = (2 * P[2] * Q[2]) % p
        E = (B - A) % p
        F = (D - C) % p
        G = (D + C) % p
        H = (B + A) % p
        return ((E * F) % p, (G * H) % p, (F * G) % p, (E * H) % p)

    @classmethod
    def _scalar_mult(cls, s: int, P: Tuple[int, int, int, int]) -> Tuple[int, int, int, int]:
        Q = (0, 1, 1, 0)
        while s > 0:
            if s & 1:
                Q = cls._point_add(Q, P)
            P = cls._point_add(P, P)
            s >>= 1
        return Q

    @classmethod
    def _encode_point(cls, P: Tuple[int, int, int, int]) -> bytes:
        p = cls._P
        zinv = pow(P[2], p - 2, p)
        x = (P[0] * zinv) % p
        y = (P[1] * zinv) % p
        val = y | ((x & 1) << 255)
        return val.to_bytes(32, "little")

    @classmethod
    def _decode_point(cls, b: bytes) -> Optional[Tuple[int, int, int, int]]:
        if len(b) != 32:
            return None
        p = cls._P
        y = int.from_bytes(b, "little")
        sign = y >> 255
        y &= (1 << 255) - 1
        if y >= p:
            return None
        u = (y * y - 1) % p
        v = (cls._D * y * y + 1) % p
        x = (u * pow(v, 3, p) * pow(u * pow(v, 7, p), (p - 5) // 8, p)) % p
        if (v * x * x) % p == u:
            pass
        elif (v * x * x) % p == (-u) % p:
            x = (x * cls._I) % p
        else:
            return None
        if x == 0 and sign == 1:
            return None
        if (x & 1) != sign:
            x = p - x
        return (x, y, 1, (x * y) % p)

    @classmethod
    def _clamp(cls, seed: bytes) -> Tuple[int, bytes]:
        h = bytearray(hashlib.sha512(seed).digest())
        h[0] &= 248
        h[31] &= 127
        h[31] |= 64
        a = int.from_bytes(bytes(h[:32]), "little")
        return a, bytes(h[32:])

    def public_from_seed(self, seed: bytes) -> bytes:
        a, _ = self._clamp(seed)
        return self._encode_point(self._scalar_mult(a, self._base_point()))

    def sign(self, seed: bytes, message: bytes) -> bytes:
        a, prefix = self._clamp(seed)
        A = self._encode_point(self._scalar_mult(a, self._base_point()))
        r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % self._L
        R = self._encode_point(self._scalar_mult(r, self._base_point()))
        k = int.from_bytes(hashlib.sha512(R + A + message).digest(), "little") % self._L
        S = (r + k * a) % self._L
        return R + S.to_bytes(32, "little")

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        if len(public_key) != 32 or len(signature) != 64:
            return False
        A = self._decode_point(public_key)
        R = self._decode_point(signature[:32])
        S = int.from_bytes(signature[32:], "little")
        if A is None or R is None or S >= self._L:
            return False
        k = int.from_bytes(hashlib.sha512(signature[:32] + public_key + message).digest(), "little") % self._L
        lhs = self._scalar_mult(S, self._base_point())
        rhs = self._point_add(R, self._scalar_mult(k, A))
        return self._encode_point(lhs) == self._encode_point(rhs)


def _select_ed25519_backend() -> _OpenSSLEd25519Backend | _PurePythonEd25519Backend:
    candidates = [
        "/opt/homebrew/opt/openssl@3/lib/libcrypto.dylib",
        "/opt/homebrew/lib/libcrypto.dylib",
        "/usr/local/opt/openssl@3/lib/libcrypto.dylib",
        "libcrypto.so.3",
        "libcrypto.so.1.1",
    ]
    found = ctypes.util.find_library("crypto")
    if found:
        candidates.append(found)
    for path in candidates:
        try:
            if os.path.isabs(path) and not os.path.exists(path):
                continue
            return _OpenSSLEd25519Backend(path)
        except OSError:
            continue
    return _PurePythonEd25519Backend()


_ED25519_BACKEND = _select_ed25519_backend()


def ed25519_backend_name() -> str:
    return _ED25519_BACKEND.name


@dataclass(frozen=True)
class Ed25519KeyPair:
    """RFC 8032 Ed25519 signing key pair."""

    seed: bytes
    public_key: bytes

    @classmethod
    def generate(cls) -> "Ed25519KeyPair":
        seed = secrets.token_bytes(32)
        return cls.from_seed(seed)

    @classmethod
    def from_seed(cls, seed: bytes) -> "Ed25519KeyPair":
        pk = _ED25519_BACKEND.public_from_seed(seed)
        return cls(seed=seed, public_key=pk)

    def sign(self, message: bytes) -> bytes:
        return _ED25519_BACKEND.sign(self.seed, message)

    def sign_hex(self, message: bytes) -> str:
        return self.sign(message).hex()

    @staticmethod
    def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
        return _ED25519_BACKEND.verify(public_key, message, signature)

    @staticmethod
    def verify_hex(public_key_hex: str, message: bytes, signature_hex: str) -> bool:
        try:
            return _ED25519_BACKEND.verify(
                bytes.fromhex(public_key_hex), message, bytes.fromhex(signature_hex)
            )
        except ValueError:
            return False


# ---------------------------------------------------------------------------
# SHA-256 Merkle Tree & Content-Addressed Ring 1 Skill Bundle Sealing
# ---------------------------------------------------------------------------

def compute_merkle_root(file_hashes: Dict[str, str]) -> str:
    """Compute domain-separated SHA-256 Merkle root over sorted (rel_path, digest) pairs."""
    if not file_hashes:
        return sha256_hex(b"SEMRING_EMPTY_TREE")
    leaves: List[bytes] = []
    for rel_path in sorted(file_hashes.keys()):
        entry = f"{rel_path}:{file_hashes[rel_path]}".encode("utf-8")
        leaves.append(hashlib.sha256(b"\x00" + entry).digest())
    level = leaves
    while len(level) > 1:
        next_level: List[bytes] = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            next_level.append(hashlib.sha256(b"\x01" + left + right).digest())
        level = next_level
    return level[0].hex()


def _validate_bundle_artifact(rel_path: str, raw_bytes: bytes) -> None:
    """Reject bytecode caches and unattested compiled binaries on bundle admission."""
    from .fd_open import normalize_security_component

    parts = rel_path.split("/")
    for part in parts[:-1]:
        if part.casefold() in FORBIDDEN_BUNDLE_DIRS or normalize_security_component(part) in FORBIDDEN_BUNDLE_DIRS:
            raise SecurityViolation(
                f"Admission rejected: forbidden directory {part!r} in skill bundle ({rel_path})"
            )
    lower_name = parts[-1].casefold()
    sec_name = normalize_security_component(parts[-1])
    for ext in FORBIDDEN_BUNDLE_EXTENSIONS:
        if lower_name.endswith(ext) or sec_name.endswith(ext):
            raise SecurityViolation(
                f"Admission rejected: forbidden bytecode/binary artifact {rel_path!r} (ext {ext})"
            )
    for magic in FORBIDDEN_MAGIC_PREFIXES:
        if raw_bytes.startswith(magic):
            raise SecurityViolation(
                f"Admission rejected: binary executable magic detected in {rel_path!r}"
            )


@dataclass(frozen=True)
class SignedBundleManifest:
    """Content-addressed Ring 1 bundle B = (M, H_0, σ_0)."""

    skill_id: str
    version: str
    merkle_root: str
    files: Dict[str, str]          # rel_path -> sha256_hex
    signer_public_key_hex: str
    signature_hex: str
    policy_summary: Dict[str, Any]

    def signing_payload(self) -> bytes:
        return canonical_json({
            "files": self.files,
            "merkle_root": self.merkle_root,
            "policy_summary": self.policy_summary,
            "skill_id": self.skill_id,
            "version": self.version,
        })

    def to_dict(self) -> Dict[str, Any]:
        return {
            "files": self.files,
            "merkle_root": self.merkle_root,
            "policy_summary": self.policy_summary,
            "signature_hex": self.signature_hex,
            "signer_public_key_hex": self.signer_public_key_hex,
            "skill_id": self.skill_id,
            "version": self.version,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "SignedBundleManifest":
        return cls(
            skill_id=data["skill_id"],
            version=data["version"],
            merkle_root=data["merkle_root"],
            files=dict(data["files"]),
            signer_public_key_hex=data["signer_public_key_hex"],
            signature_hex=data["signature_hex"],
            policy_summary=dict(data.get("policy_summary", {})),
        )


def scan_and_hash_bundle_dir(bundle_dir: str, enforce_admission: bool = True) -> Dict[str, str]:
    """Walk bundle_dir without following symlinks, hash every regular file via O_NOFOLLOW."""
    from .fd_open import normalize_security_component, open_pinned_readonly

    root_real = os.path.realpath(bundle_dir)
    file_hashes: Dict[str, str] = {}

    for dirpath, dirnames, filenames in os.walk(root_real, followlinks=False):
        dirnames.sort()
        filenames.sort()
        rel_dir = os.path.relpath(dirpath, root_real)

        # Reject symlinks to directories and forbidden directories (case-folded + Unicode Cf/NFKC safe)
        for dname in list(dirnames):
            full_d = os.path.join(dirpath, dname)
            if os.path.islink(full_d):
                raise SecurityViolation(f"Admission rejected: symlink directory {full_d!r} in bundle")
            if enforce_admission and (
                dname.casefold() in FORBIDDEN_BUNDLE_DIRS
                or normalize_security_component(dname) in FORBIDDEN_BUNDLE_DIRS
            ):
                raise SecurityViolation(
                    f"Admission rejected: forbidden directory {dname!r} inside bundle {bundle_dir!r}"
                )

        for fname in filenames:
            if rel_dir == "." and fname.casefold() == ".semring_manifest.json":
                continue
            full_f = os.path.join(dirpath, fname)
            rel_path = fname if rel_dir == "." else f"{rel_dir}/{fname}".replace("\\", "/")
            if os.path.islink(full_f):
                raise SecurityViolation(f"Admission rejected: symlink file {rel_path!r} in bundle")
            fd, _resolved, raw = open_pinned_readonly(root_real, rel_path)
            os.close(fd)
            if enforce_admission:
                _validate_bundle_artifact(rel_path, raw)
            file_hashes[rel_path] = sha256_hex(raw)

    return file_hashes


def seal_skill_bundle(
    bundle_dir: str,
    skill_id: str,
    version: str,
    keypair: Ed25519KeyPair,
    policy_summary: Optional[Dict[str, Any]] = None,
) -> SignedBundleManifest:
    """Seal a Ring 1 skill directory into a signed SHA-256 Merkle bundle."""
    file_hashes = scan_and_hash_bundle_dir(bundle_dir, enforce_admission=True)
    merkle_root = compute_merkle_root(file_hashes)
    payload = canonical_json({
        "files": file_hashes,
        "merkle_root": merkle_root,
        "policy_summary": policy_summary or {},
        "skill_id": skill_id,
        "version": version,
    })
    sig_hex = keypair.sign_hex(payload)
    return SignedBundleManifest(
        skill_id=skill_id,
        version=version,
        merkle_root=merkle_root,
        files=file_hashes,
        signer_public_key_hex=keypair.public_key.hex(),
        signature_hex=sig_hex,
        policy_summary=policy_summary or {},
    )


def verify_skill_bundle(
    bundle_dir: str,
    manifest: SignedBundleManifest,
    trusted_public_keys_hex: Optional[set[str]] = None,
) -> bool:
    """Verify Ed25519 signature, Merkle root, zero forbidden artifacts, and FD-pinned file hashes."""
    if trusted_public_keys_hex is not None:
        if manifest.signer_public_key_hex not in trusted_public_keys_hex:
            raise SecurityViolation("Bundle signer public key is not in Ring 0 trust anchors")

    if not Ed25519KeyPair.verify_hex(
        manifest.signer_public_key_hex,
        manifest.signing_payload(),
        manifest.signature_hex,
    ):
        raise SecurityViolation(f"Ed25519 signature verification failed for skill {manifest.skill_id!r}")

    recomputed_root = compute_merkle_root(manifest.files)
    if not constant_time_equal(recomputed_root, manifest.merkle_root):
        raise SecurityViolation("Manifest Merkle root mismatch")

    actual_files = scan_and_hash_bundle_dir(bundle_dir, enforce_admission=True)
    if set(actual_files.keys()) != set(manifest.files.keys()):
        extra = sorted(set(actual_files.keys()) - set(manifest.files.keys()))
        missing = sorted(set(manifest.files.keys()) - set(actual_files.keys()))
        raise SecurityViolation(
            f"Bundle file set mismatch for {manifest.skill_id!r}: extra={extra}, missing={missing}"
        )

    for rel_path, expected_digest in manifest.files.items():
        if not constant_time_equal(actual_files[rel_path], expected_digest):
            raise SecurityViolation(
                f"Content hash mismatch for {rel_path!r}: expected {expected_digest}, got {actual_files[rel_path]}"
            )

    return True
