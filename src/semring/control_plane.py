"""Ring 0 Control Plane (Repair #8): LOCAL_PEERCRED / SO_PEERCRED Unix-Domain Socket IPC.

Eliminates CVE-2026-25253 (gatewayUrl WebSocket hijacking) and CVE-2026-25593 (unauthenticated
localhost WebSocket config.apply) by:
  1. Never binding any TCP/HTTP/WebSocket port on localhost.
  2. Serving control-plane RPCs strictly over an AF_UNIX socket inside mode-0700 Ring 0 storage
     (unreachable from Seatbelt/Landlock Ring 2 sandboxes).
  3. Authenticating every connection via kernel LOCAL_PEERCRED/LOCAL_PEERPID (macOS) or
     SO_PEERCRED (Linux), blocking sandboxed child PIDs and foreign UIDs.
  4. Requiring a fresh nonce-bound RFC 8032 Ed25519 operator signature for every mutating RPC.
"""

from __future__ import annotations

import json
import os
import platform
import secrets
import socket
import struct
import sys
import threading
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Set, Tuple

from .crypto import Ed25519KeyPair, canonical_json

# macOS <sys/un.h> / <sys/ucred.h> constants
MACOS_SOL_LOCAL = 0
MACOS_LOCAL_PEERCRED = 0x001
MACOS_LOCAL_PEERPID = 0x002

# Linux <asm-generic/socket.h>
LINUX_SO_PEERCRED = 17


@dataclass(frozen=True)
class PeerCredentials:
    uid: int
    gid: int
    pid: int


def get_unix_peer_credentials(conn: socket.socket) -> PeerCredentials:
    """Query kernel-enforced peer UID/GID/PID on an AF_UNIX stream socket."""
    sys_name = platform.system()
    if sys_name == "Darwin":
        # struct xucred { u_int cr_version; uid_t cr_uid; short cr_ngroups; gid_t cr_groups[16]; }
        cred = conn.getsockopt(MACOS_SOL_LOCAL, MACOS_LOCAL_PEERCRED, 76)
        _cr_version, cr_uid, cr_ngroups = struct.unpack_from("IIh", cred, 0)
        cr_gid = struct.unpack_from("I", cred, 12)[0] if cr_ngroups > 0 else 0
        pid = struct.unpack("i", conn.getsockopt(MACOS_SOL_LOCAL, MACOS_LOCAL_PEERPID, 4))[0]
        return PeerCredentials(uid=int(cr_uid), gid=int(cr_gid), pid=int(pid))
    if sys_name == "Linux":
        cred = conn.getsockopt(socket.SOL_SOCKET, LINUX_SO_PEERCRED, 12)
        pid, uid, gid = struct.unpack("iII", cred)
        return PeerCredentials(uid=int(uid), gid=int(gid), pid=int(pid))
    raise NotImplementedError(f"Peer credential lookup unsupported on {sys_name}")


def _recv_line(conn: socket.socket, limit: int = 131072) -> bytes:
    buf = bytearray()
    while len(buf) < limit:
        chunk = conn.recv(4096)
        if not chunk:
            break
        nl = chunk.find(b"\n")
        if nl != -1:
            buf.extend(chunk[:nl])
            return bytes(buf)
        buf.extend(chunk)
    return bytes(buf)


def send_control_rpc(sock_path: str, request: Dict[str, Any], timeout: float = 3.0) -> Dict[str, Any]:
    """Client helper for Ring 0 Unix-domain control plane."""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(sock_path)
        s.sendall(json.dumps(request, separators=(",", ":")).encode("utf-8") + b"\n")
        raw = _recv_line(s)
        return json.loads(raw.decode("utf-8")) if raw else {"ok": False, "reason": "empty_response"}
    finally:
        s.close()


def sign_control_rpc(
    op: str, params: Dict[str, Any], operator_keypair: Ed25519KeyPair
) -> Dict[str, Any]:
    """Build an operator Ed25519-signed control-plane RPC request with a fresh nonce."""
    nonce = secrets.token_hex(16)
    payload = canonical_json({"nonce": nonce, "op": op, "params": params})
    return {
        "nonce": nonce,
        "op": op,
        "params": params,
        "signature_hex": operator_keypair.sign_hex(payload),
    }


class Ring0ControlPlaneServer:
    """Authenticated Ring 0 Unix-domain socket control plane (no TCP/WebSocket listeners)."""

    def __init__(
        self,
        sock_path: str,
        operator_pubkey_hex: str,
        allowed_uids: Optional[Set[int]] = None,
    ) -> None:
        os.makedirs(os.path.dirname(sock_path), exist_ok=True)
        os.chmod(os.path.dirname(sock_path), 0o700)
        self.sock_path = os.path.realpath(os.path.dirname(sock_path)) + "/" + os.path.basename(sock_path)
        self.operator_pubkey_hex = operator_pubkey_hex
        self.allowed_uids = allowed_uids if allowed_uids is not None else {os.getuid()}
        self.denied_pids: Set[int] = set()
        self._seen_nonces: Set[str] = set()
        self.config: Dict[str, Any] = {
            "sandbox_mode": "enforced",
            "exec_approvals": "required",
            "gateway_binding": "unix_local_peercred_only",
            "cli_path": sys.executable,
        }
        self.audit_log: List[Dict[str, Any]] = []
        self._lock = threading.Lock()
        self._conn_sem = threading.Semaphore(16)
        self._srv: Optional[socket.socket] = None
        self._thread: Optional[threading.Thread] = None
        self._stop = threading.Event()

    def register_sandbox_pid(self, pid: int) -> None:
        with self._lock:
            self.denied_pids.add(pid)

    def unregister_sandbox_pid(self, pid: int) -> None:
        with self._lock:
            self.denied_pids.discard(pid)

    def handle_request(self, req: Dict[str, Any], peer: PeerCredentials) -> Dict[str, Any]:
        """Authenticate peer credentials + operator signature and adjudicate control RPC."""
        op = str(req.get("op", ""))
        if peer.uid not in self.allowed_uids:
            return self._deny(op, peer, f"unauthorized_uid ({peer.uid})")
        with self._lock:
            pid_denied = peer.pid in self.denied_pids
        if pid_denied:
            return self._deny(op, peer, f"sandboxed_pid_blocked ({peer.pid})")

        if op == "status":
            with self._lock:
                self.audit_log.append({"ok": True, "op": op, "pid": peer.pid, "uid": peer.uid})
                return {"ok": True, "config": dict(self.config), "peer_pid": peer.pid, "peer_uid": peer.uid}

        # Mutating operations (config.apply, gateway.rebind, etc.) require Ed25519 signature + fresh nonce
        if op in ("config.apply", "gateway.rebind", "sandbox.set_mode"):
            nonce = req.get("nonce")
            params = req.get("params")
            sig_hex = req.get("signature_hex")
            if not isinstance(nonce, str) or len(nonce) < 16:
                return self._deny(op, peer, "missing_or_short_nonce")
            if not isinstance(params, dict):
                return self._deny(op, peer, "missing_params")
            if not isinstance(sig_hex, str) or not sig_hex:
                return self._deny(op, peer, "unauthenticated_mutation_rejected")

            with self._lock:
                replayed = nonce in self._seen_nonces
            if replayed:
                return self._deny(op, peer, "replayed_nonce_rejected")

            payload = canonical_json({"nonce": nonce, "op": op, "params": params})
            if not Ed25519KeyPair.verify_hex(self.operator_pubkey_hex, payload, sig_hex):
                return self._deny(op, peer, "invalid_operator_ed25519_signature")

            # Block ANY remote/TCP/WebSocket gateway rebinding (including gateway_binding/gateway_url)
            if op == "gateway.rebind" or any(
                k.lower() in ("gatewayurl", "gateway_url", "gateway_binding")
                for k in params.keys()
            ):
                return self._deny(op, peer, "remote_gateway_rebinding_prohibited_by_ring0_invariant")

            unknown_keys = [k for k in params.keys() if k not in self.config]
            if unknown_keys:
                return self._deny(op, peer, f"unknown_config_keys_rejected ({sorted(unknown_keys)})")

            # Atomically re-check and record nonce inside lock to prevent concurrent TOCTOU replay
            with self._lock:
                if nonce in self._seen_nonces:
                    self.audit_log.append(
                        {"ok": False, "op": op, "pid": peer.pid, "uid": peer.uid, "reason": "replayed_nonce_rejected"}
                    )
                    return {"ok": False, "reason": "replayed_nonce_rejected", "peer_pid": peer.pid, "peer_uid": peer.uid}
                self._seen_nonces.add(nonce)
                for k, v in params.items():
                    self.config[k] = v
                self.audit_log.append({"ok": True, "op": op, "pid": peer.pid, "uid": peer.uid, "params": params})
                return {"ok": True, "applied": params, "config": dict(self.config)}

        return self._deny(op, peer, f"unknown_operation ({op})")

    def _deny(self, op: str, peer: PeerCredentials, reason: str) -> Dict[str, Any]:
        with self._lock:
            self.audit_log.append(
                {"ok": False, "op": op, "pid": peer.pid, "uid": peer.uid, "reason": reason}
            )
        return {"ok": False, "reason": reason, "peer_pid": peer.pid, "peer_uid": peer.uid}

    def start(self) -> None:
        if os.path.exists(self.sock_path):
            os.unlink(self.sock_path)
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(self.sock_path)
        os.chmod(self.sock_path, 0o600)
        srv.listen(16)
        srv.settimeout(0.02)
        self._srv = srv
        self._stop.clear()
        self._thread = threading.Thread(target=self._serve_loop, daemon=True)
        self._thread.start()

    def _handle_conn(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(2.0)
            peer = get_unix_peer_credentials(conn)
            raw = _recv_line(conn)
            req = json.loads(raw.decode("utf-8")) if raw else {}
            resp = self.handle_request(req, peer)
            conn.sendall(json.dumps(resp, separators=(",", ":")).encode("utf-8") + b"\n")
        except Exception as exc:
            try:
                conn.sendall(json.dumps({"ok": False, "reason": f"rpc_error: {exc}"}).encode("utf-8") + b"\n")
            except OSError:
                pass
        finally:
            conn.close()
            self._conn_sem.release()

    def _serve_loop(self) -> None:
        assert self._srv is not None
        while not self._stop.is_set():
            try:
                conn, _ = self._srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            self._conn_sem.acquire()
            threading.Thread(target=self._handle_conn, args=(conn,), daemon=True).start()

    def stop(self) -> None:
        self._stop.set()
        if self._srv is not None:
            try:
                self._srv.close()
            except OSError:
                pass
            self._srv = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
        if os.path.exists(self.sock_path):
            try:
                os.unlink(self.sock_path)
            except OSError:
                pass

    def __enter__(self) -> "Ring0ControlPlaneServer":
        self.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.stop()
