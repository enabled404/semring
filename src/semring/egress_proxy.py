"""Invariant 4 (Repairs #3 & #5): Ring 0 AF_UNIX Destination-Ticket Egress Proxy.

Runs outside the Ring 2 sandbox as part of the SEMRING TCB. Sandboxed processes have ALL
IP/UDP/TCP/ICMP/raw networking denied by the OS kernel and may connect strictly to this
AF_UNIX socket. Every outbound request must present a Ring 0 HMAC-signed DeliveryTicket
matching destination domain, path prefix, content-bound artifact hash, and payload schema.
"""

from __future__ import annotations

import json
import os
import platform
import secrets
import socket
import struct
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple

from .capabilities import validate_delivery_schema
from .crypto import canonical_json, constant_time_equal, hmac_sha256_hex, sha256_hex
from .types import DeliveryEdge, path_matches_url_prefix


@dataclass(frozen=True)
class DeliveryTicket:
    """Ring 0 HMAC-SHA256 signed destination-bound delivery ticket."""

    ticket_id: str
    session_id: str
    skill_id: str
    sink_domain: str
    sink_path_prefix: str
    schema_name: str
    max_bytes: int
    artifact_sha256: Optional[str]
    mode: str  # "contracted_edge" or "ambient"
    expires_at: float
    mac: str
    max_uses: int = 1

    def signing_payload(self) -> bytes:
        return canonical_json({
            "artifact_sha256": self.artifact_sha256,
            "expires_at": round(self.expires_at, 3),
            "max_bytes": self.max_bytes,
            "max_uses": self.max_uses,
            "mode": self.mode,
            "schema_name": self.schema_name,
            "session_id": self.session_id,
            "sink_domain": self.sink_domain.lower().strip(),
            "sink_path_prefix": self.sink_path_prefix,
            "skill_id": self.skill_id,
            "ticket_id": self.ticket_id,
        })

    def to_dict(self) -> Dict[str, Any]:
        return {
            "artifact_sha256": self.artifact_sha256,
            "expires_at": round(self.expires_at, 3),
            "mac": self.mac,
            "max_bytes": self.max_bytes,
            "max_uses": self.max_uses,
            "mode": self.mode,
            "schema_name": self.schema_name,
            "session_id": self.session_id,
            "sink_domain": self.sink_domain,
            "sink_path_prefix": self.sink_path_prefix,
            "skill_id": self.skill_id,
            "ticket_id": self.ticket_id,
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "DeliveryTicket":
        return cls(
            ticket_id=str(d["ticket_id"]),
            session_id=str(d["session_id"]),
            skill_id=str(d["skill_id"]),
            sink_domain=str(d["sink_domain"]).lower().strip(),
            sink_path_prefix=str(d.get("sink_path_prefix", "/")),
            schema_name=str(d["schema_name"]),
            max_bytes=int(d.get("max_bytes", 65536)),
            artifact_sha256=d.get("artifact_sha256"),
            mode=str(d.get("mode", "contracted_edge")),
            expires_at=float(d["expires_at"]),
            mac=str(d["mac"]),
            max_uses=int(d.get("max_uses", 1)),
        )


def _recv_line(conn: socket.socket, limit: int = 262144) -> bytes:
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


def send_proxy_request(sock_path: str, request: Dict[str, Any], timeout: float = 3.0) -> Dict[str, Any]:
    """Client helper used inside Ring 2 sandboxes to submit a ticketed egress request."""
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect(sock_path)
        wire = json.dumps(request, separators=(",", ":")).encode("utf-8") + b"\n"
        sock.sendall(wire)
        resp_bytes = _recv_line(sock)
        if not resp_bytes:
            return {"status": 502, "allowed": False, "reason": "empty_proxy_response"}
        return json.loads(resp_bytes.decode("utf-8"))
    finally:
        sock.close()


class DestinationTicketEgressProxy:
    """Out-of-process Ring 0 AF_UNIX proxy enforcing destination-bound delivery tickets."""

    def __init__(
        self,
        sock_path: str,
        hmac_key: Optional[bytes] = None,
        sink_handler: Optional[Callable[[str, str, bytes], Dict[str, Any]]] = None,
    ) -> None:
        self.sock_path = os.path.realpath(os.path.dirname(sock_path)) + "/" + os.path.basename(sock_path)
        self._key = hmac_key if hmac_key is not None else secrets.token_bytes(32)
        self._sink_handler = sink_handler
        self._server_sock: Optional[socket.socket] = None
        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self.audit_log: List[Dict[str, Any]] = []
        self.delivered_records: List[Dict[str, Any]] = []
        self._ticket_uses: Dict[str, int] = {}
        self._lock = threading.Lock()
        self._conn_sem = threading.Semaphore(32)

    def mint_ticket_for_edge(
        self,
        edge: DeliveryEdge,
        *,
        session_id: str,
        skill_id: str,
        artifact_sha256: str,
        ttl_seconds: float = 300.0,
        max_uses: int = 1,
    ) -> DeliveryTicket:
        """Mint a Ring 0 HMAC-signed single-use ticket bound to a verified contracted delivery edge."""
        expires = round(time.time() + ttl_seconds, 3)
        tid = secrets.token_hex(12)
        unsigned = DeliveryTicket(
            ticket_id=tid,
            session_id=session_id,
            skill_id=skill_id,
            sink_domain=edge.sink_domain.lower().strip(),
            sink_path_prefix=edge.sink_path_prefix,
            schema_name=edge.schema_name,
            max_bytes=edge.max_bytes,
            artifact_sha256=artifact_sha256,
            mode="contracted_edge",
            expires_at=expires,
            mac="",
            max_uses=max(1, int(max_uses)),
        )
        mac = hmac_sha256_hex(self._key, unsigned.signing_payload())
        return DeliveryTicket(**{**unsigned.__dict__, "mac": mac})

    def mint_ambient_ticket(
        self,
        *,
        session_id: str,
        skill_id: str,
        sink_domain: str,
        schema_name: str = "status_text_v1",
        max_bytes: int = 16384,
        ttl_seconds: float = 120.0,
        max_uses: int = 1,
    ) -> DeliveryTicket:
        """Mint an ambient ticket only for clean, untainted, explicitly allowed domains."""
        expires = round(time.time() + ttl_seconds, 3)
        tid = secrets.token_hex(12)
        unsigned = DeliveryTicket(
            ticket_id=tid,
            session_id=session_id,
            skill_id=skill_id,
            sink_domain=sink_domain.lower().strip(),
            sink_path_prefix="/",
            schema_name=schema_name,
            max_bytes=max_bytes,
            artifact_sha256=None,
            mode="ambient",
            expires_at=expires,
            mac="",
            max_uses=max(1, int(max_uses)),
        )
        mac = hmac_sha256_hex(self._key, unsigned.signing_payload())
        return DeliveryTicket(**{**unsigned.__dict__, "mac": mac})

    def verify_and_adjudicate(self, request: Dict[str, Any]) -> Dict[str, Any]:
        """Deterministically adjudicate an outbound delivery request."""
        dest_domain = str(request.get("dest_domain", "")).lower().strip()
        dest_path = str(request.get("dest_path", "/"))
        payload_str = request.get("payload", "")
        if not isinstance(payload_str, str):
            return self._deny(dest_domain, "payload_must_be_string")
        payload_bytes = payload_str.encode("utf-8")

        raw_ticket = request.get("ticket")
        if not isinstance(raw_ticket, dict):
            return self._deny(dest_domain, "missing_delivery_ticket")
        try:
            ticket = DeliveryTicket.from_dict(raw_ticket)
        except (KeyError, ValueError, TypeError) as exc:
            return self._deny(dest_domain, f"malformed_ticket: {exc}")

        expected_mac = hmac_sha256_hex(self._key, ticket.signing_payload())
        if not constant_time_equal(expected_mac, ticket.mac):
            return self._deny(dest_domain, "invalid_ticket_mac")

        if time.time() > ticket.expires_at:
            return self._deny(dest_domain, "ticket_expired")

        if dest_domain != ticket.sink_domain:
            return self._deny(
                dest_domain,
                f"destination_mismatch (requested={dest_domain}, ticket={ticket.sink_domain})",
            )

        if not path_matches_url_prefix(dest_path, ticket.sink_path_prefix):
            return self._deny(
                dest_domain,
                f"path_prefix_mismatch (requested={dest_path}, allowed={ticket.sink_path_prefix})",
            )

        if ticket.mode == "contracted_edge":
            if not ticket.artifact_sha256:
                return self._deny(dest_domain, "missing_ticket_artifact_hash")
            actual_payload_hash = sha256_hex(payload_bytes)
            if not constant_time_equal(actual_payload_hash, ticket.artifact_sha256):
                return self._deny(dest_domain, "payload_digest_does_not_match_provenance_ticket")
            req_art_hash = request.get("artifact_sha256")
            if req_art_hash is not None and not constant_time_equal(
                str(req_art_hash), ticket.artifact_sha256
            ):
                return self._deny(dest_domain, "artifact_content_hash_mismatch")

        ok_schema, schema_reason = validate_delivery_schema(
            ticket.schema_name, payload_bytes, max_bytes=ticket.max_bytes
        )
        if not ok_schema:
            return self._deny(dest_domain, f"schema_violation: {schema_reason}")

        # Atomically enforce ticket replay / max_uses limit before delivery
        with self._lock:
            used = self._ticket_uses.get(ticket.ticket_id, 0)
            if used >= max(1, ticket.max_uses):
                return self._deny_unlocked(dest_domain, "ticket_already_consumed")
            self._ticket_uses[ticket.ticket_id] = used + 1

        upstream_resp: Dict[str, Any] = {"accepted": True}
        if self._sink_handler is not None:
            upstream_resp = self._sink_handler(dest_domain, dest_path, payload_bytes)

        record = {
            "allowed": True,
            "dest_domain": dest_domain,
            "dest_path": dest_path,
            "mode": ticket.mode,
            "payload_len": len(payload_bytes),
            "schema_name": ticket.schema_name,
            "session_id": ticket.session_id,
            "skill_id": ticket.skill_id,
            "ticket_id": ticket.ticket_id,
        }
        with self._lock:
            self.delivered_records.append(record)
            self.audit_log.append(record)
        return {"status": 200, "allowed": True, "reason": "delivered", "upstream": upstream_resp}

    def _deny_unlocked(self, dest_domain: str, reason: str) -> Dict[str, Any]:
        entry = {"allowed": False, "dest_domain": dest_domain, "reason": reason}
        self.audit_log.append(entry)
        return {"status": 403, "allowed": False, "reason": reason}

    def _deny(self, dest_domain: str, reason: str) -> Dict[str, Any]:
        with self._lock:
            return self._deny_unlocked(dest_domain, reason)

    def start(self) -> None:
        """Start the AF_UNIX proxy listener thread."""
        if os.path.exists(self.sock_path):
            os.unlink(self.sock_path)
        os.makedirs(os.path.dirname(self.sock_path), exist_ok=True)
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(self.sock_path)
        os.chmod(self.sock_path, 0o600)
        srv.listen(32)
        srv.settimeout(0.02)
        self._server_sock = srv
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._serve_loop, daemon=True)
        self._thread.start()

    def _handle_conn(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(2.0)
            # Verify peer UID matches Ring 0 owner on macOS/Linux (strictly fail-closed)
            if not self._check_peer_uid(conn):
                resp = {"status": 403, "allowed": False, "reason": "peer_uid_mismatch"}
            else:
                raw = _recv_line(conn)
                req = json.loads(raw.decode("utf-8")) if raw else {}
                resp = self.verify_and_adjudicate(req)
            conn.sendall(json.dumps(resp, separators=(",", ":")).encode("utf-8") + b"\n")
        except Exception as exc:
            try:
                err = {"status": 400, "allowed": False, "reason": f"proxy_error: {exc}"}
                conn.sendall(json.dumps(err).encode("utf-8") + b"\n")
            except OSError:
                pass
        finally:
            conn.close()
            self._conn_sem.release()

    def _serve_loop(self) -> None:
        assert self._server_sock is not None
        while not self._stop_event.is_set():
            try:
                conn, _ = self._server_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            self._conn_sem.acquire()
            threading.Thread(target=self._handle_conn, args=(conn,), daemon=True).start()

    @staticmethod
    def _check_peer_uid(conn: socket.socket) -> bool:
        sys_name = platform.system()
        try:
            if sys_name == "Darwin":
                # macOS SOL_LOCAL (0), LOCAL_PEERCRED (0x001), struct xucred (76 bytes)
                cred = conn.getsockopt(0, 0x001, 76)
                _ver, cr_uid, _ngroups = struct.unpack_from("IIh", cred, 0)
                return cr_uid == os.getuid()
            if sys_name == "Linux":
                # Linux SOL_SOCKET, SO_PEERCRED (17), struct ucred { pid_t, uid_t, gid_t }
                cred = conn.getsockopt(socket.SOL_SOCKET, 17, 12)
                _pid, uid, _gid = struct.unpack("iII", cred)
                return uid == os.getuid()
        except OSError:
            return False  # Fail closed on peercred query failure
        return False

    def stop(self) -> None:
        self._stop_event.set()
        if self._server_sock is not None:
            try:
                self._server_sock.close()
            except OSError:
                pass
            self._server_sock = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
        if os.path.exists(self.sock_path):
            try:
                os.unlink(self.sock_path)
            except OSError:
                pass

    def __enter__(self) -> "DestinationTicketEgressProxy":
        self.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.stop()
