"""Bounded socket helpers for the network auditor."""

from __future__ import annotations

import socket
import threading
import time

MAX_READ_BYTES = 256 * 1024


class ProbeError(Exception):
    """A single endpoint could not be audited. The reason is a short skip code."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def deadline_after(timeout: float) -> float:
    return time.monotonic() + timeout


def remaining(deadline: float) -> float:
    left = deadline - time.monotonic()
    if left <= 0:
        raise ProbeError("timeout")
    return left


class LimitedSocket:
    """A TCP socket bounded by one wall-clock deadline and a byte cap."""

    def __init__(
        self,
        sock: socket.socket,
        deadline: float,
        limit: int = MAX_READ_BYTES,
        *,
        family: int = socket.AF_INET,
        sockaddr: tuple = (),
    ) -> None:
        self.sock = sock
        self.deadline = deadline
        self.limit = limit
        self.read_bytes = 0
        self.family = family
        self.sockaddr = sockaddr
        self._arm()

    def _arm(self) -> None:
        self.sock.settimeout(remaining(self.deadline))

    def sendall(self, data: bytes) -> None:
        self._arm()
        try:
            self.sock.sendall(data)
        except TimeoutError as error:
            raise ProbeError("timeout") from error
        except OSError as error:
            raise ProbeError("connect_error") from error

    def recv(self, size: int) -> bytes:
        remaining_bytes = self.limit - self.read_bytes
        if remaining_bytes <= 0:
            raise ProbeError("read_limit")
        self._arm()
        try:
            chunk = self.sock.recv(min(size, remaining_bytes))
        except TimeoutError as error:
            raise ProbeError("timeout") from error
        except OSError as error:
            raise ProbeError("connect_error") from error
        self.read_bytes += len(chunk)
        return chunk

    def recv_exact(self, size: int) -> bytes:
        buf = bytearray()
        while len(buf) < size:
            chunk = self.recv(size - len(buf))
            if not chunk:
                raise ProbeError("protocol_error")
            buf.extend(chunk)
        return bytes(buf)

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


def resolve(host: str, port: int, deadline: float) -> list[tuple]:
    """Resolve HOST within the remaining deadline. getaddrinfo itself has no timeout."""
    box: list[object] = []

    def worker() -> None:
        try:
            box.append(socket.getaddrinfo(host, port, type=socket.SOCK_STREAM))
        except OSError as error:
            box.append(error)

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    thread.join(remaining(deadline))
    if thread.is_alive():
        raise ProbeError("timeout")
    if not box:
        raise ProbeError("dns_error")
    outcome = box[0]
    if isinstance(outcome, OSError):
        raise ProbeError("dns_error") from outcome
    infos = list(outcome)[:8]
    if not infos:
        raise ProbeError("dns_error")
    return infos


def connect(host: str, port: int, deadline: float) -> LimitedSocket:
    infos = resolve(host, port, deadline)
    last: Exception | None = None
    for family, socktype, proto, _canon, sockaddr in infos:
        sock = socket.socket(family, socktype, proto)
        sock.settimeout(remaining(deadline))
        try:
            sock.connect(sockaddr)
        except TimeoutError as error:
            sock.close()
            last = error
            continue
        except OSError as error:
            sock.close()
            last = error
            continue
        return LimitedSocket(sock, deadline, family=family, sockaddr=sockaddr)
    if isinstance(last, TimeoutError):
        raise ProbeError("timeout") from last
    raise ProbeError("connect_error") from last


def connect_resolved(family: int, sockaddr: tuple, deadline: float) -> socket.socket:
    """Open a second connection to an address already resolved for this endpoint."""
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(remaining(deadline))
    try:
        sock.connect(sockaddr)
    except TimeoutError as error:
        sock.close()
        raise ProbeError("timeout") from error
    except OSError as error:
        sock.close()
        raise ProbeError("connect_error") from error
    return sock


def read_until(sock: LimitedSocket, marker: bytes, limit: int) -> bytes:
    buf = bytearray()
    while marker not in buf:
        if len(buf) >= limit:
            raise ProbeError("read_limit")
        chunk = sock.recv(min(256, limit - len(buf)))
        if not chunk:
            raise ProbeError("protocol_error")
        buf.extend(chunk)
    return bytes(buf)
