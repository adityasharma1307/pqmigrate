"""Bounded socket helpers for the network auditor."""

from __future__ import annotations

import socket

MAX_READ_BYTES = 256 * 1024


class ProbeError(Exception):
    """A single endpoint could not be audited. The reason is a short skip code."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class LimitedSocket:
    """A TCP socket with a timeout and a cap on bytes read."""

    def __init__(self, sock: socket.socket, timeout: float, limit: int = MAX_READ_BYTES) -> None:
        self.sock = sock
        self.timeout = timeout
        self.limit = limit
        self.read_bytes = 0
        sock.settimeout(timeout)

    def sendall(self, data: bytes) -> None:
        try:
            self.sock.sendall(data)
        except TimeoutError as error:
            raise ProbeError("timeout") from error
        except OSError as error:
            raise ProbeError("connect_error") from error

    def recv(self, size: int) -> bytes:
        remaining = self.limit - self.read_bytes
        if remaining <= 0:
            raise ProbeError("read_limit")
        try:
            chunk = self.sock.recv(min(size, remaining))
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


def connect(host: str, port: int, timeout: float) -> LimitedSocket:
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as error:
        raise ProbeError("dns_error") from error
    except OSError as error:
        raise ProbeError("dns_error") from error
    last: Exception | None = None
    for family, socktype, proto, _canon, sockaddr in infos:
        sock = socket.socket(family, socktype, proto)
        sock.settimeout(timeout)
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
        return LimitedSocket(sock, timeout)
    if isinstance(last, TimeoutError):
        raise ProbeError("timeout") from last
    raise ProbeError("connect_error") from last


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
