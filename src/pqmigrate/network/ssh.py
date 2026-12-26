"""Read-only SSH banner and SSH_MSG_KEXINIT inspection. No authentication."""

from __future__ import annotations

import os
from dataclasses import dataclass

from pqmigrate.network.io import ProbeError, connect, deadline_after, read_until

_MAX_BANNER = 8 * 1024
_MAX_PACKET = 35_000
_CLIENT_BANNER = b"SSH-2.0-pqmigrate_audit\r\n"


@dataclass(frozen=True)
class SshObservation:
    banner: str
    kex_algorithms: tuple[str, ...]
    host_key_algorithms: tuple[str, ...]
    ciphers: tuple[str, ...]
    macs: tuple[str, ...]


def _name_list(payload: bytes, offset: int) -> tuple[tuple[str, ...], int]:
    if offset + 4 > len(payload):
        raise ProbeError("protocol_error")
    size = int.from_bytes(payload[offset : offset + 4], "big")
    end = offset + 4 + size
    if size > 32_768 or end > len(payload):
        raise ProbeError("protocol_error")
    text = payload[offset + 4 : end].decode("ascii", "replace")
    names = tuple(item for item in text.split(",") if item)[:64]
    return names, end


def parse_kexinit(payload: bytes) -> SshObservation:
    if not payload or payload[0] != 20 or len(payload) < 17:
        raise ProbeError("protocol_error")
    offset = 17
    lists = []
    for _ in range(4):
        names, offset = _name_list(payload, offset)
        lists.append(names)
    # Skip the remaining name-lists; they are not needed for the inventory.
    return SshObservation("", lists[0], lists[1], lists[2], lists[3])


def _read_packet(sock) -> bytes:
    header = sock.recv_exact(4)
    length = int.from_bytes(header, "big")
    if length < 2 or length > _MAX_PACKET:
        raise ProbeError("protocol_error")
    rest = sock.recv_exact(length)
    padding = rest[0]
    if padding >= length:
        raise ProbeError("protocol_error")
    return rest[1 : length - padding]


def probe_ssh(host: str, port: int, timeout: float) -> SshObservation:
    sock = connect(host, port, deadline_after(timeout))
    try:
        banner_bytes = read_until(sock, b"\n", _MAX_BANNER)
        # Some servers send extra lines before the identification string.
        skipped = 0
        while not banner_bytes.startswith(b"SSH-"):
            skipped += 1
            if skipped > 16:
                raise ProbeError("ssh_error")
            banner_bytes = read_until(sock, b"\n", _MAX_BANNER)
        banner = banner_bytes.decode("ascii", "replace").strip()
        if not banner.startswith("SSH-"):
            raise ProbeError("ssh_error")
        sock.sendall(_CLIENT_BANNER)
        payload = _read_packet(sock)
        # Ignore a server KEXINIT that arrived before we sent ours only if needed;
        # most servers send KEXINIT after the client banner.
        if payload and payload[0] != 20:
            payload = _read_packet(sock)
        observation = parse_kexinit(payload)
        return SshObservation(
            banner,
            observation.kex_algorithms,
            observation.host_key_algorithms,
            observation.ciphers,
            observation.macs,
        )
    finally:
        sock.close()


def build_kexinit(
    kex: tuple[str, ...],
    host_keys: tuple[str, ...],
    ciphers: tuple[str, ...],
    macs: tuple[str, ...],
) -> bytes:
    """Build an unencrypted SSH_MSG_KEXINIT packet. Used by tests and the mock server."""

    def nlist(items: tuple[str, ...]) -> bytes:
        blob = ",".join(items).encode("ascii")
        return len(blob).to_bytes(4, "big") + blob

    payload = (
        bytes([20])
        + os.urandom(16)
        + nlist(kex)
        + nlist(host_keys)
        + nlist(ciphers)
        + nlist(ciphers)
        + nlist(macs)
        + nlist(macs)
        + nlist(())
        + nlist(())
        + nlist(())
        + nlist(())
        + b"\x00"
        + (0).to_bytes(4, "big")
    )
    padding = 8 - ((len(payload) + 5) % 8)
    if padding < 4:
        padding += 8
    packet = bytes([padding]) + payload + os.urandom(padding)
    return len(packet).to_bytes(4, "big") + packet
