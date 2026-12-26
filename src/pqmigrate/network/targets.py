"""Parse explicit audit targets. Never expands CIDR ranges or port ranges."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

MAX_TARGETS = 256
MAX_TARGETS_FILE_BYTES = 64 * 1024
MAX_HOST_LENGTH = 253
_HOST = re.compile(r"^[A-Za-z0-9._:-]+$")
_SCHEMES = {"tls": "tls", "https": "tls", "ssh": "ssh"}


class TargetError(ValueError):
    """The target string is not a single explicit host."""


@dataclass(frozen=True)
class Target:
    host: str
    port: int
    protocol: str  # "tls" or "ssh"
    raw: str

    @property
    def location(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{self.protocol}://{host}:{self.port}"

    @property
    def server_hostname(self) -> str | None:
        try:
            ipaddress.ip_address(self.host)
        except ValueError:
            return self.host
        return None


def parse_target(text: str, default_protocol: str = "tls") -> Target:
    raw = text.strip()
    if not raw:
        raise TargetError("empty target")
    if any(token in raw for token in (",", "*", "?", " ")):
        raise TargetError("CIDR ranges, wildcards and lists are not allowed")
    host_part = raw.split("://", 1)[-1]
    if "/" in host_part.rstrip("/"):
        raise TargetError("CIDR ranges, wildcards and lists are not allowed")
    protocol = default_protocol
    hostport = raw
    if "://" in raw:
        parts = urlsplit(raw)
        scheme = parts.scheme.lower()
        if scheme not in _SCHEMES:
            raise TargetError("scheme must be tls, https or ssh")
        if parts.path not in {"", "/"} or parts.query or parts.fragment or parts.username:
            raise TargetError("target must be a host, not a URL path")
        protocol = _SCHEMES[scheme]
        hostport = parts.netloc
        if not hostport:
            raise TargetError("missing host")
    host, port = _split_host_port(hostport, protocol)
    return Target(host, port, protocol, raw)


def _split_host_port(hostport: str, protocol: str) -> tuple[str, int]:
    default_port = 22 if protocol == "ssh" else 443
    if hostport.startswith("["):
        end = hostport.find("]")
        if end < 0:
            raise TargetError("unclosed IPv6 address")
        host = hostport[1:end]
        rest = hostport[end + 1 :]
        if rest:
            if not rest.startswith(":") or not rest[1:].isdigit():
                raise TargetError("invalid IPv6 port")
            port = int(rest[1:])
        else:
            port = default_port
    elif hostport.count(":") == 1:
        host, port_text = hostport.split(":")
        if not port_text.isdigit():
            raise TargetError("port ranges are not allowed")
        port = int(port_text)
    elif hostport.count(":") > 1:
        try:
            ipaddress.IPv6Address(hostport)
        except ValueError:
            raise TargetError("invalid host") from None
        host, port = hostport, default_port
    else:
        host, port = hostport, default_port
    host = host.strip(".").lower()
    if not host or len(host) > MAX_HOST_LENGTH or not _HOST.fullmatch(host):
        raise TargetError("invalid host")
    if host.startswith("-") or ".." in host:
        raise TargetError("invalid host")
    if not 1 <= port <= 65535:
        raise TargetError("port must be between 1 and 65535")
    return host, port


def load_targets_file(path: Path) -> list[str]:
    data = path.read_bytes()
    if len(data) > MAX_TARGETS_FILE_BYTES:
        raise TargetError("targets file is larger than 64 KiB")
    lines = []
    for raw in data.decode("utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if line:
            lines.append(line)
    return lines


def collect_targets(
    cli_targets: tuple[str, ...],
    targets_file: Path | None,
    default_protocol: str,
) -> list[Target]:
    texts = list(cli_targets)
    if targets_file is not None:
        texts.extend(load_targets_file(targets_file))
    if not texts:
        raise TargetError("no targets given")
    if len(texts) > MAX_TARGETS:
        raise TargetError(f"at most {MAX_TARGETS} targets")
    seen: dict[str, Target] = {}
    for text in texts:
        target = parse_target(text, default_protocol)
        seen.setdefault(target.location, target)
    return list(seen.values())
