"""Stable finding schema shared by detectors and reports."""

from dataclasses import dataclass
from typing import Literal

Family = Literal["kex", "signature", "cipher", "hash", "cert", "key"]
Lane = Literal["forge_later", "harvest_now_decrypt_later"]
Severity = Literal["high", "medium", "low", "info"]
QuantumStatus = Literal["broken_by_shor", "weakened_by_grover", "pq_safe", "hybrid", "unknown"]
Confidence = Literal["high", "medium", "low"]
EvidenceKind = Literal[
    "source",
    "pem_key",
    "der_key",
    "openssh_key",
    "x509_certificate",
    "cbom",
    "signature_file",
    "tls_handshake",
    "ssh_kexinit",
]
PathKind = Literal["product", "test", "fixture"]

MAX_SNIPPET_LENGTH = 120


@dataclass(frozen=True)
class Location:
    """A relative path and optional one-based source line.

    Snippets, if used, must be fixed detector text, never copied from the input.
    """

    path: str
    line: int | None = None
    snippet: str | None = None

    def __post_init__(self) -> None:
        if self.snippet is not None and len(self.snippet) > MAX_SNIPPET_LENGTH:
            raise ValueError(f"snippets must be at most {MAX_SNIPPET_LENGTH} characters")


@dataclass(frozen=True)
class Finding:
    id: str
    rule_id: str
    algorithm: str
    family: Family
    lane: Lane | None
    severity: Severity
    quantum_status: QuantumStatus
    location: Location
    confidence: Confidence
    evidence_kind: EvidenceKind
    fix: str | None
    source_ids: tuple[str, ...]
    key_size_bits: int | None = None
    expires_at: str | None = None
    certificate_signature_algorithm: str | None = None
    path_kind: PathKind = "product"
    certificate_role: str | None = None
