"""Audit explicit TLS and SSH endpoints and return a ScanResult."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed

from pqmigrate.model import Finding
from pqmigrate.network.findings import ssh_findings, tls_findings
from pqmigrate.network.io import ProbeError
from pqmigrate.network.ssh import probe_ssh
from pqmigrate.network.targets import Target
from pqmigrate.network.tls import probe_tls
from pqmigrate.scan.result import MAX_FINDINGS, ScanResult

DEFAULT_TIMEOUT = 5.0
DEFAULT_CONCURRENCY = 8
MAX_CONCURRENCY = 32


def _audit_one(target: Target, timeout: float) -> tuple[list[Finding], tuple[str, str] | None]:
    try:
        if target.protocol == "ssh":
            observation = probe_ssh(target.host, target.port, timeout)
            return ssh_findings(observation, target.location), None
        observation = probe_tls(target.host, target.port, timeout, target.server_hostname)
        return tls_findings(observation, target.location), None
    except ProbeError as error:
        return [], (target.location, error.reason)
    except Exception:  # noqa: BLE001 - one bad endpoint must not end the run
        return [], (target.location, "protocol_error")


def audit_report(
    targets: list[Target],
    *,
    timeout: float = DEFAULT_TIMEOUT,
    concurrency: int = DEFAULT_CONCURRENCY,
) -> ScanResult:
    timeout = min(max(timeout, 0.1), 60.0)
    workers = min(max(concurrency, 1), MAX_CONCURRENCY, max(len(targets), 1))
    findings: list[Finding] = []
    skipped: list[tuple[str, str]] = []
    scanned = 0
    reasons: dict[str, int] = {}
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(_audit_one, target, timeout): target for target in targets}
        results = []
        for future in as_completed(futures):
            results.append((futures[future].location, future.result()))
    for _location, (items, skip) in sorted(results, key=lambda item: item[0]):
        if skip is not None:
            skipped.append(skip)
            reasons[skip[1]] = reasons.get(skip[1], 0) + 1
            continue
        scanned += 1
        findings.extend(items)
    findings.sort(
        key=lambda item: (item.location.path, item.location.line or 0, item.rule_id, item.id)
    )
    listed = findings[:MAX_FINDINGS]
    dropped = findings[MAX_FINDINGS:]
    not_shown: dict[str, int] = {}
    for item in dropped:
        not_shown[item.severity] = not_shown.get(item.severity, 0) + 1
    return ScanResult(
        listed,
        scanned,
        dict(sorted(reasons.items())),
        tuple(skipped),
        findings_not_shown=len(dropped),
        not_shown_severities=dict(sorted(not_shown.items())),
        item_noun="endpoint",
    )
