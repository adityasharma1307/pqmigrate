"""Load and validate rule tables shipped with the package."""

import hashlib
import re
from dataclasses import dataclass, field
from datetime import date
from functools import lru_cache
from importlib.resources import files
from typing import get_args

import yaml

from pqmigrate.model import (
    Confidence,
    EvidenceKind,
    Family,
    Finding,
    Lane,
    Location,
    QuantumStatus,
    Severity,
)


@dataclass(frozen=True)
class Source:
    title: str
    published: str
    url: str
    scope: str | None = None
    timeline: str | None = None
    publication_record: str | None = None


@dataclass(frozen=True)
class Profile:
    severity: Severity
    quantum_status: QuantumStatus
    source_ids: tuple[str, ...]
    lane: Lane | None = None
    fix: str | None = None


@dataclass(frozen=True)
class Rule:
    id: str
    algorithm: str
    family: Family
    profile: Profile

    def finding(
        self,
        path: str,
        line: int | None,
        position: int,
        evidence: EvidenceKind,
        *,
        key_size_bits: int | None = None,
        expires_at: str | None = None,
        certificate_signature_algorithm: str | None = None,
        confidence: Confidence = "high",
    ) -> Finding:
        identity = f"{self.id}\0{path}\0{line}\0{position}".encode("utf-8", "surrogatepass")
        return Finding(
            id=hashlib.sha256(identity).hexdigest(),
            rule_id=self.id,
            algorithm=self.algorithm,
            family=self.family,
            lane=self.profile.lane,
            severity=self.profile.severity,
            quantum_status=self.profile.quantum_status,
            location=Location(path, line),
            confidence=confidence,
            evidence_kind=evidence,
            fix=self.profile.fix,
            source_ids=self.profile.source_ids,
            key_size_bits=key_size_bits,
            expires_at=expires_at,
            certificate_signature_algorithm=certificate_signature_algorithm,
        )


@dataclass(frozen=True)
class Match:
    rule: Rule
    argument: re.Pattern[str] | None = None
    member: bool = False
    argument_index: int = 0
    # Matches only when the first argument is not a literal (Python): the algorithm is
    # chosen at run time.
    dynamic_argument: bool = False
    # Python only: the name of the method whose argument this call is (`key.sign(data,
    # padding.PKCS1v15(), ...)` gives "sign"; "" when it is not a method argument) must match.
    within: re.Pattern[str] | None = None
    # Fire only when a factory call's algorithm argument cannot be resolved to a known name.
    unresolved: bool = False
    # Argument is a list (TLS group strings such as "X25519:P-256"); any matching item counts.
    list_argument: bool = False


CONFIG_FORMATS = frozenset({"ssh", "tls", "openssl", "git"})


@dataclass(frozen=True)
class ConfigRule:
    """A directive-value rule for a configuration file format."""

    rule: Rule
    formats: frozenset[str]
    directives: tuple[str, ...]
    any: re.Pattern[str]
    unless: re.Pattern[str] | None = None
    requires: tuple[tuple[str, re.Pattern[str]], ...] = ()
    size_from_value: bool = False
    confidence: Confidence = "high"


@dataclass(frozen=True)
class RuleTable:
    sources: dict[str, Source]
    code: dict[str, dict[str, list[Match]]]
    assets: dict[tuple[str, Family], Rule]
    profiles: dict[str, Profile] = field(default_factory=dict)
    config: tuple[ConfigRule, ...] = ()


# Bundled YAML files that hold data other than detection rules.
DATA_FILES = frozenset(
    {
        "sources.yaml",
        "profiles.yaml",
        "plan.yaml",
        "ingest.yaml",
        "artefacts.yaml",
        "network.yaml",
    }
)


def load_data(name: str) -> object:
    """Load one of the bundled non-rule data files as plain YAML data."""
    if name not in DATA_FILES:
        raise ValueError(f"Unknown data file: {name}")
    return yaml.safe_load(files(__package__).joinpath(name).read_text("utf-8"))


@lru_cache(maxsize=1)
def load_network_rules() -> dict[str, Rule]:
    """Load the opt-in network auditor rule table. This reads YAML only; it opens no sockets."""
    data = load_data("network.yaml")
    profiles = load_rules().profiles
    if not isinstance(data, dict) or not isinstance(data.get("rules"), list):
        raise ValueError("Invalid network rule data")
    rules: dict[str, Rule] = {}
    for row in data["rules"]:
        rule = Rule(row["id"], row["algorithm"], row["family"], profiles[row["profile"]])
        if rule.id in rules or not rule.id.startswith("network."):
            raise ValueError(f"Duplicate or invalid network rule: {rule.id}")
        rules[rule.id] = rule
    return rules


@lru_cache(maxsize=1)
def load_rules() -> RuleTable:
    root = files(__package__)
    sources = {
        key: Source(**row)
        for key, row in yaml.safe_load(root.joinpath("sources.yaml").read_text("utf-8")).items()
    }
    for key, source in sources.items():
        published = source.published
        iso_date = published + "-01" if len(published) == 7 else published
        urls = (source.url, source.publication_record or source.url)
        if not all(url.startswith("https://") for url in urls) or (
            date.fromisoformat(iso_date).isoformat() != iso_date
        ):
            raise ValueError(f"Invalid citation: {key}")

    profiles = {}
    for key, row in yaml.safe_load(root.joinpath("profiles.yaml").read_text("utf-8")).items():
        source_ids = tuple(row["source_ids"])
        if not source_ids or not set(source_ids) <= sources.keys():
            raise ValueError(f"Invalid source IDs for profile: {key}")
        profile = Profile(**{**row, "source_ids": source_ids})
        if (
            profile.severity not in get_args(Severity)
            or profile.quantum_status not in get_args(QuantumStatus)
            or (profile.lane is not None and profile.lane not in get_args(Lane))
        ):
            raise ValueError(f"Invalid classification for profile: {key}")
        profiles[key] = profile

    code: dict[str, dict[str, list[Match]]] = {}
    assets: dict[tuple[str, Family], Rule] = {}
    config: list[ConfigRule] = []
    ids = set()
    for file in sorted(root.iterdir(), key=lambda entry: entry.name):
        if not file.name.endswith(".yaml") or file.name in DATA_FILES:
            continue
        for row in yaml.safe_load(file.read_text("utf-8")):
            rule = Rule(row["id"], row["algorithm"], row["family"], profiles[row["profile"]])
            if rule.id in ids or rule.family not in get_args(Family):
                raise ValueError(f"Duplicate or invalid rule: {rule.id}")
            ids.add(rule.id)
            if "config" in row:
                config.append(_config_rule(rule, row["config"]))
                continue
            if "matches" not in row:
                asset = (rule.algorithm, rule.family)
                if rule.family not in {"key", "cert"} or asset in assets:
                    raise ValueError(f"Duplicate or invalid asset rule: {rule.id}")
                assets[asset] = rule
                continue
            for language, entries in row["matches"].items():
                if (
                    language not in {"python", "javascript", "go", "java", "c", "rust"}
                    or not entries
                ):
                    raise ValueError(f"Invalid language matches for rule: {rule.id}")
                symbols = code.setdefault(language, {})
                for entry in entries:
                    if isinstance(entry, str):
                        symbols.setdefault(entry, []).append(Match(rule))
                        continue
                    argument = re.compile(entry["argument"]) if "argument" in entry else None
                    dynamic = entry.get("dynamic_argument", False) is True
                    if dynamic and (language != "python" or argument is not None):
                        raise ValueError(f"Invalid dynamic_argument match for {rule.id}")
                    within = re.compile(entry["within"]) if "within" in entry else None
                    if within is not None and language != "python":
                        raise ValueError(f"Invalid within match for {rule.id}")
                    unresolved = entry.get("unresolved", False) is True
                    listed = entry.get("list_argument", False) is True
                    if unresolved and argument is not None:
                        raise ValueError(f"Invalid unresolved match for {rule.id}")
                    if listed and argument is None:
                        raise ValueError(f"Invalid list_argument match for {rule.id}")
                    for symbol in entry["symbols"]:
                        name, index = (
                            (symbol, 0)
                            if isinstance(symbol, str)
                            else (symbol["name"], symbol["argument_index"])
                        )
                        if type(index) is not int or index < 0 or index and argument is None:
                            raise ValueError(f"Invalid argument index for {rule.id}: {name}")
                        symbols.setdefault(name, []).append(
                            Match(
                                rule,
                                argument,
                                entry.get("member", False),
                                index,
                                dynamic,
                                within,
                                unresolved,
                                listed,
                            )
                        )
    return RuleTable(sources, code, assets, profiles, tuple(config))


def _pattern(value: str) -> re.Pattern[str]:
    return re.compile(value, re.IGNORECASE)


def _config_rule(rule: Rule, row: dict) -> ConfigRule:
    formats = frozenset(row["formats"])
    confidence = row.get("confidence", "high")
    if (
        not formats
        or not formats <= CONFIG_FORMATS
        or not row["directives"]
        or confidence not in get_args(Confidence)
    ):
        raise ValueError(f"Invalid config rule: {rule.id}")
    return ConfigRule(
        rule=rule,
        formats=formats,
        directives=tuple(item.lower() for item in row["directives"]),
        any=_pattern(row["any"]),
        unless=_pattern(row["unless"]) if "unless" in row else None,
        requires=tuple(
            (key.lower(), _pattern(value)) for key, value in row.get("requires", {}).items()
        ),
        size_from_value=bool(row.get("size_from_value", False)),
        confidence=confidence,
    )
