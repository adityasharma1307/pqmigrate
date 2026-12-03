"""Line-based detectors for SSH, TLS server, OpenSSL and git signing configuration."""

import re
from collections.abc import Iterator
from functools import lru_cache

from pqmigrate.model import Finding
from pqmigrate.rules import ConfigRule, RuleTable

_SPLIT = re.compile(r"[\s,:/]+")
_KEY_VALUE = re.compile(r"([^\s=]+)(?:\s*=\s*|\s+)(.*)")
_SECTION = re.compile(r'\[\s*([^\]\s"]+)(?:\s+"([^"]*)")?\s*\]')
# Commands whose first argument names the setting, as in "ssl_conf_command Groups X25519".
_COMMANDS = {"ssl_conf_command", "sslopensslconfcmd"}
_DEFAULTS = {"gpg.format": "openpgp"}
_TRUE_WITHOUT_VALUE = "true"


def config_formats(path: str) -> frozenset[str]:
    parts = path.lower().split("/")
    name = parts[-1]
    parent = parts[-2] if len(parts) > 1 else ""
    formats = set()
    if name in {"sshd_config", "ssh_config"} or (
        parent in {"sshd_config.d", "ssh_config.d"} and name.endswith(".conf")
    ):
        formats.add("ssh")
    if name.endswith(".conf"):
        formats.add("tls")
    if name.endswith(".cnf"):
        formats.add("openssl")
    if name in {".gitconfig", "gitconfig"} or name.endswith(".gitconfig"):
        formats.add("git")
    return frozenset(formats)


@lru_cache(maxsize=8)
def _hint(rules: tuple[ConfigRule, ...], fmt: str) -> re.Pattern[bytes]:
    names = set()
    for rule in rules:
        if fmt in rule.formats:
            for directive in rule.directives:
                ini = fmt in {"openssl", "git"}
                names.add(directive.rsplit(".", 1)[-1] if ini else directive.split(".", 1)[0])
    return re.compile(b"|".join(re.escape(name.encode()) for name in sorted(names)), re.I)


def _directives(text: str, fmt: str) -> Iterator[tuple[int, str, str]]:
    """Yield (line, directive, value) with comments removed."""
    section = ""
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line[0] in "#;":
            continue
        if fmt in {"openssl", "git"}:
            if line.startswith("["):
                match = _SECTION.match(line)
                if match:
                    section = ".".join(part for part in match.groups() if part).lower()
                continue
            key, sep, value = line.partition("=")
            value = value.strip().strip('"') if sep else _TRUE_WITHOUT_VALUE
            yield number, f"{section}.{key.strip().lower()}", value
            continue
        if fmt == "tls":
            line = re.sub(r"\s#.*$", "", line).rstrip(";").strip()
        match = _KEY_VALUE.match(line)
        if match is None:
            continue
        key, value = match.group(1).lower(), match.group(2).strip()
        if key in _COMMANDS:
            setting, _, value = value.partition(" ")
            key = f"{key}.{setting.lower()}"
        yield number, key, value.strip()


def _directive_matches(rule: ConfigRule, directive: str) -> bool:
    for name in rule.directives:
        if name == directive or (name.startswith("*.") and directive.endswith(name[1:])):
            return True
    return False


def detect_config(data: bytes, path: str, rules: RuleTable) -> Iterator[Finding]:
    formats = config_formats(path)
    if not formats or not rules.config or b"\0" in data:
        return
    text = None
    for fmt in sorted(formats):
        if not _hint(rules.config, fmt).search(data):
            continue
        if text is None:
            text = data.decode("utf-8", "replace")
        candidates = [rule for rule in rules.config if fmt in rule.formats]
        entries = list(_directives(text, fmt))
        settings = dict(_DEFAULTS)
        settings.update((directive, value) for _, directive, value in entries)
        for number, directive, value in entries:
            if value.startswith("-"):
                continue  # removes algorithms from the default list
            tokens = [token.lstrip("+^?*") for token in _SPLIT.split(value) if token]
            for rule in candidates:
                if not _directive_matches(rule, directive):
                    continue
                if not any(rule.any.fullmatch(token) for token in tokens):
                    continue
                if rule.unless and any(rule.unless.fullmatch(token) for token in tokens):
                    continue
                if not all(
                    pattern.fullmatch(settings.get(key, "")) for key, pattern in rule.requires
                ):
                    continue
                size = None
                if rule.size_from_value and value.isdigit():
                    size = int(value)
                yield rule.rule.finding(
                    path,
                    number,
                    0,
                    "source",
                    key_size_bits=size,
                    confidence=rule.confidence,
                )
