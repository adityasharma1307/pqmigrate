"""Load network-auditor rules from the bundled network.yaml table."""

from functools import lru_cache

from pqmigrate.rules import Rule, load_data, load_rules


@lru_cache(maxsize=1)
def load_network_rules() -> dict[str, Rule]:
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
