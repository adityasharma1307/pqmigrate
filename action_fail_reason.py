# fail-reason-py:begin
import json
import os
import sys

ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3}


def severity_of(result, rules):
    level = result.get("level")
    if level == "error":
        return "high"
    if level == "warning":
        return "medium"
    index = result.get("ruleIndex")
    rule = rules[index] if isinstance(index, int) and 0 <= index < len(rules) else {}
    # Listed low findings have security-severity 3.0; info findings have none.
    if (rule.get("properties") or {}).get("security-severity") == "3.0":
        return "low"
    return "info"


def fail_reason():
    try:
        code = int(os.environ["SCAN_CODE"])
    except (KeyError, ValueError):
        return "error"
    fail_on = os.environ.get("FAIL_ON") or ""
    path = os.environ.get("SARIF_FILE") or ""
    if code == 0:
        return ""
    if code != 1:
        return "error"
    if not fail_on or not path or not os.path.isfile(path) or os.path.getsize(path) == 0:
        return "error"
    try:
        with open(path, encoding="utf-8") as handle:
            document = json.loads(handle.read())
        run = document["runs"][0]
    except (OSError, KeyError, IndexError, TypeError, json.JSONDecodeError, UnicodeError):
        return "error"
    rules = (run.get("tool") or {}).get("driver", {}).get("rules") or []
    try:
        threshold = ORDER[fail_on]
    except KeyError:
        return "error"
    shown = any(ORDER[severity_of(item, rules)] >= threshold for item in (run.get("results") or []))
    hidden = run.get("properties") or {}
    capped = any(
        ORDER.get(severity, -1) >= threshold and count
        for severity, count in (hidden.get("not_shown_by_severity") or {}).items()
    )
    if shown or capped:
        return "findings"
    if hidden.get("coverage_gaps_total"):
        return "skipped-files"
    return "error"


if __name__ == "__main__":
    sys.stdout.write(fail_reason())
# fail-reason-py:end
