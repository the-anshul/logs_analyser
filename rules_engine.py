# rules_engine.py
"""
SIGMA-inspired YAML rules engine.
Rules live in the /rules directory and are loaded automatically.
Each rule can match on: event, ip, user, raw text, and threshold counts.
"""
import os
import re
from pathlib import Path

try:
    import yaml
    _YAML_OK = True
except ImportError:
    _YAML_OK = False

_RULES_DIR = Path(__file__).parent / "rules"
_loaded_rules: list[dict] = []


def load_rules(rules_dir: str = None) -> list[dict]:
    """Load all YAML rule files from the rules directory."""
    global _loaded_rules
    if not _YAML_OK:
        return []
    path = Path(rules_dir) if rules_dir else _RULES_DIR
    _loaded_rules = []
    if not path.exists():
        return []
    for f in path.glob("*.yaml"):
        try:
            with open(f, "r") as fh:
                rule = yaml.safe_load(fh)
                if rule and isinstance(rule, dict):
                    rule["_source"] = f.name
                    _loaded_rules.append(rule)
        except Exception as e:
            print(f"[RULES] Failed to load {f.name}: {e}")
    return _loaded_rules


def match_entry(entry: dict) -> list[dict]:
    """
    Run all loaded rules against one parsed log entry.
    Returns list of matching rule dicts (with _matched_rule field added).
    """
    if not _loaded_rules:
        load_rules()

    findings = []
    for rule in _loaded_rules:
        detection = rule.get("detection", {})

        # ── Field matches ─────────────────────────────────────────────────────
        matched = True
        for field, pattern in detection.get("match", {}).items():
            value = str(entry.get(field, ""))
            if not re.search(str(pattern), value, re.IGNORECASE):
                matched = False
                break

        if not matched:
            continue

        # ── Severity override ─────────────────────────────────────────────────
        findings.append({
            "rule_id":    rule.get("id", "unknown"),
            "title":      rule.get("title", "Unnamed Rule"),
            "severity":   rule.get("level", "WARNING").upper(),
            "tags":       rule.get("tags", []),
            "description":rule.get("description", ""),
            "_source":    rule.get("_source", ""),
        })

    return findings


def run_rules(parsed_logs: list[dict]) -> list[dict]:
    """
    Run rules against a batch of parsed log entries.
    Returns list of findings with the triggering entry appended.
    """
    all_findings = []
    for entry in parsed_logs:
        for finding in match_entry(entry):
            finding["entry"] = entry
            all_findings.append(finding)
    return all_findings
