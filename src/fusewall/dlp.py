"""Lightweight in-transit Data Loss Prevention (DLP) secret redactor for MCP payloads."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Sequence


@dataclass(frozen=True, slots=True)
class SecretRule:
    name: str
    pattern: re.Pattern[str]
    group_replacement: bool = False


_SecretRule = SecretRule


_DEFAULT_RULES: tuple[SecretRule, ...] = (
    _SecretRule(
        name="PRIVATE_KEY",
        pattern=re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"
            r"[\s\S]*?"
            r"-----END (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"
        ),
    ),
    _SecretRule(
        name="ANTHROPIC_API_KEY",
        pattern=re.compile(r"\bsk-ant-[A-Za-z0-9_-]{16,}\b"),
    ),
    _SecretRule(
        name="OPENAI_API_KEY",
        pattern=re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b"),
    ),
    _SecretRule(
        name="AWS_ACCESS_KEY",
        pattern=re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ),
    _SecretRule(
        name="GITHUB_TOKEN",
        pattern=re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    ),
    _SecretRule(
        name="SLACK_TOKEN",
        pattern=re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{16,}\b"),
    ),
    _SecretRule(
        name="STRIPE_SECRET_KEY",
        pattern=re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b"),
    ),
    _SecretRule(
        name="DB_URL_SECRET",
        pattern=re.compile(
            r"\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss)://[^:\s/@\"']+:)((?!\[REDACTED:)[^@\s\"']+)(@)"
        ),
        group_replacement=True,
    ),
    _SecretRule(
        name="JWT_TOKEN",
        pattern=re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
)


class DLPScanner:
    """Scans parsed JSON-RPC payloads recursively and redacts detected credentials in transit."""

    def __init__(self, rules: tuple[SecretRule, ...] = _DEFAULT_RULES) -> None:
        self._rules = rules

    @classmethod
    def with_custom_rules(cls, custom_rules: Sequence[tuple[str, str]]) -> "DLPScanner":
        """Build a DLPScanner combining custom regex rules with built-in secret detectors."""
        compiled: list[SecretRule] = []
        for name, pattern_str in custom_rules:
            rule_name = str(name).strip().upper().replace(" ", "_")
            if not rule_name or not pattern_str:
                continue
            compiled.append(SecretRule(name=rule_name, pattern=re.compile(pattern_str)))
        return cls(rules=tuple(compiled) + _DEFAULT_RULES)

    def redact_text(self, text: str) -> tuple[str, list[str]]:
        """Scan a single string and return `(sanitized_text, findings)`."""
        findings: list[str] = []
        current = text

        for rule in self._rules:
            if rule.group_replacement:
                def _replace_group(match: re.Match[str], rule_name: str = rule.name) -> str:
                    findings.append(rule_name)
                    return f"{match.group(1)}[REDACTED:{rule_name}]{match.group(3)}"

                current = rule.pattern.sub(_replace_group, current)
            else:
                def _replace_whole(match: re.Match[str], rule_name: str = rule.name) -> str:
                    findings.append(rule_name)
                    return f"[REDACTED:{rule_name}]"

                current = rule.pattern.sub(_replace_whole, current)

        return current, findings

    def redact_payload(self, obj: Any) -> tuple[Any, list[str]]:
        """Recursively scan a JSON-compatible object and redact any secrets inside string values.

        If no secrets are found, returns `(obj, [])` without mutating or reallocating the payload.
        """
        findings: list[str] = []
        sanitized = self._walk(obj, findings)
        if not findings:
            return obj, []
        return sanitized, findings

    def _walk(self, value: Any, findings: list[str]) -> Any:
        if isinstance(value, str):
            sanitized, hits = self.redact_text(value)
            if hits:
                findings.extend(hits)
                return sanitized
            return value

        if isinstance(value, list):
            changed = False
            out_list: list[Any] = []
            for item in value:
                new_item = self._walk(item, findings)
                if new_item is not item:
                    changed = True
                out_list.append(new_item)
            return out_list if changed else value

        if isinstance(value, dict):
            changed = False
            out_dict: dict[Any, Any] = {}
            for k, v in value.items():
                new_v = self._walk(v, findings)
                if new_v is not v:
                    changed = True
                out_dict[k] = new_v
            return out_dict if changed else value

        return value
