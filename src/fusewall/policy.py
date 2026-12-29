"""Declarative YAML/JSON security policy engine and Human-in-the-Loop approval gate."""

from __future__ import annotations

import asyncio
import fnmatch
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from fusewall.breaker import ErrorMode

PolicyAction = Literal["allow", "block", "approve"]
ApprovalOutcome = Literal["APPROVED", "DENIED", "TIMEOUT"]


def _strip_yaml_comment(line: str) -> str:
    """Remove trailing `# ...` comments outside single or double quotes."""
    in_single = False
    in_double = False
    i = 0
    length = len(line)
    while i < length:
        ch = line[i]
        if ch == "'" and not in_double:
            if in_single and i + 1 < length and line[i + 1] == "'":
                i += 2
                continue
            in_single = not in_single
        elif ch == '"' and not in_single:
            if in_double and ch == '"' and i > 0 and line[i - 1] == "\\":
                i += 1
                continue
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if i == 0 or line[i - 1].isspace():
                return line[:i].rstrip()
        i += 1
    return line.rstrip()


def _split_inline_items(inner: str) -> list[str]:
    """Split comma-separated items inside `[...]` respecting single/double quotes."""
    items: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    i = 0
    length = len(inner)
    while i < length:
        ch = inner[i]
        if ch == "'" and not in_double:
            if in_single and i + 1 < length and inner[i + 1] == "'":
                buf.append("''")
                i += 2
                continue
            in_single = not in_single
            buf.append(ch)
        elif ch == '"' and not in_single:
            if in_double and i > 0 and inner[i - 1] == "\\":
                buf.append(ch)
                i += 1
                continue
            in_double = not in_double
            buf.append(ch)
        elif ch == "," and not in_single and not in_double:
            token = "".join(buf).strip()
            if token:
                items.append(token)
            buf = []
        else:
            buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        items.append(tail)
    return items


def _parse_scalar(raw: str) -> Any:
    """Parse a YAML scalar or inline list value."""
    val = raw.strip()
    if not val or val in ("null", "~", "Null", "NULL"):
        return None
    if val in ("true", "True", "TRUE"):
        return True
    if val in ("false", "False", "FALSE"):
        return False

    # Single-quoted YAML literal string (backslashes preserved verbatim; '' -> ')
    if len(val) >= 2 and val[0] == "'" and val[-1] == "'":
        return val[1:-1].replace("''", "'")

    # Double-quoted YAML/JSON string
    if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
        try:
            return json.loads(val)
        except json.JSONDecodeError:
            return val[1:-1]

    # Inline list `[a, b, "c"]`
    if len(val) >= 2 and val[0] == "[" and val[-1] == "]":
        inner = val[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(item) for item in _split_inline_items(inner)]

    # Numbers
    if re.fullmatch(r"-?\d+", val):
        return int(val)
    if re.fullmatch(r"-?\d+\.\d+", val):
        return float(val)

    return val


def _split_key_value(text: str) -> tuple[str, str]:
    """Split `key: value` on the first unquoted colon."""
    in_single = False
    in_double = False
    for idx, ch in enumerate(text):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            if not (in_double and idx > 0 and text[idx - 1] == "\\"):
                in_double = not in_double
        elif ch == ":" and not in_single and not in_double:
            if idx + 1 == len(text) or text[idx + 1].isspace():
                key = text[:idx].strip().strip('"').strip("'")
                rest = text[idx + 1 :].strip()
                return key, rest
    raise ValueError(f"Invalid YAML mapping line: {text!r}")


def parse_simple_yaml(text: str) -> dict[str, Any]:
    """Deterministic zero-dependency YAML subset parser tailored for `fusewall.yaml`.

    Supports comments, nested mappings, scalar lists, lists of mappings,
    inline `[...]` lists, single-quoted literal strings (ideal for regexes),
    double-quoted strings, booleans, numbers, and null values.
    """
    tokens: list[tuple[int, str]] = []
    for raw_line in text.splitlines():
        cleaned = _strip_yaml_comment(raw_line)
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        tokens.append((indent, cleaned.lstrip(" ")))

    if not tokens:
        return {}

    def _parse_block(index: int, min_indent: int) -> tuple[Any, int]:
        if index >= len(tokens):
            return {}, index
        first_indent, first_text = tokens[index]
        if first_text == "-" or first_text.startswith("- "):
            return _parse_list(index, first_indent)
        return _parse_mapping(index, first_indent)

    def _parse_mapping(index: int, base_indent: int) -> tuple[dict[str, Any], int]:
        result: dict[str, Any] = {}
        while index < len(tokens):
            indent, content = tokens[index]
            if indent < base_indent:
                break
            if indent > base_indent:
                raise ValueError(f"Unexpected indentation at line: {content!r}")
            if content == "-" or content.startswith("- "):
                break

            key, rest = _split_key_value(content)
            index += 1
            if rest:
                result[key] = _parse_scalar(rest)
            else:
                if index < len(tokens) and tokens[index][0] > base_indent:
                    child_val, index = _parse_block(index, tokens[index][0])
                    result[key] = child_val
                else:
                    result[key] = None
        return result, index

    def _parse_list(index: int, base_indent: int) -> tuple[list[Any], int]:
        items: list[Any] = []
        while index < len(tokens):
            indent, content = tokens[index]
            if indent < base_indent:
                break
            if indent != base_indent or not (content == "-" or content.startswith("- ")):
                break

            rest = content[1:].strip()
            index += 1

            if not rest:
                if index < len(tokens) and tokens[index][0] > base_indent:
                    child_val, index = _parse_block(index, tokens[index][0])
                    items.append(child_val)
                else:
                    items.append(None)
                continue

            # Check if list item begins an inline mapping `- key: value`
            is_mapping_item = False
            if not (rest.startswith("'") or rest.startswith('"') or rest.startswith("[")):
                try:
                    k, v = _split_key_value(rest)
                    is_mapping_item = bool(k)
                except ValueError:
                    is_mapping_item = False

            if is_mapping_item:
                entry: dict[str, Any] = {}
                key, val_rest = _split_key_value(rest)
                if val_rest:
                    entry[key] = _parse_scalar(val_rest)
                elif index < len(tokens) and tokens[index][0] > base_indent + 2:
                    child_val, index = _parse_block(index, tokens[index][0])
                    entry[key] = child_val
                else:
                    entry[key] = None

                # Parse continuation keys belonging to this dict item
                if index < len(tokens) and tokens[index][0] > base_indent:
                    cont_indent = tokens[index][0]
                    while index < len(tokens) and tokens[index][0] == cont_indent:
                        c_indent, c_content = tokens[index]
                        if c_content == "-" or c_content.startswith("- "):
                            break
                        ck, cv = _split_key_value(c_content)
                        index += 1
                        if cv:
                            entry[ck] = _parse_scalar(cv)
                        elif index < len(tokens) and tokens[index][0] > cont_indent:
                            child_val, index = _parse_block(index, tokens[index][0])
                            entry[ck] = child_val
                        else:
                            entry[ck] = None
                items.append(entry)
            else:
                items.append(_parse_scalar(rest))
        return items, index

    parsed, _ = _parse_block(0, tokens[0][0])
    if not isinstance(parsed, dict):
        raise ValueError("Policy document root must be a YAML mapping.")
    return parsed


def parse_policy_document(text: str) -> dict[str, Any]:
    """Parse a FuseWall policy document (JSON or YAML) with zero required third-party deps."""
    stripped = text.strip()
    if not stripped:
        return {}
    if stripped.startswith("{"):
        parsed = json.loads(stripped)
        if not isinstance(parsed, dict):
            raise ValueError("Policy JSON root must be an object.")
        return parsed
    try:
        import yaml  # type: ignore[import-not-found]

        loaded = yaml.safe_load(stripped)
        if loaded is None:
            return {}
        if not isinstance(loaded, dict):
            raise ValueError("Policy YAML root must be a mapping.")
        return loaded
    except ImportError:
        return parse_simple_yaml(stripped)


@dataclass(slots=True)
class PolicyRule:
    """Single declarative guardrail rule evaluated against incoming `tools/call` traffic."""

    name: str
    action: PolicyAction
    tools: tuple[str, ...] = ("*",)
    argument_patterns: tuple[re.Pattern[str], ...] = ()
    reason: str = "Blocked by FuseWall policy rule."
    timeout_seconds: float = 60.0


@dataclass(slots=True)
class PolicyDecision:
    """Outcome of evaluating an incoming JSON-RPC message against `PolicyEngine`."""

    action: PolicyAction
    rule_name: str | None = None
    reason: str | None = None
    timeout_seconds: float = 60.0


@dataclass(slots=True)
class PolicyConfigBundle:
    """Parsed `fusewall.yaml` configuration including rules, DLP overrides, and breaker defaults."""

    engine: "PolicyEngine"
    source_path: str | None = None
    dlp_enabled: bool | None = None
    dlp_custom_rules: list[tuple[str, str]] = field(default_factory=list)
    breaker_overrides: dict[str, Any] = field(default_factory=dict)


def _extract_strings(value: Any, out: list[str]) -> None:
    if isinstance(value, str):
        out.append(value)
    elif isinstance(value, list):
        for item in value:
            _extract_strings(item, out)
    elif isinstance(value, dict):
        for v in value.values():
            _extract_strings(v, out)


class PolicyEngine:
    """Evaluates `tools/call` requests against ordered declarative security rules."""

    def __init__(self, rules: tuple[PolicyRule, ...] = (), source_path: str | None = None) -> None:
        self.rules = rules
        self.source_path = source_path

    @classmethod
    def from_dict(cls, data: dict[str, Any], source_path: str | None = None) -> PolicyConfigBundle:
        raw_rules = data.get("rules") or []
        if not isinstance(raw_rules, list):
            raise ValueError("'rules' in fusewall.yaml must be a list.")

        compiled_rules: list[PolicyRule] = []
        for idx, item in enumerate(raw_rules):
            if not isinstance(item, dict):
                raise ValueError(f"Policy rule #{idx + 1} must be a mapping.")
            name = str(item.get("name") or f"rule-{idx + 1}")
            action = str(item.get("action") or "block").strip().lower()
            if action not in ("allow", "block", "approve"):
                raise ValueError(f"Rule '{name}' has invalid action {action!r} (use allow|block|approve).")

            raw_tools = item.get("tools")
            if raw_tools is None:
                tools = ("*",)
            elif isinstance(raw_tools, str):
                tools = (raw_tools,)
            elif isinstance(raw_tools, list):
                tools = tuple(str(t) for t in raw_tools if str(t).strip()) or ("*",)
            else:
                raise ValueError(f"Rule '{name}' 'tools' must be a list of tool name globs.")

            raw_patterns = item.get("argument_patterns") or []
            if isinstance(raw_patterns, str):
                raw_patterns = [raw_patterns]
            if not isinstance(raw_patterns, list):
                raise ValueError(f"Rule '{name}' 'argument_patterns' must be a list of regex strings.")
            patterns = tuple(re.compile(str(p)) for p in raw_patterns if str(p))

            default_reason = (
                f"Policy rule '{name}' requires human approval in FuseWall Dashboard."
                if action == "approve"
                else f"Blocked by FuseWall policy rule '{name}'."
            )
            reason = str(item.get("reason") or default_reason)
            timeout_raw = item.get("timeout_seconds", 60.0)
            timeout_seconds = max(1.0, float(timeout_raw)) if timeout_raw is not None else 60.0

            compiled_rules.append(
                PolicyRule(
                    name=name,
                    action=action,  # type: ignore[arg-type]
                    tools=tools,
                    argument_patterns=patterns,
                    reason=reason,
                    timeout_seconds=timeout_seconds,
                )
            )

        dlp_section = data.get("dlp")
        dlp_enabled: bool | None = None
        dlp_custom_rules: list[tuple[str, str]] = []
        if isinstance(dlp_section, dict):
            if "enabled" in dlp_section and isinstance(dlp_section["enabled"], bool):
                dlp_enabled = dlp_section["enabled"]
            custom_raw = dlp_section.get("custom_rules") or []
            if isinstance(custom_raw, list):
                for entry in custom_raw:
                    if isinstance(entry, dict) and entry.get("name") and entry.get("pattern"):
                        dlp_custom_rules.append((str(entry["name"]), str(entry["pattern"])))

        breaker_overrides: dict[str, Any] = {}
        cb_section = data.get("circuit_breaker")
        if isinstance(cb_section, dict):
            for key in ("max_identical_calls", "window_seconds", "error_mode"):
                if key in cb_section and cb_section[key] is not None:
                    breaker_overrides[key] = cb_section[key]

        engine = cls(rules=tuple(compiled_rules), source_path=source_path)
        return PolicyConfigBundle(
            engine=engine,
            source_path=source_path,
            dlp_enabled=dlp_enabled,
            dlp_custom_rules=dlp_custom_rules,
            breaker_overrides=breaker_overrides,
        )

    @classmethod
    def from_yaml_file(cls, path: str | Path) -> PolicyConfigBundle:
        file_path = Path(path)
        raw_text = file_path.read_text(encoding="utf-8")
        data = parse_policy_document(raw_text)
        return cls.from_dict(data, source_path=str(file_path))

    def to_metadata(self) -> dict[str, Any]:
        return {
            "policy_loaded": True,
            "policy_rules_count": len(self.rules),
            "policy_rule_names": [r.name for r in self.rules],
        }

    def evaluate(self, msg: dict[str, Any]) -> PolicyDecision:
        """Evaluate an incoming JSON-RPC message; first matching rule wins."""
        if msg.get("method") != "tools/call":
            return PolicyDecision(action="allow")

        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
        tool_name = str(params.get("name", "<unknown>"))
        arguments = params.get("arguments")
        if arguments is None:
            arguments = {}

        try:
            canonical_args = json.dumps(
                arguments,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            )
        except TypeError:
            canonical_args = repr(arguments)

        extracted: list[str] = []
        _extract_strings(arguments, extracted)
        flat_strings = "\n".join(extracted)

        for rule in self.rules:
            if not any(fnmatch.fnmatchcase(tool_name, pat) for pat in rule.tools):
                continue
            if rule.argument_patterns:
                matched = any(
                    regex.search(canonical_args) or (flat_strings and regex.search(flat_strings))
                    for regex in rule.argument_patterns
                )
                if not matched:
                    continue
            return PolicyDecision(
                action=rule.action,
                rule_name=rule.name,
                reason=rule.reason,
                timeout_seconds=rule.timeout_seconds,
            )

        return PolicyDecision(action="allow")

    @staticmethod
    def build_error_response(
        rpc_id: Any,
        tool_name: str,
        rule_name: str,
        reason: str,
        guardrail: str = "fusewall.policy",
        error_mode: ErrorMode = "jsonrpc",
        decision: str | None = None,
    ) -> dict[str, Any]:
        if error_mode == "tool":
            return {
                "jsonrpc": "2.0",
                "id": rpc_id,
                "result": {
                    "content": [{"type": "text", "text": reason}],
                    "isError": True,
                },
            }

        data: dict[str, Any] = {
            "guardrail": guardrail,
            "tool": tool_name,
            "rule": rule_name,
        }
        if decision is not None:
            data["decision"] = decision

        return {
            "jsonrpc": "2.0",
            "id": rpc_id,
            "error": {
                "code": -32001,
                "message": reason,
                "data": data,
            },
        }


class ApprovalManager:
    """Coordinates live Human-in-the-Loop approvals between StdioProxy and the Dashboard API."""

    def __init__(self, interactive_enabled: bool = False) -> None:
        self.interactive_enabled = interactive_enabled
        self._pending: dict[str, tuple[dict[str, Any], asyncio.Future[bool]]] = {}

    async def wait_for_decision(
        self,
        event_id: str,
        meta: dict[str, Any],
        timeout_seconds: float = 60.0,
    ) -> ApprovalOutcome:
        loop = asyncio.get_running_loop()
        future: asyncio.Future[bool] = loop.create_future()
        self._pending[event_id] = (dict(meta), future)
        try:
            approved = await asyncio.wait_for(future, timeout=timeout_seconds)
            return "APPROVED" if approved else "DENIED"
        except asyncio.TimeoutError:
            return "TIMEOUT"
        finally:
            self._pending.pop(event_id, None)

    def decide(self, event_id: str, approved: bool) -> bool:
        entry = self._pending.get(event_id)
        if entry is None:
            return False
        _, future = entry
        if future.done():
            return False
        future.set_result(bool(approved))
        return True

    def list_pending(self) -> list[dict[str, Any]]:
        return [dict(meta) for meta, fut in self._pending.values() if not fut.done()]
