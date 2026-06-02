from __future__ import annotations

import re

from .model import Rule, SeccompProfile
from .syscalls import syscall_name


_LINE_RE = re.compile(r"^\s*(?P<line>\d+):.*?(?P<comment>(?:if|return|A\s*=).*)?$")
_RETURN_RE = re.compile(r"\breturn\s+(?P<action>[A-Z_]+)(?:\s*\((?P<detail>[^)]*)\))?", re.IGNORECASE)
_GOTO_RE = re.compile(r"\bgoto\s+(?P<target>\d+)\b")
_IF_RE = re.compile(r"if\s*\(\s*A\s*(?P<op>==|!=)\s*(?P<value>[^)]+?)\s*\)")
_ARCH_RE = re.compile(r"ARCH_[A-Z0-9_]+")


def parse_seccomp_tools_disasm(text: str) -> SeccompProfile:
    profile = SeccompProfile()
    comparisons: list[tuple[int, str, str, int, str]] = []

    for raw_line in text.splitlines():
        parsed = _parse_line(raw_line)
        if parsed is None:
            continue

        line_no, comment = parsed
        if not comment:
            continue

        arch = _ARCH_RE.search(comment)
        if arch and profile.arch is None:
            profile.arch = arch.group(0)

        action = _parse_return_action(comment)
        if action:
            profile.raw_actions[line_no] = action
            continue

        comparison = _parse_comparison(line_no, comment)
        if comparison:
            comparisons.append(comparison)

    rules: list[Rule] = []
    seen: set[tuple[str, str]] = set()
    fallback_actions: list[str] = []

    for line_no, op, value, target, expression in comparisons:
        syscall = _parse_syscall(value)
        if syscall is None:
            continue

        action = profile.raw_actions.get(target if op == "==" else line_no + 1)
        if action is None:
            destination = target if op == "==" else line_no + 1
            profile.parse_warnings.append(
                f"line {line_no}: destination {destination:04d} has no parsed return action"
            )
            continue

        if op == "!=":
            fallback_action = profile.raw_actions.get(target)
            if fallback_action:
                fallback_actions.append(fallback_action)

        key = (syscall, action)
        if key in seen:
            continue
        rules.append(Rule(syscall=syscall, action=action, line=line_no, expression=expression))
        seen.add(key)

    profile.rules = rules
    profile.default_action = _infer_default_action(profile, fallback_actions)
    return profile


def _parse_line(line: str) -> tuple[int, str | None] | None:
    match = _LINE_RE.match(line)
    if not match:
        return None
    line_no = int(match.group("line"))
    comment = match.group("comment")
    return line_no, comment.strip() if comment else None


def _parse_return_action(comment: str) -> str | None:
    match = _RETURN_RE.search(comment)
    if not match:
        return None

    action = match.group("action").upper()
    detail = match.group("detail")
    if detail:
        return f"{action}({detail})"
    return action


def _parse_comparison(line_no: int, comment: str) -> tuple[int, str, str, int, str] | None:
    if_match = _IF_RE.search(comment)
    goto_match = _GOTO_RE.search(comment)
    if not if_match or not goto_match:
        return None
    return (
        line_no,
        if_match.group("op"),
        if_match.group("value").strip(),
        int(goto_match.group("target")),
        comment,
    )


def _parse_syscall(value: str) -> str | None:
    if value.startswith("ARCH_"):
        return None

    value = value.strip()
    if value.startswith("0x"):
        try:
            return syscall_name(int(value, 16))
        except ValueError:
            return None
    if value.isdigit():
        return syscall_name(int(value))
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", value):
        return value
    return None


def _infer_default_action(profile: SeccompProfile, fallback_actions: list[str]) -> str:
    if not profile.raw_actions:
        return "UNKNOWN"

    rule_actions = {rule.action for rule in profile.rules}
    if rule_actions and all(action == "ALLOW" for action in rule_actions):
        candidates = [action for action in fallback_actions if action != "ALLOW"]
        if candidates:
            return candidates[-1]

    if any(action != "ALLOW" for action in rule_actions) and "ALLOW" in profile.raw_actions.values():
        return "ALLOW"

    action_counts: dict[str, int] = {}
    for action in profile.raw_actions.values():
        action_counts[action] = action_counts.get(action, 0) + 1

    non_allow = [action for action in action_counts if action != "ALLOW"]
    if fallback_actions:
        candidates = [action for action in fallback_actions if action != "ALLOW"]
        if candidates:
            return candidates[-1]

    if "ALLOW" in action_counts and non_allow:
        return max(non_allow, key=lambda action: action_counts[action])
    return max(action_counts, key=lambda action: action_counts[action])
