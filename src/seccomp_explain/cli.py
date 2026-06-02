from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .explain import Explanation, explain_profile
from .parser import parse_seccomp_tools_disasm
from .runner import dump_with_seccomp_tools


def main(argv: list[str] | None = None) -> int:
    if argv is None:
        argv = sys.argv[1:]
    if argv and argv[0] not in {"explain", "dump", "-h", "--help", "--version"}:
        argv = ["explain", *argv]
    elif not argv:
        argv = ["explain", "-"]

    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "dump":
            text = dump_with_seccomp_tools(args.target, shell=args.shell)
        else:
            text = _read_input(args.file)

        profile = parse_seccomp_tools_disasm(text)
        explanation = explain_profile(profile)
    except Exception as exc:
        print(f"seccomp-explain: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(explanation.to_dict(), indent=2, sort_keys=True))
    else:
        _print_explanation(explanation)
    return 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="seccomp-explain",
        description="Explain seccomp-tools dumps in CTF pwn terms.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    explain = subparsers.add_parser("explain", help="explain an existing seccomp-tools disasm dump")
    explain.add_argument("file", nargs="?", default="-", help="dump file, or '-' for stdin")
    explain.add_argument("--json", action="store_true", help="print JSON")

    dump = subparsers.add_parser("dump", help="run seccomp-tools dump and explain the result")
    dump.add_argument("--shell", action="store_true", help="treat the target words as one shell command")
    dump.add_argument("--json", action="store_true", help="print JSON")
    dump.add_argument("target", nargs=argparse.REMAINDER, help="target command after --")
    return parser


def _read_input(path: str) -> str:
    if path == "-":
        return sys.stdin.read()
    return Path(path).read_text(errors="replace")


def _print_explanation(explanation: Explanation) -> None:
    profile = explanation.profile

    print("seccomp-explain report")
    print()
    _kv("arch", profile.arch or "unknown")
    _kv("default action", profile.default_action)
    _kv("parsed rules", len(profile.rules))

    print()
    print("Allowed syscalls:")
    allowed = profile.allowed
    if allowed:
        _wrap_words(allowed)
    else:
        print("  none parsed")

    print()
    print("Critical syscalls:")
    for name, action in explanation.critical_actions.items():
        if action != profile.default_action or name in {"read", "write", "open", "openat", "execve", "mprotect"}:
            print(f"  {name:<20} {action}")

    print()
    print("Findings:")
    for finding in explanation.findings:
        print(f"  [{finding.severity}] {finding.title}")
        print(f"      {finding.detail}")

    if profile.parse_warnings:
        print()
        print("Parse warnings:")
        for warning in profile.parse_warnings:
            print(f"  - {warning}")


def _kv(key: str, value: Any) -> None:
    print(f"{key}: {value}")


def _wrap_words(words: list[str], *, width: int = 88) -> None:
    line = "  "
    for word in words:
        pending = word if line == "  " else f", {word}"
        if len(line) + len(pending) > width:
            print(line)
            line = f"  {word}"
        else:
            line += pending
    if line.strip():
        print(line)
