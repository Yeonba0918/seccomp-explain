from __future__ import annotations

from dataclasses import asdict, dataclass

from .model import SeccompProfile


CRITICAL_SYSCALLS = [
    "read",
    "write",
    "open",
    "openat",
    "close",
    "mmap",
    "mprotect",
    "munmap",
    "brk",
    "execve",
    "execveat",
    "rt_sigreturn",
    "dup2",
    "dup3",
    "sendfile",
    "socket",
    "connect",
    "readv",
    "writev",
    "pread64",
    "pwrite64",
    "process_vm_readv",
    "process_vm_writev",
    "ptrace",
    "io_uring_setup",
    "io_uring_enter",
]


@dataclass(frozen=True)
class Finding:
    severity: str
    title: str
    detail: str


@dataclass(frozen=True)
class Explanation:
    profile: SeccompProfile
    critical_actions: dict[str, str]
    findings: list[Finding]

    def to_dict(self) -> dict[str, object]:
        return {
            "profile": self.profile.to_dict(),
            "critical_actions": self.critical_actions,
            "findings": [asdict(finding) for finding in self.findings],
        }


def explain_profile(profile: SeccompProfile) -> Explanation:
    critical_actions = {name: profile.action_for(name) for name in CRITICAL_SYSCALLS}
    findings = _findings(profile, critical_actions)
    return Explanation(profile=profile, critical_actions=critical_actions, findings=findings)


def _findings(profile: SeccompProfile, actions: dict[str, str]) -> list[Finding]:
    findings: list[Finding] = []

    if _is_allowed(actions, "execve") or _is_allowed(actions, "execveat"):
        findings.append(
            Finding(
                "high",
                "exec is available",
                "Direct shell-style payloads may be viable if arguments and memory are controllable.",
            )
        )
    else:
        findings.append(
            Finding(
                "info",
                "exec is blocked or unknown",
                "Plan for ORW, fd reuse, or syscall-oriented ROP instead of a direct execve shell.",
            )
        )

    if (_is_allowed(actions, "open") or _is_allowed(actions, "openat")) and _is_allowed(actions, "read") and (
        _is_allowed(actions, "write") or _is_allowed(actions, "sendfile")
    ):
        findings.append(
            Finding(
                "high",
                "ORW path is available",
                "open/openat plus read plus write/sendfile is enough for a classic flag-read chain.",
            )
        )
    elif _is_allowed(actions, "read") and _is_allowed(actions, "write"):
        findings.append(
            Finding(
                "medium",
                "read/write are available but open is not",
                "Look for an already-open fd, `/proc/self/fd` tricks if openat is allowed, or a logic path that opens the file before exploitation.",
            )
        )

    if _is_allowed(actions, "mprotect"):
        findings.append(
            Finding(
                "medium",
                "mprotect is available",
                "RWX pivot or shellcode may be possible if page alignment and controlled bytes are available.",
            )
        )
    elif _is_allowed(actions, "mmap"):
        findings.append(
            Finding(
                "info",
                "mmap is available",
                "Fresh mappings may help stage data, but executable mappings depend on argument filtering.",
            )
        )

    if _is_allowed(actions, "rt_sigreturn"):
        findings.append(
            Finding(
                "medium",
                "rt_sigreturn is available",
                "SROP may help set registers for allowed syscalls.",
            )
        )

    if _is_allowed(actions, "socket") or _is_allowed(actions, "connect"):
        findings.append(
            Finding(
                "medium",
                "network syscalls are available",
                "Reverse or callback-style payloads may be possible in permissive challenge environments.",
            )
        )

    if _is_allowed(actions, "process_vm_writev") or _is_allowed(actions, "ptrace"):
        findings.append(
            Finding(
                "medium",
                "cross-process primitives are exposed",
                "Check whether the challenge has another reachable process or pid namespace quirk.",
            )
        )

    if _is_allowed(actions, "io_uring_setup") or _is_allowed(actions, "io_uring_enter"):
        findings.append(
            Finding(
                "medium",
                "io_uring is exposed",
                "Modern kernel attack surface or seccomp bypass research paths may be relevant for kernel-oriented labs.",
            )
        )

    if not profile.rules:
        findings.append(
            Finding(
                "warning",
                "no syscall-specific rules were parsed",
                "The dump format may be unsupported or the filter may rely on argument checks and fall-through logic.",
            )
        )

    return findings


def _is_allowed(actions: dict[str, str], syscall: str) -> bool:
    return actions.get(syscall) == "ALLOW"
