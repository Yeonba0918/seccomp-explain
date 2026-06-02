from __future__ import annotations

from dataclasses import asdict, dataclass, field


@dataclass(frozen=True)
class Rule:
    syscall: str
    action: str
    line: int | None = None
    expression: str | None = None


@dataclass
class SeccompProfile:
    arch: str | None = None
    default_action: str = "UNKNOWN"
    rules: list[Rule] = field(default_factory=list)
    raw_actions: dict[int, str] = field(default_factory=dict)
    parse_warnings: list[str] = field(default_factory=list)

    def action_for(self, syscall: str) -> str:
        for rule in self.rules:
            if rule.syscall == syscall:
                return rule.action
        return self.default_action

    @property
    def allowed(self) -> list[str]:
        return sorted({rule.syscall for rule in self.rules if rule.action == "ALLOW"})

    @property
    def denied(self) -> list[str]:
        return sorted({rule.syscall for rule in self.rules if rule.action != "ALLOW"})

    def to_dict(self) -> dict[str, object]:
        return {
            "arch": self.arch,
            "default_action": self.default_action,
            "rules": [asdict(rule) for rule in self.rules],
            "allowed": self.allowed,
            "denied": self.denied,
            "parse_warnings": self.parse_warnings,
        }
