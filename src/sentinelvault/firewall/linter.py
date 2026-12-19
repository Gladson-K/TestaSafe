"""Firewall-rule linter (F6): static checks on a parsed rule set.

CDE = Cardholder Data Environment (PCI-DSS terminology). "cde" zone name is a convention
used by the bundled examples; real deployments configure their own zone names.
"""

from __future__ import annotations

from dataclasses import dataclass

from .parser import Rule

ANY_TOKENS = {"any", "*", "0.0.0.0/0"}


@dataclass(slots=True)
class Finding:
    rule_seq: int
    check: str
    severity: str  # "high" | "medium" | "low"
    message: str


def check_any_any(rules: list[Rule]) -> list[Finding]:
    out = []
    for r in rules:
        if r.action == "allow" and r.src in ANY_TOKENS and r.dst in ANY_TOKENS:
            out.append(
                Finding(r.seq, "any_any_allow", "high", f"Rule {r.seq} allows any source to any destination.")
            )
    return out


def check_missing_explicit_deny(rules: list[Rule]) -> list[Finding]:
    if not rules:
        return [Finding(0, "missing_explicit_deny", "high", "Rule set is empty.")]
    last = max(rules, key=lambda r: r.seq)
    if not (last.action == "deny" and last.src in ANY_TOKENS and last.dst in ANY_TOKENS):
        return [
            Finding(
                last.seq,
                "missing_explicit_deny",
                "high",
                "No final explicit 'deny any->any' rule; traffic not matched by any rule may "
                "default-allow depending on device.",
            )
        ]
    return []


def check_shadowed_rules(rules: list[Rule]) -> list[Finding]:
    """A rule is shadowed if an earlier allow rule already matches everything it matches."""
    out = []
    ordered = sorted(rules, key=lambda r: r.seq)
    for i, r in enumerate(ordered):
        for earlier in ordered[:i]:
            if (
                earlier.action == "allow"
                and earlier.src in ANY_TOKENS
                and earlier.dst in ANY_TOKENS
                and earlier.proto in ("any", r.proto)
                and earlier.port in ("any", r.port)
            ):
                out.append(
                    Finding(
                        r.seq,
                        "shadowed_rule",
                        "medium",
                        f"Rule {r.seq} is shadowed by earlier rule {earlier.seq}; it can never match.",
                    )
                )
                break
    return out


def check_cde_exposure(rules: list[Rule], cde_zone: str = "cde") -> list[Finding]:
    """PCI-DSS segmentation: any allow from an untrusted zone into the CDE is a violation,
    regardless of how narrow the rule looks -- the CDE should only be reached from a trusted
    (or the CDE's own) zone at all."""
    out = []
    for r in rules:
        if r.action == "allow" and r.zone_dst == cde_zone and r.zone_src not in (cde_zone, "trusted"):
            out.append(
                Finding(
                    r.seq,
                    "cde_exposure",
                    "high",
                    f"Rule {r.seq} allows zone '{r.zone_src}' (not trusted/cde) into the "
                    f"cardholder-data zone '{cde_zone}' (PCI-DSS segmentation violation).",
                )
            )
    return out


def lint_rules(rules: list[Rule], cde_zone: str = "cde") -> list[Finding]:
    findings: list[Finding] = []
    findings += check_any_any(rules)
    findings += check_missing_explicit_deny(rules)
    findings += check_shadowed_rules(rules)
    findings += check_cde_exposure(rules, cde_zone)
    return findings
