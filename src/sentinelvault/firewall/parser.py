"""Generic firewall-rule-export parser (F5). Reads TEXT config files you supply.

Never connects to a live device. Format, one rule per line:
  <seq> <action:allow|deny> <proto> <src> <dst> <port> <zone_src>-><zone_dst> [# comment]
Blank lines and lines starting with '#' are ignored.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass(slots=True)
class Rule:
    seq: int
    action: str  # "allow" | "deny"
    proto: str
    src: str
    dst: str
    port: str
    zone_src: str
    zone_dst: str
    comment: str = ""
    line_no: int = 0


def parse_line(line: str, line_no: int) -> Rule | None:
    stripped = line.split("#", 1)[0].strip()
    comment = line.split("#", 1)[1].strip() if "#" in line else ""
    if not stripped:
        return None
    parts = stripped.split()
    if len(parts) < 7:
        raise ValueError(f"Line {line_no}: expected 7 fields, got {len(parts)}: {stripped!r}")
    seq, action, proto, src, dst, port, zones = parts[:7]
    if "->" not in zones:
        raise ValueError(f"Line {line_no}: zone field must be 'src->dst', got {zones!r}")
    zsrc, zdst = zones.split("->", 1)
    if action not in ("allow", "deny"):
        raise ValueError(f"Line {line_no}: action must be allow|deny, got {action!r}")
    return Rule(int(seq), action, proto, src, dst, port, zsrc, zdst, comment, line_no)


def parse_rules(text: str) -> list[Rule]:
    rules = []
    for i, line in enumerate(text.splitlines(), start=1):
        rule = parse_line(line, i)
        if rule:
            rules.append(rule)
    return rules


def parse_file(path: Path) -> list[Rule]:
    return parse_rules(path.read_text())
