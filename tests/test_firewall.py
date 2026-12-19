import pytest

from sentinelvault.firewall import lint_rules, parse_rules

GOOD = """\
10 allow tcp 10.0.1.0/24 10.0.2.10 443 trusted->cde
20 deny any any any any any->any
"""

BAD = """\
10 allow tcp any any 22 untrusted->trusted
20 allow tcp 10.0.1.0/24 10.0.2.10 443 untrusted->cde
30 allow tcp 10.0.1.0/24 10.0.2.10 443 trusted->cde
"""


def test_good_ruleset_has_no_high_severity_findings() -> None:
    rules = parse_rules(GOOD)
    findings = lint_rules(rules)
    assert not any(f.severity == "high" for f in findings)


def test_any_any_allow_is_caught() -> None:
    rules = parse_rules(BAD)
    findings = lint_rules(rules)
    assert any(f.check == "any_any_allow" for f in findings)


def test_cde_exposure_is_caught() -> None:
    rules = parse_rules(BAD)
    findings = lint_rules(rules)
    assert any(f.check == "cde_exposure" for f in findings)


def test_missing_explicit_deny_is_caught() -> None:
    rules = parse_rules(BAD)  # BAD has no trailing deny-any-any
    findings = lint_rules(rules)
    assert any(f.check == "missing_explicit_deny" for f in findings)


def test_shadowed_rule_is_caught() -> None:
    bad_text = "10 allow any any any any trusted->cde\n20 allow tcp 10.0.0.1 10.0.0.2 443 trusted->cde\n"
    findings = lint_rules(parse_rules(bad_text))
    assert any(f.check == "shadowed_rule" for f in findings)


def test_parser_rejects_malformed_line() -> None:
    with pytest.raises(ValueError):
        parse_rules("10 allow tcp only-three-fields\n")


def test_parser_rejects_bad_action() -> None:
    with pytest.raises(ValueError):
        parse_rules("10 permit tcp any any 443 a->b\n")
