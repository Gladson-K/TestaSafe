"""SentinelVault: safe security validation and firewall-policy assurance for financial services.

SAFETY SCOPE: this package contains no network-attack code and never connects to a live
firewall, router, SIEM, or third-party host. Scenarios run only against the bundled mock
target/detector in `scenarios/mock_target.py`. Firewall analysis only parses text config you
provide. See docs/01_product/safety_scope.md (project docs) for the full statement.
"""

__version__ = "0.1.0"
