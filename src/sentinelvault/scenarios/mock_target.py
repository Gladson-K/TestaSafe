"""A synthetic, in-memory 'environment' that scenarios act against.

Nothing here opens a socket or touches the real network or filesystem outside this
process's memory. It exists purely so scenario logic has something concrete to operate on.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(slots=True)
class MockEnvironment:
    """A tiny synthetic 'bank environment': accounts, a file share, a privilege model."""

    failed_logins: dict[str, int] = field(default_factory=dict)
    sessions: dict[str, str] = field(default_factory=dict)  # user -> privilege level
    files_accessed: list[str] = field(default_factory=list)
    dns_queries: list[str] = field(default_factory=list)
    alerts_raised: list[str] = field(default_factory=list)

    def attempt_login(self, user: str, success: bool) -> None:
        if not success:
            self.failed_logins[user] = self.failed_logins.get(user, 0) + 1
        else:
            self.sessions[user] = "standard"

    def escalate(self, user: str) -> None:
        if user in self.sessions:
            self.sessions[user] = "admin"

    def access_file(self, path: str) -> None:
        self.files_accessed.append(path)

    def dns_exfil_chunk(self, chunk: str) -> None:
        self.dns_queries.append(f"{chunk}.exfil.example")

    def raise_alert(self, name: str) -> None:
        self.alerts_raised.append(name)
