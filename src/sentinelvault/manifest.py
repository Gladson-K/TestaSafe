from __future__ import annotations

import platform
import sys
from datetime import UTC, datetime
from typing import Any

from . import __version__


def build_manifest(extra: dict[str, Any] | None = None) -> dict[str, Any]:
    m: dict[str, Any] = {
        "sentinelvault_version": __version__,
        "timestamp_utc": datetime.now(UTC).isoformat(timespec="seconds"),
        "python": sys.version.split()[0],
        "platform": platform.platform(),
    }
    if extra:
        m.update(extra)
    return m
