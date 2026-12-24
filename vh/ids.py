"""Identifier formats (SPEC 4.1)."""
from __future__ import annotations

import re
from datetime import datetime, timezone

# <program id>!0x<lowercase hex>, e.g. "httpd!0x4012a0", "libcgi.so!0x1f00"
ADDR_PATTERN = r"^[A-Za-z0-9._@+-]+!0x[0-9a-f]+$"
ADDR_RE = re.compile(ADDR_PATTERN)
PATH_ID_PATTERN = r"^p[0-9]{4}$"
RUN_ID_PATTERN = r"^r[0-9]{14}-[0-9a-f]{6}$"

RUN_SCOPE = "_run"  # directory scope for nodes that run before a path is popped


def new_run_id(target_sha256: str, now: datetime | None = None) -> str:
    now = now or datetime.now(timezone.utc)
    return f"r{now.strftime('%Y%m%d%H%M%S')}-{target_sha256[:6]}"


def path_id(index: int) -> str:
    return f"p{index:04d}"


def is_addr(s: str) -> bool:
    return bool(ADDR_RE.match(s))


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
