"""Console availability. The HTTP app resolves chat settings from YAML and the environment."""

from __future__ import annotations

import os


def is_enabled(configured: bool = True) -> bool:
    flag = os.environ.get("BEACONMCP_DASHBOARD_ENABLED", "").strip().lower()
    if not flag:
        return configured
    from ..config import _bool
    return _bool(flag, "BEACONMCP_DASHBOARD_ENABLED")


def has_chat() -> bool:
    """Environment-only compatibility check for callers without a loaded configuration."""
    return is_enabled() and bool(os.environ.get("GEMINI_API_KEY"))
