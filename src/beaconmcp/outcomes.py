"""Normalize application outcomes independently of MCP transport success."""

from typing import Any


def tool_outcome(result: Any) -> str:
    if not isinstance(result, dict):
        return "ok"

    state, status = result.get("state"), result.get("status")
    if state == "unknown":
        return "unknown"
    if status in ("timeout", "timed_out") or state == "timeout":
        return "timeout"
    if state in ("cancelled", "canceled") or status in ("cancelled", "canceled"):
        return "cancelled"
    if (
        "error" in result and result["error"] is not None
        or result.get("ok") is False
        or status in ("failed", "error", "failure")
        or state in ("failed", "error")
        or result.get("exit_code") not in (0, None)
    ):
        return "error"
    if result.get("partial") or result.get("errors"):
        return "partial"

    batch = result.get("results")
    if isinstance(batch, list) and batch and all(isinstance(item, dict) for item in batch):
        outcomes = {tool_outcome(item) for item in batch}
        return outcomes.pop() if len(outcomes) == 1 else "partial"

    if state is not None and not isinstance(state, str) or status is not None and not isinstance(status, str):
        return "unknown"
    if state == "requested":
        return "pending"
    if state in ("pending", "running", "warning"):
        return state
    if state == "succeeded":
        return "ok"
    if status in ("pending", "running", "warning"):
        return status
    if status == "unknown" or (result.get("upid") and state is None):
        return "unknown"
    if result.get("restart_scheduled") is True or result.get("result") == "requested":
        return "pending"
    return "ok"
