"""Security-related MCP tools (session termination, etc.)."""

from __future__ import annotations

from mcp.server.mcpserver import MCPServer

from ..auth import TokenStore, revoke_current_token


def register_security_tools(mcp: MCPServer) -> None:
    @mcp.tool()
    def security_end_session() -> dict[str, object]:
        """Revoke this bearer and any other tokens from the same OAuth sign-in.

        Call this as the very last step of a task when the caller has
        finished using the server. After this returns, every subsequent
        request made with the same bearer token will fail with 401.
        Separate sign-ins and unrelated API tokens are unaffected.

        Do not call this in the middle of a multi-step task; the next tool
        call would be rejected.

        Returns ``{"revoked": true}`` on success, or
        ``{"revoked": false, "reason": "..."}`` if no active token was found
        (e.g. called outside an HTTP request context).
        """
        if revoke_current_token():
            return {
                "revoked": True,
                "grace_s": TokenStore.REVOKE_GRACE_SECONDS,
                "message": (
                    "Bearer revoked. The current response can finish. "
                    "Sign in again before sending another request."
                ),
            }
        return {
            "revoked": False,
            "reason": "no active bearer token in request context",
        }
