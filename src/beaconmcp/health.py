"""Local liveness contract for the CLI, image and update watchdog."""

from __future__ import annotations

import json
import os
import sys
from http.client import HTTPConnection, HTTPException
from urllib.parse import urlsplit


MARKER = {"status": "ok", "server": "beaconmcp"}
_MAX_BODY = 4096


def local_health_url(host: str, port: int) -> str:
    if host in ("", "0.0.0.0"):
        host = "127.0.0.1"
    elif host == "::":
        host = "::1"
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    return f"http://{host}:{port}/health"


def configured_url() -> str:
    from .config import Config

    server = Config.load().server
    host = os.environ.get("BEACONMCP_HOST") or server.host
    port = os.environ.get("BEACONMCP_PORT") or server.port
    return local_health_url(host, int(port))


def matches(status: int, body: bytes) -> bool:
    if status != 200 or len(body) > _MAX_BODY:
        return False
    try:
        return json.loads(body) == MARKER
    except (ValueError, RecursionError):
        return False


def probe(url: str) -> bool:
    # no redirects or environment proxy for a local service check
    try:
        target = urlsplit(url)
        if target.scheme != "http" or not target.hostname or target.path != "/health":
            return False
        conn = HTTPConnection(target.hostname, target.port, timeout=3)
        try:
            conn.request("GET", "/health")
            response = conn.getresponse()
            return matches(response.status, response.read(_MAX_BODY + 1))
        finally:
            conn.close()
    except (OSError, ValueError, HTTPException):
        return False


if __name__ == "__main__":
    sys.exit(0 if probe(sys.argv[1] if len(sys.argv) > 1 else configured_url()) else 1)
