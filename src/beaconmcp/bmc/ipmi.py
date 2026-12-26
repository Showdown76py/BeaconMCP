"""Direct IPMI 2.0 over LAN using the local ipmitool executable."""

from __future__ import annotations

import asyncio
import contextlib
import os
import re
from typing import Any

from ..config import BMCDevice, Config
from ..utils import InactiveRequest, session_owner
from .base import controller_endpoint

_TIMEOUT = 30
_MAX_OUTPUT = 1024 * 1024


class GenericIPMIBackend:
    type = "ipmi"
    verify_tls = None

    def __init__(self, device: BMCDevice, config: Config) -> None:
        self.id = device.id
        self._device = device
        self._host, self._port = controller_endpoint(device.host, 623)
        self._slots = asyncio.Semaphore(2)
        self._power_lock = asyncio.Lock()

    def _argv(self, *extra: str) -> list[str]:
        port = ["-p", str(self._port)] if self._port != 623 else []
        return [
            "ipmitool",
            "-H",
            self._host,
            *port,
            "-U",
            self._device.user,
            "-E",
            "-I",
            "lanplus",
            *extra,
        ]

    def _env(self) -> dict[str, str]:
        # inherited IPMITOOL_PASSWORD takes precedence over IPMI_PASSWORD
        return {
            "PATH": os.environ.get("PATH", os.defpath),
            "LC_ALL": "C",
            "IPMI_PASSWORD": self._device.password,
        }

    async def _run(self, *extra: str) -> dict[str, Any]:
        try:
            async with asyncio.timeout(_TIMEOUT), self._slots:
                if extra[:2] == ("chassis", "power") and extra[-1] != "status":
                    await asyncio.to_thread(session_owner)
                return await self._execute(*extra)
        except InactiveRequest as exc:
            return exc.as_error()
        except FileNotFoundError:
            return {
                "error": "ipmitool is not installed on this host.",
                "code": "missing_binary",
            }
        except TimeoutError:
            return {"error": "ipmitool timed out.", "code": "timeout"}
        except Exception:
            return {"error": "Unable to run ipmitool.", "code": "ipmi_failed"}

    async def _execute(self, *extra: str) -> dict[str, Any]:
        proc = await asyncio.create_subprocess_exec(
            *self._argv(*extra),
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
            env=self._env(),
        )
        output = bytearray()
        try:
            assert proc.stdout is not None
            while chunk := await proc.stdout.read(65536):
                if len(output) + len(chunk) > _MAX_OUTPUT:
                    return {
                        "error": "ipmitool output exceeded the limit.",
                        "code": "too_large",
                    }
                output.extend(chunk)
            rc = await proc.wait()
        finally:
            if proc.returncode is None:
                with contextlib.suppress(ProcessLookupError):
                    proc.kill()
                # a full pipe can block wait() even after kill()
                await proc.communicate()

        if rc != 0:
            return {
                "error": f"ipmitool exited {rc}. Check the BMC connection and access.",
                "code": "ipmi_failed",
            }
        text = output.decode("utf-8", errors="replace").strip()
        if not text and extra[0] != "sel":
            return {"error": "ipmitool returned no data.", "code": "invalid_response"}
        return {"stdout": text}

    async def server_info(self) -> dict[str, Any]:
        result = await self._run("fru", "list")
        return result if "error" in result else {"fru": result["stdout"]}

    async def health(self) -> dict[str, Any]:
        result = await self._run("sdr", "elist")
        return result if "error" in result else {"sensors": result["stdout"]}

    async def power_status(self) -> dict[str, Any]:
        result = await self._run("chassis", "power", "status")
        if "error" in result:
            return {**result, "power_status": "unknown"}
        match = re.fullmatch(
            r"Chassis Power is (on|off)", result["stdout"], re.IGNORECASE
        )
        if not match:
            return {
                "power_status": "unknown",
                "code": "invalid_response",
                "error": "ipmitool returned an unknown power state.",
            }
        return {"power_status": match[1].lower(), "raw": result["stdout"]}

    async def _power(self, operation: str, action: str) -> dict[str, Any]:
        if self._power_lock.locked():
            return {"error": "A power action is in progress.", "code": "busy"}
        async with self._power_lock:
            result = await self._run("chassis", "power", operation)
        if "error" in result:
            return {**result, "state": "unknown"}
        return {
            "action": action,
            "result": "success",
            "state": "requested",
            "raw": result["stdout"],
        }

    async def power_on(self) -> dict[str, Any]:
        return await self._power("on", "power_on")

    async def power_off(self, force: bool = False) -> dict[str, Any]:
        result = await self._power("off" if force else "soft", "power_off")
        if "error" not in result:
            result["force"] = force
        return result

    async def power_reset(self) -> dict[str, Any]:
        return await self._power("reset", "power_reset")

    async def event_log(self, limit: int = 50) -> dict[str, Any]:
        limit = max(1, min(limit, 200))
        result = await self._run("sel", "list", "last", str(limit))
        if "error" in result:
            return result
        events = [ln for ln in result["stdout"].splitlines() if ln.strip()][-limit:]
        return {"events": events, "total": len(events)}
