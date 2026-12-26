"""One conversation turn, from admission to a durable terminal state."""

from __future__ import annotations

import asyncio
import json
import sqlite3
import time
from collections.abc import AsyncIterator, Callable
from contextlib import aclosing
from datetime import datetime, timezone
from typing import Any

from starlette.requests import Request

from .. import audit, confirm
from . import confirmations as policy
from .chat import (
    ChatEngine,
    ErrorEvent,
    TextDelta,
    ThinkingDelta,
    ToolCallEnd,
    ToolCallStart,
    ToolConfirmRequired,
    TurnInput,
    UsageAccumulated,
    assemble_assistant_message,
)
from .conversations import ConversationStore
from .session import Session
from .usage import BudgetBlock, UsageMeter, UsageStore


def _sse(event: str, data: Any) -> bytes:
    payload = json.dumps(data, ensure_ascii=False, allow_nan=False)
    return f"event: {event}\ndata: {payload}\n\n".encode()


def _quota_message(block: BudgetBlock) -> str:
    if block.window == "5h":
        window = "five-hour"
        when = (
            datetime.fromtimestamp(block.reset_at, timezone.utc).strftime("%H:%M UTC")
            if block.reset_at else None
        )
        note = f" The window resets at {when}." if when else ""
    else:
        window = "rolling seven-day"
        note = " Usage becomes available as older requests leave the window."
    return f"The {window} limit of ${block.limit_usd:.2f} has been reached.{note}"


def _snapshot(req: ToolConfirmRequired) -> str:
    return json.dumps([req.name, req.args], sort_keys=True, allow_nan=False)


class _Reviews:
    def __init__(
        self, store: policy.ConfirmationStore | None, session_id: str, active: Callable[[], bool],
    ) -> None:
        self.store = store
        self.session_id = session_id
        self.active = active
        self.pending: dict[int, tuple[ToolConfirmRequired, str, str, float, asyncio.Future[bool]]] = {}
        self.issued: list[str] = []

    def prompt(self, req: ToolConfirmRequired) -> bytes:
        approval_id = None
        if self.store:
            snapshot = _snapshot(req)
            deadline = time.monotonic() + policy.APPROVAL_TTL
            approval_id, future = self.store.create(session_id=self.session_id)
            self.issued.append(approval_id)
            self.pending[id(req)] = (req, approval_id, snapshot, deadline, future)
        return _sse("tool_confirm_required", {
            "id": req.id, "approval_id": approval_id, "expires_in": policy.APPROVAL_TTL,
            "question": confirm._message(req.name, req.args), "name": req.name, "args": req.args,
        })

    async def wait(self, req: ToolConfirmRequired) -> bool:
        entry = self.pending.pop(id(req), None)
        if entry is None or self.store is None:
            return False
        original, approval_id, snapshot, deadline, future = entry
        req.decision = "invalidated"
        try:
            if original is not req or _snapshot(req) != snapshot:
                return False
            answer = await asyncio.wait_for(future, timeout=deadline - time.monotonic())
            if time.monotonic() >= deadline:
                req.decision = "expired"
                return False
            if answer is not True:
                req.decision = "rejected"
                return False
            if not self.active() or _snapshot(req) != snapshot:
                return False
            req.decision = "approved"
            return True
        except TimeoutError:
            req.decision = "expired"
            return False
        finally:
            self.store.cancel(approval_id, session_id=self.session_id)

    def close(self) -> None:
        if self.store is not None:
            for approval_id in self.issued:
                self.store.cancel(approval_id, session_id=self.session_id)


def _record(
    usage: UsageStore, event: UsageAccumulated, client_id: str, conversation_id: str, message_id: str,
) -> None:
    tokens = {
        "prompt_tokens": event.prompt_tokens,
        "cached_tokens": event.cached_tokens,
        "output_tokens": event.output_tokens,
    }
    usage.record_turn(
        client_id=client_id, conversation_id=conversation_id, message_id=message_id,
        model=event.model, cost_usd=UsageMeter.cost_usd(event.model, **tokens), **tokens,
    )


async def stream_turn(
    request: Request,
    *,
    session: Session,
    active: Callable[[], bool],
    conversation_id: str,
    turn: TurnInput,
    engine: ChatEngine,
    store: ConversationStore,
    confirmations: policy.ConfirmationStore | None,
    usage: UsageStore | None,
) -> AsyncIterator[bytes]:
    owner = session.client_id
    if not active():
        yield _sse("session_expired", {})
        return
    with store.turn(owner, conversation_id) as ticket:
        if ticket is None:
            yield _sse("error", {"code": "turn_in_progress", "message": "Finish the active chat before sending another message."})
            return
        if not store.get(conversation_id, client_id=owner):
            yield _sse("error", {"code": "not_found", "message": "This conversation was deleted."})
            return

        def check_access() -> ErrorEvent | None:
            if not active() or not store.renew_turn(owner, ticket):
                return ErrorEvent("session_expired", "Your session changed. Sign in again.")
            if usage is not None and (block := usage.check_budget(owner)):
                return ErrorEvent("quota_exceeded", _quota_message(block))
            return None

        if error := check_access():
            yield _sse("error", {"code": error.code, "message": error.message})
            if usage is not None:
                yield _sse("usage_update", usage.snapshot(owner).to_json())
            return

        reviews = _Reviews(confirmations, session.session_id, active)
        turn.check_access = check_access
        turn.confirm_tool = reviews.wait
        turn.history = store.list_messages(conversation_id)
        store.patch(conversation_id, client_id=owner, model=turn.model, effort=turn.effort)
        store.add_user_message(conversation_id, turn.user_text)
        collected = []
        status = "aborted"
        saved = False
        try:
            async with aclosing(engine.run(turn)) as events:
                async for event in events:
                    if isinstance(event, UsageAccumulated):
                        if usage:
                            try:
                                _record(usage, event, owner, conversation_id, ticket)
                            except (OSError, sqlite3.Error, ValueError, OverflowError):
                                audit.emit("dashboard.usage.unavailable", client_id=owner)
                                status = "error"
                                yield _sse("error", {
                                    "code": "meter_unavailable",
                                    "message": "Usage could not be saved. Check storage before sending another request.",
                                })
                                break
                            yield _sse("usage_update", usage.snapshot(owner).to_json())
                        continue
                    collected.append(event)
                    if isinstance(event, TextDelta):
                        yield _sse("text_delta", {"text": event.text})
                    elif isinstance(event, ThinkingDelta):
                        yield _sse("thinking_delta", {"summary": event.summary})
                    elif isinstance(event, ToolCallStart):
                        yield _sse("tool_call", {"id": event.id, "name": event.name, "args": event.args})
                    elif isinstance(event, ToolConfirmRequired):
                        yield reviews.prompt(event)
                    elif isinstance(event, ToolCallEnd):
                        yield _sse("tool_result", {
                            "id": event.id, "status": event.status, "task": event.task,
                            "preview": event.preview, "duration_ms": event.duration_ms, "ui": event.ui,
                        })
                    elif isinstance(event, ErrorEvent):
                        status = "error"
                        yield _sse("error", {"code": event.code, "message": event.message})
                        break
                    if await request.is_disconnected():
                        yield _sse("aborted", {})
                        break
                else:
                    status = "complete"
        except Exception as exc:
            status = "error"
            audit.emit("dashboard.chat.interrupted", client_id=owner, reason=type(exc).__name__)
            yield _sse("error", {
                "code": "internal", "message": "The turn was interrupted. Verify any submitted operations.",
            })
        finally:
            reviews.close()
            try:
                if store.renew_turn(owner, ticket):
                    content, calls, thinking = assemble_assistant_message(collected)
                    store.add_assistant_message(
                        conversation_id, content=content, tool_calls=calls, thinking_summary=thinking,
                        model=turn.model, effort=turn.effort, status=status, message_id=ticket,
                    )
                    saved = True
            except sqlite3.Error:
                audit.emit("dashboard.history.unavailable", client_id=owner)

        if not saved:
            yield _sse("error", {"code": "history_unavailable", "message": "The final reply could not be saved."})
            return
        yield _sse("done", {"message_id": ticket, "status": status})
        if status == "complete" and not turn.history and active():
            title = await engine.title(model=turn.model, user_text=turn.user_text)
            current = store.get(conversation_id, client_id=owner)
            if title and current and not current.title:
                store.patch(conversation_id, client_id=owner, title=title)
                yield _sse("title_updated", {"conversation_id": conversation_id, "title": title})
