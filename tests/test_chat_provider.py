from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from types import SimpleNamespace

import pytest
from google.genai import types
from mcp import types as mcp

from beaconmcp.dashboard import mcp_bridge
from beaconmcp.dashboard.chat import (
    ErrorEvent,
    GeminiChatEngine,
    TextDelta,
    ToolCallEnd,
    ToolConfirmRequired,
    TurnInput,
    UsageAccumulated,
)


def _call(name="cluster_overview", **args):
    return types.Part(function_call=types.FunctionCall(name=name, args=args, id="provider-id"))


def _reply(*parts, finish="STOP", cached=20, prompt=110, output=8, thoughts=13):
    return types.GenerateContentResponse(
        candidates=[types.Candidate(
            index=0, finish_reason=finish, content=types.Content(role="model", parts=parts),
        )],
        usage_metadata=types.GenerateContentResponseUsageMetadata(
            prompt_token_count=prompt, cached_content_token_count=cached,
            candidates_token_count=output, thoughts_token_count=thoughts,
        ),
    )


def _turn(**kwargs):
    return TurnInput(
        history=[], user_text="inventory", model="gemini-3.1-pro-preview", effort="low",
        bearer="fixture", mcp_url="http://127.0.0.1/mcp", **kwargs,
    )


class Provider:
    def __init__(self):
        self.rounds = []
        self.requests = []
        self.calls = []
        self.closed = False
        self.engine = GeminiChatEngine(api_key="fixture")
        self.engine._client = SimpleNamespace(aio=SimpleNamespace(models=self))

    @asynccontextmanager
    async def open_session(self, *args, **kwargs):
        try:
            yield self
        finally:
            self.closed = True

    async def initialize(self):
        return SimpleNamespace(instructions="Read the inventory.")

    async def list_tools(self):
        return mcp.ListToolsResult(tools=[
            mcp.Tool(name="cluster_overview", input_schema={
                "type": "object", "properties": {"include_storage": {"type": "boolean"}},
            }),
            mcp.Tool(name="ssh_run", input_schema={
                "type": "object", "required": ["host", "command"],
                "properties": {"host": {"type": "string"}, "command": {"type": "string"}},
            }),
        ])

    async def call_tool(self, name, args):
        self.calls.append((name, args.copy()))
        return mcp.CallToolResult(content=[], structured_content={"partial": True, "nodes": []})

    async def generate_content_stream(self, *, model, contents, config):
        self.requests.append((list(contents), config))
        items = self.rounds.pop(0)

        async def chunks():
            for item in items:
                if isinstance(item, BaseException):
                    raise item
                yield item

        return chunks()

    async def run(self, **kwargs):
        return [event async for event in self.engine.run(_turn(**kwargs))]


@pytest.fixture
def provider(monkeypatch):
    client = Provider()
    monkeypatch.setattr(mcp_bridge, "open_session", client.open_session)
    return client


async def test_real_types_preserve_signed_parts_usage_and_pending_results(provider):
    signed_text = types.Part(text="Checking.", thought_signature=b"visible-signature")
    call = _call(include_storage=True)
    call.thought_signature = b"call-signature"
    provider.rounds = [
        [_reply(signed_text, call)],
        [_reply(types.Part(text="Partial inventory."))],
    ]
    events = await provider.run()
    assert provider.closed
    assert provider.calls == [("cluster_overview", {"include_storage": True})]
    assert [e.status for e in events if isinstance(e, ToolCallEnd)] == ["partial"]
    assert [e.output_tokens for e in events if isinstance(e, UsageAccumulated)] == [21, 21]
    assert [e.cached_tokens for e in events if isinstance(e, UsageAccumulated)] == [20, 20]
    contents, config = provider.requests[-1]
    assert config.automatic_function_calling.disable
    assert contents[-2].parts == [signed_text, call]
    response = contents[-1].parts[0].function_response
    assert response.id == "provider-id" and response.response["outcome"] == "partial"
    assert "".join(e.text for e in events if isinstance(e, TextDelta)) == "Checking.\n\nPartial inventory."


@pytest.mark.parametrize("reason", ["SAFETY", "MAX_TOKENS", "MALFORMED_FUNCTION_CALL"])
async def test_a_nonterminal_or_blocked_reply_never_submits_an_action(provider, reason):
    provider.rounds = [[_reply(_call(), finish=reason)]]
    events = await provider.run()
    assert not provider.calls
    assert isinstance(events[-1], ErrorEvent) and events[-1].code == "incomplete_response"


@pytest.mark.parametrize("parts", [
    [_call("missing")], [_call(typo=True)], [_call(), _call()], [_call("ssh_run", host="orion")],
    [_call(include_storage="false")],
])
async def test_invalid_or_multiple_calls_do_not_reach_mcp(provider, parts):
    provider.rounds = [[_reply(*parts)]]
    events = await provider.run()
    assert not provider.calls
    assert not any(isinstance(e, ToolConfirmRequired) for e in events)
    assert events[-1].code == "invalid_tool_call"


async def test_empty_provider_reply_is_not_success(provider):
    provider.rounds = [[types.GenerateContentResponse()]]
    events = await provider.run()
    assert isinstance(events[-1], ErrorEvent) and events[-1].code == "empty_response"


async def test_an_extra_candidate_cannot_request_a_second_operation(provider):
    chunk = _reply(types.Part(text="Read only"))
    chunk.candidates.append(_reply(_call()).candidates[0])
    provider.rounds = [[chunk]]
    events = await provider.run()
    assert not provider.calls
    assert isinstance(events[-1], ErrorEvent)


async def test_no_retry_after_a_tool_boundary_and_completed_round_is_metered(provider):
    provider.rounds = [[_reply(_call())], [RuntimeError("503 fixture")]]
    events = await provider.run()
    assert len(provider.calls) == 1 and len(provider.requests) == 2
    assert [e.prompt_tokens for e in events if isinstance(e, UsageAccumulated)] == [110]
    assert events[-1].code == "upstream_unavailable"
    assert provider.closed


async def test_approval_is_rechecked_before_dispatch(provider):
    provider.rounds = [[_reply(_call("ssh_run", host="test", command="true"))]]
    revoked = False

    async def confirm(req):
        nonlocal revoked
        revoked = True
        return True

    events = await provider.run(
        confirm_tool=confirm,
        check_access=lambda: ErrorEvent("session_expired", "Sign in again.") if revoked else None,
    )
    assert any(isinstance(e, ToolConfirmRequired) for e in events)
    assert not provider.calls and events[-1].code == "session_expired"


async def test_tool_denial_cannot_become_approval_or_dispatch(provider):
    provider.rounds = [
        [_reply(_call("ssh_run", host="test", command="true"))],
        [_reply(types.Part(text="Cancelled."))],
    ]

    async def confirm(req):
        req.decision = "rejected"
        return False

    events = await provider.run(confirm_tool=confirm)
    assert not provider.calls
    assert [e.status for e in events if isinstance(e, ToolCallEnd)] == ["rejected"]
    assert provider.requests[-1][0][-1].parts[0].function_response.response["error"]


@pytest.mark.parametrize("allow", [False, True])
async def test_web_search_only_when_chosen_for_this_turn(provider, allow):
    provider.rounds = [[_reply(types.Part(text="Result"))]]
    await provider.run(**({"allow_search": True} if allow else {}))
    tools = provider.requests[0][1].tools
    assert any(t.google_search is not None for t in tools) is allow


async def test_title_does_not_send_the_first_prompt_again(provider):
    assert await provider.engine.title(model="gemini-3.6-flash", user_text="Check cluster status")
    assert provider.requests == []


async def test_cancel_during_initialization_closes_mcp(provider):
    async def cancelled():
        raise asyncio.CancelledError

    provider.initialize = cancelled
    with pytest.raises(asyncio.CancelledError):
        await provider.run()
    assert provider.closed


async def test_mcp_bridge_never_reads_environment_proxies(monkeypatch):
    seen = []
    real_client = mcp_bridge.httpx2.AsyncClient

    def track(**kwargs):
        seen.append(kwargs.get("trust_env", True))
        return real_client(**kwargs)

    @asynccontextmanager
    async def fake(*args, **kwargs):
        raise RuntimeError("no network")
        yield

    monkeypatch.setattr(mcp_bridge.httpx2, "AsyncClient", track)
    monkeypatch.setattr(mcp_bridge, "streamable_http_client", fake)
    with pytest.raises(RuntimeError, match="no network"):
        async with mcp_bridge.open_session("http://127.0.0.1/mcp", "fixture"):
            pytest.fail("unreachable")
    assert seen == [False]


async def test_partial_billing_is_kept_on_a_failed_stream(provider):
    provider.rounds = [[_reply(types.Part(text="Checking"), finish=None), OSError("provider unavailable")]]
    events = await provider.run()
    assert [e.output_tokens for e in events if isinstance(e, UsageAccumulated)] == [21]
    assert isinstance(events[-1], ErrorEvent)
    assert provider.closed


@pytest.mark.parametrize("condition", ["no-stop", "no-usage", "partial"])
async def test_incomplete_stream_never_runs_a_tool(provider, condition):
    reply = _reply(_call(), finish=None if condition == "no-stop" else "STOP")
    if condition == "no-usage":
        reply.usage_metadata = None
    if condition == "partial":
        reply.candidates[0].content.parts[0].function_call.will_continue = True
    provider.rounds = [[reply]]
    events = await provider.run()
    assert not provider.calls
    assert isinstance(events[-1], ErrorEvent)


async def test_closing_while_review_is_open_releases_mcp_without_submission(provider):
    provider.rounds = [[_reply(_call("ssh_run", host="test", command="true"))]]
    stream = provider.engine.run(_turn())
    async for event in stream:
        if isinstance(event, ToolConfirmRequired):
            await stream.aclose()
            break
    assert provider.closed and not provider.calls


async def test_next_turn_does_not_repeat_an_interrupted_request(provider):
    prior = [
        SimpleNamespace(role="user", content="Interrupted instruction", status="complete"),
        SimpleNamespace(role="assistant", content="Incomplete reply", status="error"),
    ]
    contents = provider.engine._build_contents(prior, "Check current state")
    assert len(contents) == 1
    assert contents[0].parts[0].text == "Check current state"


@pytest.mark.parametrize("node,expected", [("orion", True), ("other", False)])
async def test_pending_task_carries_only_its_matching_reference(provider, node, expected):
    upid = "UPID:orion:00001234:00000001:640B77FA:qmstart:201:ops@pve!api:"

    async def tools():
        return mcp.ListToolsResult(tools=[mcp.Tool(name="proxmox_vm_start", input_schema={
            "type": "object", "properties": {"node": {"type": "string"}, "vmid": {"type": "integer"}},
        })])

    async def submit(name, args):
        return mcp.CallToolResult(content=[], structured_content={
            "node": node, "upid": upid, "state": "pending", "extra": "not part of the task reference",
        })

    async def approve(request):
        return True

    provider.call_tool = submit
    provider.list_tools = tools
    provider.rounds = [
        [_reply(_call("proxmox_vm_start", node="orion", vmid=201))],
        [_reply(types.Part(text="Submitted."))],
    ]
    events = await provider.run(confirm_tool=approve)
    result = next(e for e in events if isinstance(e, ToolCallEnd))
    assert result.status == "pending"
    assert result.task == ({"node": node, "upid": upid} if expected else None)


@pytest.mark.parametrize("targets", [("only-one",), ("left", "right"), ()])
async def test_power_confirmation_has_an_unambiguous_target(provider, monkeypatch, targets):
    from beaconmcp import confirm

    monkeypatch.setattr(confirm, "_bmc_targets", targets)
    monkeypatch.setattr(confirm, "_active_tools", frozenset({"bmc_power_off"}))

    async def tools():
        return mcp.ListToolsResult(tools=[mcp.Tool(name="bmc_power_off", input_schema={
            "type": "object", "properties": {"device_id": {"type": ["string", "null"]}},
        })])

    async def approve(request):
        return True

    provider.list_tools = tools
    provider.rounds = [[_reply(_call("bmc_power_off"))], [_reply(types.Part(text="Next."))]]
    events = await provider.run(confirm_tool=approve)
    cards = [event for event in events if isinstance(event, ToolConfirmRequired)]
    if len(targets) == 1:
        assert len(cards) == 1
        assert cards[0].args == {"device_id": "only-one"}
        assert provider.calls == [("bmc_power_off", cards[0].args)]
    else:
        assert not cards and not provider.calls
        assert any(isinstance(event, ErrorEvent) and event.code == "invalid_target" for event in events)
