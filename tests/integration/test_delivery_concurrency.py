import asyncio
import json
import math
import threading
import time
from types import SimpleNamespace

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from hermes_feishu_card import hook_runtime, server
from hermes_feishu_card.delivery import FeishuAPIError
from hermes_feishu_card.events import SidecarEvent
from hermes_feishu_card.feishu_client import FeishuClient, FeishuClientConfig
from hermes_feishu_card.native_handoff import NativeHandoffStore
from hermes_feishu_card.render import render_card_result
from hermes_feishu_card.session import CardSession


def payload(kind, seq, data=None, message_id="om_audit"):
    return dict(
        schema_version="1",
        event=kind,
        sequence=seq,
        data=data or {},
        message_id=message_id,
        chat_id="oc_audit",
        conversation_id="oc_audit",
        platform="feishu",
        created_at=1777017600.0 + seq,
    )


class Client:
    def __init__(self):
        self.sent = []
        self.updated = []
        self.texts = []

    async def send_card(self, chat_id, card, **kwargs):
        self.sent.append(card)
        return f"om_card_{len(self.sent)}"

    async def update_card_message(self, message_id, card):
        self.updated.append(card)

    async def send_text_message(self, chat_id, text, **kwargs):
        self.texts.append(text)
        return "om_notice"


@pytest.fixture
async def display_app(tmp_path):
    fake = Client()
    app = server.create_app(
        fake,
        integrity_mode="off",
        card_config={"completion_notify": {"enabled": True}},
        native_handoff_store=NativeHandoffStore(tmp_path / "handoff"),
    )
    async with TestClient(TestServer(app)) as http:
        yield fake, app, http


@pytest.mark.asyncio
async def test_alias_events_wait_for_owner_lock(display_app, monkeypatch):
    fake, app, http = display_app
    assert (
        await http.post("/events", json=payload("message.started", 0))
    ).status == 200
    owner_key = "om_audit"
    session = app[server.SESSIONS_KEY][owner_key]
    lock = app[server.MESSAGE_LOCKS_KEY][owner_key]
    resolved = asyncio.Event()
    original_resolve = server._resolve_session_key

    def resolve(app, event):
        if event.message_id == "legacy_alias":
            resolved.set()
        return original_resolve(app, event)

    monkeypatch.setattr(server, "_resolve_session_key", resolve)
    await lock.acquire()
    request = asyncio.create_task(
        http.post(
            "/events",
            json=payload(
                "answer.delta",
                1,
                {"text": "preserved tail", "reply_to_message_id": owner_key},
                message_id="legacy_alias",
            ),
        )
    )
    try:
        await asyncio.wait_for(resolved.wait(), 1)
        assert session.last_sequence == 0
        assert not session.answer_text
    finally:
        lock.release()
        response = await request
        assert response.status == 200
    assert session.answer_text == "preserved tail"
    terminal = payload("message.completed", 2, {"answer": "preserved tail FINAL"})
    assert (await http.post("/events", json=terminal)).status == 200
    controller = app[server.FLUSH_CONTROLLERS_KEY].get(owner_key)
    if controller is not None:
        assert await controller.drain(2)
    assert (await http.post("/events", json=terminal)).status == 200
    assert (
        await http.post("/events", json=payload("answer.delta", 3, {"text": "LATE"}))
    ).status == 200
    assert len(fake.sent) == 1
    assert session.answer_text == "preserved tail FINAL"
    assert "FINAL" in json.dumps(fake.updated[-1])


@pytest.mark.asyncio
async def test_send_outcome_remains_unknown_after_retry_rejection(monkeypatch):
    from hermes_feishu_card import feishu_client

    async def no_delay(_):
        pass

    monkeypatch.setattr(feishu_client, "_sleep", no_delay)
    requests = []

    async def send(request):
        requests.append(await request.json())
        if len(requests) == 1:
            return web.Response(status=503, text="lost acknowledgement")
        return web.json_response({"code": 230001}, status=400)

    api = web.Application()
    api.router.add_post("/im/v1/messages", send)
    async with TestServer(api) as endpoint:
        client = FeishuClient(
            FeishuClientConfig(
                "fixture-app",
                "fixture-secret",
                base_url=str(endpoint.make_url("/")).rstrip("/"),
            )
        )
        client._tenant_access_token = "fixture-token"
        client._tenant_access_token_expires_at = float("inf")
        with pytest.raises(feishu_client.FeishuAPIError) as raised:
            await client.send_card(
                "oc_fixture", {"elements": []}, delivery_uuid="audit-delivery"
            )
    assert len(requests) == 2
    assert requests[0]["uuid"] == requests[1]["uuid"]
    assert raised.value.outcome == "unknown"


@pytest.mark.parametrize(
    "duration",
    [
        pytest.param(float("inf"), id="infinity"),
        pytest.param(float("nan"), id="nan"),
        pytest.param("Infinity", id="string-infinity"),
        pytest.param(10**1000, id="overflow"),
        pytest.param(-1, id="negative"),
        pytest.param(True, id="boolean"),
    ],
)
def test_invalid_terminal_duration_keeps_final_answer(duration):
    session = CardSession("oc_audit", "om_audit", "oc_audit")
    assert session.apply(
        SidecarEvent.from_dict(
            payload(
                "message.completed",
                1,
                {"answer": "complete final answer", "duration": duration},
            )
        )
    )
    assert math.isfinite(session.duration) and session.duration == 0
    rendered = render_card_result(session)
    assert "complete final answer" in json.dumps(rendered.card, ensure_ascii=False)


@pytest.mark.parametrize("kind", ["internal", "composite", "user"])
@pytest.mark.asyncio
async def test_completion_notice_follows_ingress_turn_kind(
    display_app, kind, monkeypatch
):
    fake, app, http = display_app
    monkeypatch.setattr(hook_runtime, "_SEQUENCES", {})
    source = SimpleNamespace(
        platform="feishu", chat_id="oc_audit", message_id="om_anchor"
    )
    event = SimpleNamespace(
        internal=kind != "user",
        message_id={
            "internal": "",
            "composite": '["completion", "fixture-process"]',
            "user": "om_user",
        }[kind],
    )
    source = hook_runtime.queued_followup_source(source, event)
    values = {"source": source, "event": event}
    started = hook_runtime.build_event("message.started", values)
    assert started is not None
    assert (await http.post("/events", json=started)).status == 200
    completed = hook_runtime.build_event(
        "message.completed", {**values, "answer": "complete FINAL"}
    )
    assert completed is not None
    assert (await http.post("/events", json=completed)).status == 200
    key = server._session_key(SidecarEvent.from_dict(completed))
    controller = app[server.FLUSH_CONTROLLERS_KEY].get(key)
    if controller is not None:
        assert await controller.drain(2)
    assert len(fake.texts) == (1 if kind == "user" else 0)
    assert app[server.SESSIONS_KEY][key].answer_text == "complete FINAL"
    assert len(fake.sent) == 1
    assert (await http.post("/events", json=completed)).status == 200
    assert len(fake.texts) == (1 if kind == "user" else 0)


@pytest.mark.parametrize(
    "outcome", ["not_sent", "unknown", "exception", "delivered", "native"]
)
@pytest.mark.asyncio
async def test_platform_notice_failure_has_one_visible_fallback(monkeypatch, outcome):
    sent = []

    class Adapter:
        name = "feishu"

    class Runner:
        adapters = {"feishu": Adapter()}

        async def _hfc_original_deliver_platform_notice(self, source, content):
            sent.append((source, content))
            return SimpleNamespace(success=True)

    async def send_notice(*args, **kwargs):
        if outcome == "exception":
            raise RuntimeError("failure")
        return SimpleNamespace(
            success=outcome == "delivered",
            error=(
                "delivery_disposition=native"
                if outcome == "native"
                else "delivery_outcome=" + outcome
            ),
        )

    monkeypatch.setattr(hook_runtime, "_hfc_send_system_notice_card", send_notice)
    content = "📬 No home channel is set for Feishu."
    source = SimpleNamespace(
        platform="feishu", chat_id="oc_fixture", message_id="om_anchor", thread_id="omt_fixture",
    )
    result = await hook_runtime._hfc_deliver_platform_notice_with_card(Runner(), source, content)
    assert result.success
    if outcome == "delivered":
        assert not sent
    else:
        expected = content if outcome in {"not_sent", "native"} else hook_runtime._NOTICE_UNCERTAIN_WARNING
        assert sent == [(source, expected)]


@pytest.mark.asyncio
async def test_platform_plain_notice_timeout_does_not_repeat_original_text(monkeypatch):
    sent = []

    class Adapter:
        name = "feishu"

        async def _hfc_original_send(self, chat_id, text, **kwargs):
            sent.append((chat_id, text, kwargs["reply_to"]))
            raise asyncio.TimeoutError

    class Runner:
        adapters = {"feishu": Adapter()}

        async def _hfc_original_deliver_platform_notice(self, source, content):
            sent.append((source.chat_id, content, source.message_id))
            return SimpleNamespace(success=True)

    async def allow(*args, **kwargs):
        return True

    monkeypatch.setattr(hook_runtime, "_hfc_direct_card_allowed_async", allow)
    source = SimpleNamespace(
        platform="feishu", chat_id="oc_fixture", message_id="om_anchor", thread_id="omt_fixture",
    )
    result = await hook_runtime._hfc_deliver_platform_notice_with_card(
        Runner(), source, "♻️ Gateway restarted successfully. Your session continues.",
    )
    assert result.success
    assert sent == [
        ("oc_fixture", hook_runtime._HFC_GATEWAY_ONLINE_TEXT, "om_anchor"),
        ("oc_fixture", hook_runtime._NOTICE_UNCERTAIN_WARNING, "om_anchor"),
    ]


@pytest.mark.parametrize("delivery", [None, {"outcome": "not_sent"}, {"outcome": "unknown"}, {}])
async def test_anchored_notice_only_changes_route_after_a_definitive_skip(monkeypatch, delivery):
    scopes = []

    async def post(url, event, timeout):
        scopes.append(event["data"]["notice_scope"])
        if len(scopes) > 1:
            return {"ok": True, "applied": True, "delivery": {"outcome": "delivered"}}
        result = {"ok": True, "applied": False}
        if delivery is not None:
            result["delivery"] = delivery
        return result

    monkeypatch.setattr(hook_runtime, "_post_json_ordered_response", post)
    monkeypatch.setattr(hook_runtime, "_hfc_direct_card_allowed_async", lambda *args: asyncio.sleep(0, True))
    result = await hook_runtime._hfc_send_system_notice_card(
        object(), chat_id="oc_fixture", existing_message_id="om_existing",
        content="📬 No home channel is set for Feishu.",
    )

    if delivery in (None, {"outcome": "not_sent"}):
        assert scopes == ["session", "independent"]
        assert result.success
    else:
        assert scopes == ["session"]
        assert result.error == "delivery_outcome=unknown"


@pytest.mark.parametrize("outcome", ["unknown", "not_sent"])
async def test_notice_edit_only_falls_back_for_a_definitive_failure(monkeypatch, outcome):
    edits = []

    class Adapter:
        async def _hfc_original_edit_message(self, chat_id, message_id, content):
            edits.append((chat_id, message_id, content))
            return SimpleNamespace(success=True)

    async def send_notice(*args, **kwargs):
        return SimpleNamespace(success=False, error=f"delivery_outcome={outcome}")

    monkeypatch.setattr(hook_runtime, "_hfc_send_system_notice_card", send_notice)
    content = "📬 No home channel is set for Feishu."
    monkeypatch.setattr(
        hook_runtime, "_hfc_classify_adapter_notice",
        lambda *args, **kwargs: (hook_runtime._hfc_classify_system_notice(content), None),
    )
    result = await hook_runtime._hfc_edit_message_with_system_notice_card(
        Adapter(), "oc_fixture", "om_existing", content
    )
    if outcome == "unknown":
        assert not result.success
        assert not edits
    else:
        assert result.success
        assert edits == [("oc_fixture", "om_existing", content)]


@pytest.mark.parametrize("failure", ["timeout", "empty_ack", "rejected"])
async def test_completion_notice_preserves_send_outcome(display_app, monkeypatch, failure):
    fake, app, http = display_app

    async def send_text(chat_id, text, **kwargs):
        fake.texts.append(text)
        if failure == "timeout":
            raise asyncio.TimeoutError
        if failure == "rejected":
            raise FeishuAPIError("fixture rejection", outcome="not_sent")
        return ""

    monkeypatch.setattr(fake, "send_text_message", send_text)
    assert (await http.post("/events", json=payload("message.started", 0))).status == 200
    completed = payload("message.completed", 1, {"answer": "answer stays visible"})
    assert (await http.post("/events", json=completed)).status == 200
    controller = app[server.FLUSH_CONTROLLERS_KEY].get("om_audit")
    if controller is not None:
        assert await controller.drain(2)
    assert (await http.post("/events", json=completed)).status == 200
    session = app[server.SESSIONS_KEY]["om_audit"]
    assert session.terminal_delivery_state == "delivered"
    assert session.completion_notify_state == ("not_sent" if failure == "rejected" else "unknown")
    assert len(fake.texts) == 1


@pytest.mark.parametrize(
    "actor,allowed,chat",
    [
        ("", True, "oc_fixture"),
        ("ou_fixture", False, "oc_fixture"),
        ("ou_fixture", True, ""),
        (" ", True, "oc_fixture"),
        ("ou_fixture", True, " "),
        ("ou_fixture", True, "oc_fixture"),
        ("ou_fixture", None, "oc_fixture"),
    ],
)
def test_interaction_select_checks_native_actor_admission(
    monkeypatch, actor, allowed, chat
):
    posted = []
    adapter = SimpleNamespace()
    if allowed is not None:
        adapter._allow_group_message = lambda *args, **kwargs: allowed
    data = SimpleNamespace(
        event=SimpleNamespace(
            context=SimpleNamespace(open_chat_id=chat),
            operator=SimpleNamespace(open_id=actor),
        )
    )
    monkeypatch.setattr(
        hook_runtime,
        "_post_json_sync_response",
        lambda *args: posted.append(args) or {"ok": True},
    )
    hook_runtime._hfc_handle_interaction_select_action(
        adapter,
        data,
        {
            "interaction_id": "audit-approval",
            "token": "fixture-token",
            "choice": "once",
        },
    )
    assert len(posted) == int(bool(actor.strip() and allowed and chat.strip()))


@pytest.mark.parametrize("rejection", [None, "dm_policy_rejected", RuntimeError()])
def test_interaction_select_uses_verified_dm_admission(monkeypatch, rejection):
    posted = []

    def admit(sender, message):
        assert sender.sender_id.open_id == "ou_fixture"
        assert message.chat_type == "p2p"
        if isinstance(rejection, Exception):
            raise rejection
        return rejection

    adapter = SimpleNamespace(
        _chat_info_cache={"oc_fixture": {"raw_type": "p2p"}},
        _admit=admit, _allow_group_message=lambda *args, **kwargs: False,
    )
    data = SimpleNamespace(event=SimpleNamespace(
        context=SimpleNamespace(open_chat_id="oc_fixture"),
        operator=SimpleNamespace(open_id="ou_fixture"),
    ))
    monkeypatch.setattr(hook_runtime, "_post_json_sync_response", lambda *args: posted.append(args))
    hook_runtime._hfc_handle_interaction_select_action(adapter, data, {
        "interaction_id": "fixture", "token": "placeholder", "choice": "once",
    })
    assert len(posted) == (1 if rejection is None else 0)


@pytest.mark.parametrize(
    "verified_group,dm_allowed,group_allowed,forwards",
    [(True, False, True, True), (True, True, False, False),
     (False, False, True, False), (False, True, False, False), (False, True, True, True)],
)
def test_interaction_select_checks_both_policies_for_an_uncached_chat(
    monkeypatch, verified_group, dm_allowed, group_allowed, forwards,
):
    posted = []
    adapter = SimpleNamespace(
        _chat_info_cache={"oc_fixture": {"type": "group"}} if verified_group else {},
        _admit=lambda *args: None if dm_allowed else "dm_policy_rejected",
        _allow_group_message=lambda *args, **kwargs: group_allowed,
    )
    data = SimpleNamespace(event=SimpleNamespace(
        context=SimpleNamespace(open_chat_id="oc_fixture", chat_type="group"),
        operator=SimpleNamespace(open_id="ou_fixture"),
    ))
    monkeypatch.setattr(hook_runtime, "_post_json_sync_response", lambda *args: posted.append(args))
    hook_runtime._hfc_handle_interaction_select_action(adapter, data, {
        "interaction_id": "fixture", "token": "placeholder", "choice": "once",
    })
    assert len(posted) == int(forwards)


@pytest.mark.parametrize("mode", ["async", "sync"])
@pytest.mark.asyncio
async def test_concurrent_model_choices_call_original_handler_once(mode):
    entered, release = asyncio.Event(), asyncio.Event()
    calls = []

    async def select(*args):
        calls.append(args)
        entered.set()
        await release.wait()
        return "selected"

    item = {
        "on_model_selected": select,
        "message_id": "om_picker",
        "chat_id": "oc_fixture",
    }
    state = {"picker": item}
    adapter = SimpleNamespace(
        _loop=asyncio.get_running_loop(), _hfc_model_picker_state=state
    )
    data = SimpleNamespace(
        event=SimpleNamespace(
            context=SimpleNamespace(open_chat_id="oc_fixture"),
            operator=SimpleNamespace(open_id="ou_fixture"),
        )
    )
    value = {
        "hfc_model_picker_id": "picker",
        "hfc_choice": json.dumps({"provider": "fixture", "model": "fixture-model"}),
    }

    async def resolve():
        if mode == "sync":
            return await asyncio.to_thread(
                hook_runtime._hfc_resolve_native_model_action, adapter, data, value
            )
        return await hook_runtime._hfc_resolve_native_model_action_async(
            adapter, data, value
        )

    first = asyncio.create_task(resolve())
    await asyncio.wait_for(entered.wait(), 1)
    second = asyncio.create_task(resolve())
    await asyncio.sleep(0)
    release.set()
    results = await asyncio.gather(first, second)
    assert len(calls) == 1
    assert sum(r is not None for r in results) == 1
    assert await resolve() is None
    assert len(calls) == 1


@pytest.mark.asyncio
async def test_model_choice_keeps_replacement_picker(monkeypatch):
    calls = []
    item = {
        "chat_id": "oc_fixture",
        "on_model_selected": lambda *args: calls.append(args),
    }
    successor = {"chat_id": "oc_fixture", "message_id": "om_successor"}
    state = {"picker": item}
    adapter = SimpleNamespace(
        _loop=asyncio.get_running_loop(), _hfc_model_picker_state=state
    )
    data = SimpleNamespace(
        event=SimpleNamespace(
            context=SimpleNamespace(open_chat_id="oc_fixture"),
            operator=SimpleNamespace(open_id="ou_fixture"),
        )
    )
    value = {
        "hfc_model_picker_id": "picker",
        "hfc_choice": json.dumps({"provider": "fixture", "model": "fixture-model"}),
    }

    def changed(*args):
        state["picker"] = successor
        return True

    monkeypatch.setattr(hook_runtime, "_hfc_model_picker_choice_allowed", changed)
    assert (
        await hook_runtime._hfc_resolve_native_model_action_async(adapter, data, value)
        is None
    )
    assert state["picker"] is successor
    assert not calls


async def test_model_choice_cannot_claim_after_provider_view_changes(monkeypatch):
    calls = []
    item = {
        "chat_id": "oc_fixture",
        "providers": [{"slug": "fixture", "models": ["example"]}],
        "selected_provider": "fixture",
        "on_model_selected": lambda *args: calls.append(args),
    }
    state = {"picker": item}
    adapter = SimpleNamespace(_loop=asyncio.get_running_loop(), _hfc_model_picker_state=state)
    data = SimpleNamespace(event=SimpleNamespace(
        context=SimpleNamespace(open_chat_id="oc_fixture"),
        operator=SimpleNamespace(open_id="ou_fixture"),
    ))
    value = {"hfc_model_picker_id": "picker", "hfc_choice": '{"provider":"fixture","model":"example"}'}
    original_claim = hook_runtime._hfc_claim_model_picker

    def claim_after_back(adapter, prepared, selected):
        assert hook_runtime._hfc_set_model_picker_provider(adapter, prepared, "")
        return original_claim(adapter, prepared, selected)

    monkeypatch.setattr(hook_runtime, "_hfc_claim_model_picker", claim_after_back)
    assert await hook_runtime._hfc_resolve_native_model_action_async(adapter, data, value) is None
    assert state["picker"] is item and item["selected_provider"] == ""
    assert not calls


async def test_inline_model_picker_does_not_repeat_an_unconfirmed_result_send(monkeypatch):
    submitted, sends = [], []

    async def send(**kwargs):
        sends.append(kwargs)
        raise asyncio.TimeoutError

    async def update(*args):
        return False

    adapter = SimpleNamespace(
        _loop=asyncio.get_running_loop(),
        _hfc_model_picker_state={"picker": {"chat_id": "oc_fixture", "message_id": "om_picker"}},
        _submit_on_loop=lambda loop, coro: submitted.append(coro) or True,
        _feishu_send_with_retry=send,
    )
    data = SimpleNamespace(event=SimpleNamespace(
        context=SimpleNamespace(open_chat_id="oc_fixture"),
        operator=SimpleNamespace(open_id="ou_fixture"),
    ))
    monkeypatch.setattr(hook_runtime, "_hfc_update_native_command_card", update)
    monkeypatch.setattr(hook_runtime, "_hfc_direct_card_allowed_async", lambda *args: asyncio.sleep(0, True))
    hook_runtime._hfc_handle_native_model_action(adapter, data, {
        "hfc_model_picker_id": "picker", "hfc_choice": '{"provider":"fixture","model":"example"}',
    })
    assert len(submitted) == 1
    await submitted[0]
    assert len(sends) == 1 and sends[0]["reply_to"] == "om_picker"


@pytest.mark.parametrize("accept_schedule", [True, False])
@pytest.mark.asyncio
async def test_inline_model_picker_claims_before_acknowledging(monkeypatch, accept_schedule):
    calls, submitted = [], []
    loop = asyncio.get_running_loop()

    async def select(*args):
        calls.append(args)
        return "selected"

    async def update(*args):
        return True

    def submit(target_loop, coro):
        assert target_loop is loop
        if accept_schedule:
            submitted.append(coro)
        return accept_schedule

    item = {"chat_id": "oc_fixture", "message_id": "om_picker", "on_model_selected": select}
    state = {"picker": item}
    adapter = SimpleNamespace(_loop=loop, _submit_on_loop=submit, _hfc_model_picker_state=state)
    data = SimpleNamespace(event=SimpleNamespace(
        context=SimpleNamespace(open_chat_id="oc_fixture"),
        operator=SimpleNamespace(open_id="ou_fixture"),
    ))
    value = {"hfc_model_picker_id": "picker", "hfc_choice": '{"provider":"fixture","model":"example"}'}
    monkeypatch.setattr(hook_runtime, "_hfc_raw_feishu_callback_response", lambda adapter, card: card)
    monkeypatch.setattr(hook_runtime, "_hfc_empty_feishu_callback_response", lambda adapter: None)
    monkeypatch.setattr(hook_runtime, "_hfc_interaction_failure_response", lambda adapter: "failed")
    monkeypatch.setattr(hook_runtime, "_hfc_update_native_command_card", update)
    response = hook_runtime._hfc_handle_native_model_action(adapter, data, value)
    if not accept_schedule:
        assert response == "failed"
        assert state["picker"] is item
        assert not submitted and not calls
        return
    try:
        assert response["header"]["title"]["content"] == "模型切换中"
        assert not state
        assert hook_runtime._hfc_handle_native_model_action(adapter, data, value) is None
        assert len(submitted) == 1
    finally:
        await asyncio.gather(*submitted)
    assert calls == [("oc_fixture", "example", "fixture")]


async def test_resume_picker_claims_once_across_callback_threads(monkeypatch):
    both_read = threading.Barrier(2)
    submitted = []
    item = {
        "chat_id": "oc_fixture", "chat_type": "group", "operator_open_id": "ou_fixture",
        "allowed_session_ids": {"example"}, "expires_at": time.time() + 30,
    }
    state = {"picker": item}

    def authorize(*args, **kwargs):
        both_read.wait(timeout=2)
        return True

    adapter = SimpleNamespace(
        _loop=asyncio.get_running_loop(), _hfc_resume_picker_state=state,
        _allow_group_message=authorize,
        _submit_on_loop=lambda loop, coroutine: submitted.append(coroutine) or False,
    )
    data = SimpleNamespace(event=SimpleNamespace(
        context=SimpleNamespace(open_chat_id="oc_fixture"),
        operator=SimpleNamespace(open_id="ou_fixture"),
    ))
    value = {"hfc_resume_picker_id": "picker", "hfc_choice": "example"}
    winners = await asyncio.gather(*(asyncio.to_thread(
        hook_runtime._hfc_prepare_native_resume_action, adapter, data, value,
    ) for _ in range(2)))
    assert not state
    winner, = (prepared for prepared in winners if prepared is not None)
    assert hook_runtime._hfc_resume_picker_background_task(adapter, data, winner) is False
    assert state["picker"] is item
    assert len(submitted) == 1
    assert submitted[0].cr_frame is None


@pytest.mark.parametrize("invalidate", ["replace", "expire"])
async def test_resume_picker_rechecks_claim_after_authorization(monkeypatch, invalidate):
    now = [100.0]
    monkeypatch.setattr(hook_runtime.time, "time", lambda: now[0])
    item = {
        "chat_id": "oc_fixture", "chat_type": "group", "operator_open_id": "ou_fixture",
        "allowed_session_ids": {"example"}, "expires_at": 101.0,
    }
    replacement = dict(item, expires_at=130.0)
    state = {"picker": item}

    def authorize(*args, **kwargs):
        if invalidate == "expire":
            now[0] = 101.0
        else:
            state["picker"] = replacement
        return True

    adapter = SimpleNamespace(
        _loop=asyncio.get_running_loop(), _hfc_resume_picker_state=state,
        _allow_group_message=authorize,
    )
    data = SimpleNamespace(event=SimpleNamespace(
        context=SimpleNamespace(open_chat_id="oc_fixture"),
        operator=SimpleNamespace(open_id="ou_fixture"),
    ))
    action = {"hfc_resume_picker_id": "picker", "hfc_choice": "example"}
    assert hook_runtime._hfc_prepare_native_resume_action(adapter, data, action) is None
    if invalidate == "replace":
        assert state["picker"] is replacement


@pytest.mark.asyncio
async def test_alias_rebinding_while_queued_uses_successor_lock(
    display_app, monkeypatch
):
    _, app, http = display_app
    for key in ("om_first", "om_second"):
        app[server.SESSIONS_KEY][key] = CardSession("oc_audit", key, "oc_audit")
        app[server.FEISHU_MESSAGE_IDS_KEY][key] = "om_card_" + key
        app[server.MESSAGE_LOCKS_KEY][key] = asyncio.Lock()
    app[server.SESSION_ALIASES_KEY]["legacy_alias"] = "om_first"
    first_lock = app[server.MESSAGE_LOCKS_KEY]["om_first"]
    second_lock = app[server.MESSAGE_LOCKS_KEY]["om_second"]
    await first_lock.acquire()
    await second_lock.acquire()
    resolved = asyncio.Event()
    original = server._resolve_session_key

    def resolve(app, event):
        result = original(app, event)
        if event.message_id == "legacy_alias":
            resolved.set()
        return result

    monkeypatch.setattr(server, "_resolve_session_key", resolve)
    request = asyncio.create_task(
        http.post(
            "/events",
            json=payload(
                "answer.delta", 1, {"text": "successor tail"}, message_id="legacy_alias"
            ),
        )
    )
    try:
        await asyncio.wait_for(resolved.wait(), 1)
        app[server.SESSION_ALIASES_KEY]["legacy_alias"] = "om_second"
        resolved.clear()
        first_lock.release()
        await asyncio.wait_for(resolved.wait(), 1)
        await asyncio.sleep(0)
        assert app[server.SESSIONS_KEY]["om_second"].answer_text == ""
    finally:
        if first_lock.locked():
            first_lock.release()
        second_lock.release()
        assert (await request).status == 200
    assert app[server.SESSIONS_KEY]["om_first"].answer_text == ""
    assert app[server.SESSIONS_KEY]["om_second"].answer_text == "successor tail"
    controller = app[server.FLUSH_CONTROLLERS_KEY].get("om_second")
    if controller:
        assert await controller.drain(2)
