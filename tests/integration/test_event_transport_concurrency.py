import asyncio
import gc
from types import SimpleNamespace

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from hermes_feishu_card import hook_runtime, server
from hermes_feishu_card.delivery import FeishuAPIError
from hermes_feishu_card.native_handoff import NativeHandoffStore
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
async def test_event_body_deadline_closes_partial_upload(monkeypatch, display_app):
    fake, app, http = display_app
    monkeypatch.setattr(server, "EVENT_BODY_TIMEOUT_SECONDS", 0.05)
    address = http.make_url("/events")
    reader, writer = await asyncio.open_connection(address.host, address.port)
    try:
        writer.write(b"POST /events HTTP/1.1\r\nHost: localhost\r\n"
                     b"Content-Type: application/json\r\nContent-Length: 100\r\n\r\n{")
        await writer.drain()
        response = await asyncio.wait_for(reader.read(), 2)
        assert response.startswith(b"HTTP/1.1 408")
        assert b"connection: close" in response.lower()
        assert b'"retryable": true' in response
        assert not app[server.MESSAGE_LOCK_USERS_KEY]
        assert not fake.sent
        assert not app[server.CARD_FLUSH_TASKS_KEY]
    finally:
        writer.close()
        await writer.wait_closed()


@pytest.mark.asyncio
async def test_event_response_deadline_releases_same_turn_sender_lock(monkeypatch):
    monkeypatch.setattr(hook_runtime, "read_transport_root_secret", lambda: None)
    requests = []
    disconnected = asyncio.Event()

    async def events(request):
        requests.append(await request.read())
        if len(requests) > 1:
            return web.json_response({"ok": True})
        response = await web.StreamResponse().prepare(request)
        try:
            while True:
                await response.write(b" ")
                await asyncio.sleep(0.015)
        except ConnectionError:
            pass
        finally:
            disconnected.set()
        return response

    app = web.Application()
    app.router.add_post("/events", events)
    async with TestServer(app) as http:
        url = str(http.make_url("/events"))
        completed = payload("message.completed", 9, {"answer": "final"})
        config = hook_runtime.RuntimeConfig(True, url, 0.15, 0, 0, 0)
        monkeypatch.setattr(hook_runtime, "_timeout_for_event", lambda *_: 0.15)
        monkeypatch.setattr(hook_runtime, "TERMINAL_DELIVERY_RETRY_DELAYS", (0,))
        assert await asyncio.wait_for(
            hook_runtime._post_terminal_with_retry(config, completed, "message.completed"), 2
        ) == {"ok": True}
        await asyncio.wait_for(disconnected.wait(), 2)
    assert requests == [requests[0], requests[0]]
    assert not any(key[1] == url for key in hook_runtime._SEND_LOCKS)


@pytest.mark.parametrize("cancel_request", [False, True])
async def test_event_response_stream_closes_on_cancellation_or_size_limit(monkeypatch, cancel_request):
    from hermes_feishu_card import event_transport

    entered, disconnected = asyncio.Event(), asyncio.Event()

    async def stream(request):
        await request.read()
        response = await web.StreamResponse().prepare(request)
        entered.set()
        try:
            while True:
                await response.write(b" " * 8)
                await asyncio.sleep(0.005)
        except ConnectionError:
            pass
        finally:
            disconnected.set()
        return response

    if not cancel_request:
        monkeypatch.setattr(event_transport, "MAX_EVENT_RESPONSE_BYTES", 16)
    monkeypatch.setattr(hook_runtime, "read_transport_root_secret", lambda: None)
    app = web.Application()
    app.router.add_post("/events", stream)
    async with TestServer(app) as http:
        url = str(http.make_url("/events"))
        task = asyncio.create_task(hook_runtime._post_json_ordered_response(
            url, payload("message.completed", 1), 2,
        ))
        try:
            await asyncio.wait_for(entered.wait(), 1)
            if cancel_request:
                task.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await task
            else:
                with pytest.raises(ValueError, match="response too large"):
                    await asyncio.wait_for(task, 1)
            await asyncio.wait_for(disconnected.wait(), 1)
        finally:
            if not task.done():
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
    assert not any(key[1] == url for key in hook_runtime._SEND_LOCKS)


async def test_sync_event_response_timeout_closes_partial_body(monkeypatch):
    monkeypatch.setattr(hook_runtime, "read_transport_root_secret", lambda: None)
    closed = asyncio.Event()

    async def events(request):
        await request.read()
        response = await web.StreamResponse().prepare(request)
        try:
            for _ in range(100):
                await response.write(b" ")
                await asyncio.sleep(0.01)
        except ConnectionError:
            pass
        finally:
            closed.set()
        return response

    app = web.Application()
    app.router.add_post("/events", events)
    async with TestServer(app) as http:
        with pytest.raises(asyncio.TimeoutError):
            await asyncio.wait_for(asyncio.to_thread(
                hook_runtime._post_json_sync_response, str(http.make_url("/events")),
                payload("message.completed", 1), 0.10,
            ), 2)
        await asyncio.wait_for(closed.wait(), 2)


@pytest.mark.asyncio
async def test_event_retry_uses_same_bytes_only_for_explicit_transient_503(monkeypatch):
    monkeypatch.setattr(hook_runtime, "read_transport_root_secret", lambda: None)
    requests = []

    async def events(request):
        requests.append(await request.read())
        if len(requests) == 1:
            return web.json_response({"ok": False, "retryable": True}, status=503)
        return web.json_response({"ok": False, "reason": "declined"}, status=503)

    app = web.Application()
    app.router.add_post("/events", events)
    async with TestServer(app) as http:
        config = hook_runtime.RuntimeConfig(True, str(http.make_url("/events")), 0.3, 0, 0, 0)
        monkeypatch.setattr(hook_runtime, "TERMINAL_DELIVERY_RETRY_DELAYS", (0, 0))
        result = await hook_runtime._post_terminal_with_retry(
            config, payload("message.completed", 9), "message.completed"
        )
    assert result == {"ok": False, "reason": "declined"}
    assert len(requests) == 2 and requests[0] == requests[1]


async def test_alias_queue_timeout_releases_claim_and_lock_user(monkeypatch, display_app):
    _, app, http = display_app
    monkeypatch.setattr(server, "EVENT_LOCK_WAIT_SECONDS", 0.03)
    assert (await http.post("/events", json=payload("message.started", 0))).status == 200
    app[server.REDIRECT_SESSION_ALIASES_KEY]["fixture_alias"] = "om_audit"
    lock = app[server.MESSAGE_LOCKS_KEY]["om_audit"]
    delta = payload("answer.delta", 1, {"text": "tail"}, message_id="fixture_alias")
    delta.update(turn_id="fixture_alias", event_id="fixture:answer:one", producer="patch", phase="update")
    async with lock:
        async with http.post("/events", json=delta) as response:
            assert response.status == 503
            assert (await response.json())["retryable"] is True
        assert lock.locked()
    assert not app[server.MESSAGE_LOCK_USERS_KEY]
    assert delta["event_id"] not in app[server.EVENT_ID_FENCE_KEY].entries
    async with http.post("/events", json=delta) as response:
        assert response.status == 200
        assert (await response.json())["applied"] is True
    assert app[server.SESSIONS_KEY]["om_audit"].answer_text == "tail"


async def test_alias_rebinding_during_apply_keeps_original_locked_owner(monkeypatch, display_app):
    _, app, http = display_app
    assert (await http.post("/events", json=payload("message.started", 0))).status == 200
    app[server.SESSIONS_KEY]["om_successor"] = CardSession("oc_audit", "om_successor", "oc_audit")
    app[server.SESSION_ALIASES_KEY]["fixture_alias"] = "om_audit"
    entered, release = asyncio.Event(), asyncio.Event()
    apply = server._apply_event_locked_inner
    recorded = []

    async def delayed_apply(request, event, **kwargs):
        entered.set()
        await release.wait()
        return await apply(request, event, **kwargs)

    def remember(app, key):
        assert app[server.MESSAGE_LOCKS_KEY][key].locked()
        recorded.append(key)

    monkeypatch.setattr(server, "_apply_event_locked_inner", delayed_apply)
    monkeypatch.setattr(server, "_remember_legacy_owner_receipt", remember)
    delta = payload("answer.delta", 1, {"text": "original tail"}, message_id="fixture_alias")
    post = asyncio.create_task(http.post("/events", json=delta))
    try:
        await asyncio.wait_for(entered.wait(), 2)
        app[server.SESSION_ALIASES_KEY]["fixture_alias"] = "om_successor"
    finally:
        release.set()
        async with await post as response:
            assert response.status == 200
            await response.read()
    assert recorded == ["om_audit"]
    assert app[server.SESSIONS_KEY]["om_audit"].answer_text == "original tail"
    assert not app[server.SESSIONS_KEY]["om_successor"].answer_text
    assert not app[server.MESSAGE_LOCK_USERS_KEY]


async def test_redirect_retires_predecessor_only_after_its_lock_is_released(display_app):
    _, app, http = display_app
    assert (await http.post("/events", json=payload("message.started", 0))).status == 200
    predecessor = app[server.SESSIONS_KEY]["om_audit"]
    lock = app[server.MESSAGE_LOCKS_KEY]["om_audit"]
    redirect = payload("message.started", 0, {
        "redirect_followup": True, "redirect_from_turn_id": "om_audit",
    }, message_id="om_successor")
    redirect.update(
        turn_id="om_successor", event_id="om_successor:started", producer="patch", phase="started",
    )

    async with lock:
        async with http.post("/events", json=redirect) as response:
            assert response.status == 200
            assert (await response.json())["applied"] is True
        assert app[server.REDIRECT_SESSION_ALIASES_KEY]["om_audit"] == "om_successor"
        assert predecessor.status == "thinking"

    await asyncio.wait_for(asyncio.gather(*app[server.CARD_FLUSH_TASKS_KEY]), 2)
    assert predecessor.status == "failed"
    assert not app[server.MESSAGE_LOCK_USERS_KEY]
    assert not app[server.CARD_RETIREMENT_OWNERS_KEY]
    assert not lock.locked()


async def test_failed_redirect_create_preserves_predecessor_alias(display_app, monkeypatch):
    fake, app, http = display_app
    assert (await http.post("/events", json=payload("message.started", 0))).status == 200
    app[server.SESSION_ALIASES_KEY]["legacy_alias"] = "om_audit"

    async def refuse_create(*args, **kwargs):
        raise FeishuAPIError("fixture create refused", outcome="not_sent")

    monkeypatch.setattr(fake, "send_card", refuse_create)
    redirect = payload("message.started", 0, {
        "redirect_followup": True, "redirect_from_turn_id": "om_audit",
    }, message_id="om_refused")
    redirect.update(
        turn_id="om_refused", event_id="om_refused:started", producer="patch", phase="started",
    )
    async with http.post("/events", json=redirect) as response:
        assert response.status == 502
        assert (await response.json())["delivery"]["outcome"] == "not_sent"

    assert app[server.SESSION_ALIASES_KEY]["legacy_alias"] == "om_audit"
    assert "om_audit" not in app[server.REDIRECT_SESSION_ALIASES_KEY]
    delta = payload("answer.delta", 1, {"text": "predecessor still owns its alias"}, message_id="legacy_alias")
    async with http.post("/events", json=delta) as response:
        assert (await response.json())["applied"] is True
    assert app[server.SESSIONS_KEY]["om_audit"].answer_text == "predecessor still owns its alias"


async def test_terminal_request_cancellation_during_drain_keeps_final_patch(monkeypatch, display_app):
    fake, app, http = display_app
    patch_entered, release_patch, drain_started = asyncio.Event(), asyncio.Event(), asyncio.Event()
    update = fake.update_card_message

    async def blocked_update(message_id, card):
        if not patch_entered.is_set():
            patch_entered.set()
            await release_patch.wait()
        await update(message_id, card)

    monkeypatch.setattr(fake, "update_card_message", blocked_update)
    assert (await http.post("/events", json=payload("message.started", 0))).status == 200
    assert (await http.post("/events", json=payload("answer.delta", 1, {"text": "partial"}))).status == 200
    await asyncio.wait_for(patch_entered.wait(), 2)
    controller = app[server.FLUSH_CONTROLLERS_KEY]["om_audit"]
    drain = controller.drain

    async def observed_drain(timeout):
        drain_started.set()
        return await drain(timeout)

    monkeypatch.setattr(controller, "drain", observed_drain)

    class DirectRequest:
        async def json(self):
            return payload("message.completed", 2, {"answer": "final after disconnect"})

    request = DirectRequest()
    request.app = app
    handler = asyncio.create_task(server._events(request))
    try:
        await asyncio.wait_for(drain_started.wait(), 2)
        handler.cancel()
        with pytest.raises(asyncio.CancelledError):
            await handler
    finally:
        release_patch.set()

    assert await drain(2)
    replay = await server._events(request)
    assert replay.status == 200
    assert sum("final after disconnect" in str(card) for card in fake.updated) == 1
    assert not app[server.CARD_FLUSH_TASKS_KEY]
    assert not app[server.MESSAGE_LOCK_USERS_KEY]


@pytest.mark.parametrize("lost_ack", [None, "transport", "unclassified"])
async def test_terminal_recovery_requires_definitive_patch_failure(monkeypatch, display_app, lost_ack):
    fake, app, http = display_app
    attempts = 0

    async def patch(message_id, card):
        nonlocal attempts
        attempts += 1
        if lost_ack and attempts == 1:
            fake.updated.append(card)
            if lost_ack == "unclassified":
                raise RuntimeError("fixture acknowledgement decoding failed")
            raise FeishuAPIError("fixture acknowledgement lost", retryable=True, outcome="unknown")
        raise FeishuAPIError("fixture update refused", status_code=404, outcome="not_sent")

    monkeypatch.setattr(fake, "update_card_message", patch)
    assert (await http.post("/events", json=payload("message.started", 0))).status == 200
    completed = payload("message.completed", 1, {"answer": "complete exactly once"})
    for _ in range(2):
        async with http.post("/events", json=completed) as response:
            assert response.status == 200
            assert (await response.json())["applied"] is True
    controller = app[server.FLUSH_CONTROLLERS_KEY].get("om_audit")
    if controller is not None:
        assert await controller.drain(2)

    session = app[server.SESSIONS_KEY]["om_audit"]
    assert attempts == (2 if lost_ack else 1)
    assert session.terminal_delivery_state == ("unknown" if lost_ack else "recovered")
    assert len(fake.sent) == (1 if lost_ack else 2)
    assert sum("complete exactly once" in str(card) for card in fake.sent + fake.updated) == 1


@pytest.mark.asyncio
async def test_shutdown_cancels_detached_flush_and_releases_pending_callback(tmp_path):
    app = server.create_app(
        Client(), integrity_mode="off", native_handoff_store=NativeHandoffStore(tmp_path / "handoff")
    )
    entered, released = asyncio.Event(), asyncio.Event()

    async def render():
        entered.set()
        try:
            await asyncio.Future()
        finally:
            released.set()

    async with TestServer(app):
        controller = server._flush_controller_for_session(app, "detached")
        task = controller.schedule(render)
        await asyncio.wait_for(entered.wait(), 2)
        controller.schedule(render, terminal=True)
        app[server.FLUSH_CONTROLLERS_KEY].pop("detached")
    assert task.cancelled() and released.is_set()
    assert controller._latest_render is None
    assert not app[server.CARD_FLUSH_TASKS_KEY]


async def test_shutdown_drains_completed_flush_before_its_done_callback(display_app):
    _, app, _ = display_app
    completed = asyncio.create_task(asyncio.sleep(0))
    await completed
    server._track_card_flush_task(app, completed)

    await server._stop_card_flushes(app)
    assert not app[server.CARD_FLUSH_TASKS_KEY]


@pytest.mark.parametrize("patch_outcome", [False, None])
async def test_inline_model_picker_falls_back_once_after_confirmed_patch_failure(
    monkeypatch, patch_outcome,
):
    submitted, sends = [], []

    async def send(**kwargs):
        sends.append(kwargs)
        raise asyncio.TimeoutError

    async def update(*args):
        return patch_outcome

    async def retry_send(**kwargs):
        pytest.fail("picker result send must use the single-request SDK entry point")

    adapter = SimpleNamespace(
        _loop=asyncio.get_running_loop(),
        _hfc_model_picker_state={"picker": {
            "chat_id": "oc_fixture", "message_id": "om_picker",
            "providers": [{"slug": "fixture", "models": ["example"]}],
            "selected_provider": "fixture",
        }},
        _submit_on_loop=lambda loop, coro: submitted.append(coro) or True,
        _send_raw_message=send,
        _feishu_send_with_retry=retry_send,
    )
    data = SimpleNamespace(event=SimpleNamespace(
        context=SimpleNamespace(open_chat_id="oc_fixture"),
        operator=SimpleNamespace(open_id="ou_fixture"),
    ))
    monkeypatch.setattr(hook_runtime, "_hfc_update_native_command_card", update)
    monkeypatch.setattr(hook_runtime, "_hfc_raw_feishu_callback_response", lambda adapter, card: card)
    hook_runtime._hfc_handle_native_model_action(adapter, data, {
        "hfc_model_picker_id": "picker", "hfc_choice": '{"provider":"fixture","model":"example"}',
    })
    assert len(submitted) == 1
    await submitted[0]
    if patch_outcome is False:
        assert len(sends) == 1 and sends[0]["reply_to"] == "om_picker"
    else:
        assert not sends


@pytest.mark.asyncio
async def test_ordered_transport_releases_idle_locks(monkeypatch):
    async def posted(*args):
        pass

    monkeypatch.setattr(hook_runtime, "_post_json", posted)
    hook_runtime.reset_runtime_state()
    for i in range(100):
        await hook_runtime._post_json_ordered(
            "http://fixture/events", {"turn_id": f"audit-{i}"}, 1
        )
    gc.collect()
    assert not hook_runtime._SEND_LOCKS


@pytest.mark.asyncio
async def test_ordered_transport_holds_lock_until_waiters_finish(monkeypatch):
    first_entered, release_first, second_entered = (asyncio.Event() for _ in range(3))
    order = []

    async def posted(url, payload, timeout):
        order.append(payload["sequence"])
        if payload["sequence"] == 1:
            first_entered.set()
            await release_first.wait()

    monkeypatch.setattr(hook_runtime, "_post_json", posted)

    async def send(sequence):
        if sequence == 2:
            second_entered.set()
        await hook_runtime._post_json_ordered(
            "http://fixture/events", {"turn_id": "same-turn", "sequence": sequence}, 1
        )

    first = asyncio.create_task(send(1))
    second = None
    try:
        await asyncio.wait_for(first_entered.wait(), 1)
        second = asyncio.create_task(send(2))
        await asyncio.wait_for(second_entered.wait(), 1)
        assert len(hook_runtime._SEND_LOCKS) == 1
        assert order == [1]
    finally:
        release_first.set()
        await asyncio.wait_for(asyncio.gather(first, *([second] if second else [])), 2)
    assert order == [1, 2]
    assert not hook_runtime._SEND_LOCKS


@pytest.mark.asyncio
async def test_stopping_animation_preserves_shared_flush(display_app, monkeypatch):
    fake, app, _ = display_app
    session = CardSession("oc_audit", "om_audit", "oc_audit")
    app[server.SESSIONS_KEY]["om_audit"] = session
    controller = server._flush_controller_for_session(app, "om_audit")
    entered, release, scheduled = asyncio.Event(), asyncio.Event(), asyncio.Event()

    async def update():
        entered.set()
        await release.wait()
        return True

    task = controller.schedule(update)
    await entered.wait()

    async def tick(_):
        return

    monkeypatch.setattr(server, "_CARD_ANIMATION_SLEEP", tick)
    original_schedule = controller.schedule

    def schedule(*args, **kwargs):
        result = original_schedule(*args, **kwargs)
        scheduled.set()
        return result

    monkeypatch.setattr(controller, "schedule", schedule)
    animation = asyncio.create_task(
        server._run_card_animation(
            app,
            session_key="om_audit",
            session=session,
            feishu_message_id="om_card",
            bot_id=None,
        )
    )
    await asyncio.wait_for(scheduled.wait(), 1)
    animation.cancel()
    await asyncio.gather(animation, return_exceptions=True)
    try:
        assert not task.cancelled(), "stopping animation cancelled the controller task"
    finally:
        session.status = "completed"

        async def terminal():
            await fake.update_card_message("om_card", {"text": "complete FINAL"})
            return True

        terminal_task = controller.schedule(terminal, terminal=True)
        controller.close()
        release.set()
        await asyncio.gather(task, terminal_task, return_exceptions=True)
    assert fake.updated[-1] == {"text": "complete FINAL"}
