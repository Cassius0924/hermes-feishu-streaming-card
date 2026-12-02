"""Repeatable concurrent terminal delivery through loopback HTTP."""

import asyncio
from collections import Counter, defaultdict
import json
import random

from aiohttp import web
from aiohttp.test_utils import TestServer
import pytest

from hermes_feishu_card import hook_runtime, server
from hermes_feishu_card.lifecycle import CleanupPolicy, cleanup_runtime_state
from hermes_feishu_card.native_handoff import NativeHandoffStore


def event(turn, kind, sequence, phase, data=None):
    return {
        "schema_version": "1",
        "event": kind,
        "event_id": f"{turn}:{kind}:{sequence}",
        "producer": "patch",
        "phase": phase,
        "sequence": sequence,
        "turn_id": turn,
        "message_id": turn,
        "chat_id": f"chat-{turn}",
        "conversation_id": f"chat-{turn}",
        "platform": "feishu",
        "created_at": 1777017600.0 + sequence,
        "data": data or {},
    }


class Platform:
    def __init__(self):
        self.created = Counter()
        self.patches = defaultdict(list)
        self.in_flight = set()
        self.overlaps = []
        self.entered = set()
        self.release = asyncio.Event()

    async def send_card(self, chat_id, card, **kwargs):
        self.created[chat_id] += 1
        await asyncio.sleep(0)
        return f"om_{chat_id}"

    async def update_card_message(self, message_id, card):
        if message_id in self.in_flight:
            self.overlaps.append(message_id)
            raise AssertionError("overlapping writes to one card")
        self.in_flight.add(message_id)
        try:
            self.entered.add(message_id)
            await self.release.wait()
            self.patches[message_id].append(json.dumps(card, ensure_ascii=False))
        finally:
            self.in_flight.remove(message_id)


@pytest.mark.parametrize("seed", [607, 883, 1091])
async def test_delivery_concurrency_soak(seed, tmp_path, monkeypatch):
    async def run():
        rng = random.Random(seed)
        platform = Platform()
        dropped = set()

        @web.middleware
        async def lose_first_terminal_ack(request, handler):
            response = await handler(request)
            incoming = await request.json()
            if incoming["event"] == "message.completed" and incoming["turn_id"] not in dropped:
                assert response.status == 200
                dropped.add(incoming["turn_id"])
                request.transport.close()
            return response

        app = server.create_app(
            platform, integrity_mode="off",
            card_config={"flush_interval_ms": 2, "final_drain_timeout_ms": 10},
            native_handoff_store=NativeHandoffStore(tmp_path / "handoff"),
        )
        app.middlewares.append(lose_first_terminal_ack)
        monkeypatch.setattr(hook_runtime, "read_transport_root_secret", lambda: None)
        monkeypatch.setattr(hook_runtime, "_SEND_LOCKS", type(hook_runtime._SEND_LOCKS)())
        monkeypatch.setattr(hook_runtime, "TERMINAL_DELIVERY_RETRY_DELAYS", (0.01, 0.03))
        monkeypatch.setattr(hook_runtime, "TERMINAL_DELIVERY_RETRY_BUDGET_SECONDS", 5.0)
        initial_tasks = asyncio.all_tasks()
        turns = [f"soak-{seed}-{i}" for i in range(48)]
        final_answers = {
            turn: " ".join(f"{turn} section {n}." for n in range(12)) + f" {turn} END."
            for turn in turns
        }

        async with TestServer(app) as http:
            url = str(http.make_url("/events"))
            config = hook_runtime.RuntimeConfig(True, url, 2.0, 0, 0, 0)

            async def post(frame):
                return await hook_runtime._post_json_ordered_response(url, frame, 2.0)

            async def complete(frame):
                return await hook_runtime._post_terminal_with_retry(config, frame, "message.completed")

            for offset in range(0, len(turns), 12):
                batch = turns[offset:offset + 12]
                platform.release.clear()
                started = await asyncio.gather(*(post(event(turn, "message.started", 0, "started")) for turn in batch))
                assert all(result["applied"] for result in started)
                latest = await asyncio.gather(*(
                    post(event(turn, "answer.delta", 10, "update", {"text": "latest progress"}))
                    for turn in batch
                ))
                assert all(result["applied"] for result in latest)
                while not {f"om_chat-{turn}" for turn in batch} <= platform.entered:
                    await asyncio.sleep(0.001)

                stale = [
                    event(turn, "answer.delta", seq, "update", {"text": "STALE-FRAME"})
                    for turn in batch for seq in range(1, 10)
                ]
                rng.shuffle(stale)
                stale_results = await asyncio.gather(*(post(frame) for frame in stale))
                assert all(result == {"ok": True, "applied": False} for result in stale_results)

                terminals = []
                independent_terminals = []
                for turn in batch:
                    terminal = event(turn, "message.completed", 11, "terminal",
                                     {"answer": final_answers[turn]})
                    terminals.extend([terminal] * 3)
                    independent_terminals.append(terminal)
                rng.shuffle(terminals)
                rng.shuffle(independent_terminals)

                async def complete_on_another_loop():
                    return await asyncio.gather(*(complete(frame) for frame in independent_terminals))

                try:
                    terminal_results, duplicate_results = await asyncio.gather(
                        asyncio.gather(*(complete(frame) for frame in terminals)),
                        asyncio.to_thread(lambda: asyncio.run(complete_on_another_loop())),
                    )
                    assert all(result == {"ok": True, "applied": True}
                               for result in terminal_results + duplicate_results)
                    late = await asyncio.gather(*(
                        post(event(turn, "answer.delta", 12, "update", {"text": "LATE-FRAME"}))
                        for turn in batch
                    ))
                    assert all(result == {"ok": True, "applied": False} for result in late)
                finally:
                    platform.release.set()
                controllers = tuple(app[server.FLUSH_CONTROLLERS_KEY].values())
                assert all(await asyncio.gather(*(controller.drain(2) for controller in controllers)))

            assert platform.created == {f"chat-{turn}": 1 for turn in turns}
            assert dropped == set(turns)
            assert app[server.METRICS_KEY].event_id_replays >= len(turns) * 4
            assert all(entry.future.done() for entry in app[server.EVENT_ID_FENCE_KEY].entries.values())
            assert not platform.in_flight
            assert not platform.overlaps
            for turn in turns:
                session = app[server.SESSIONS_KEY][turn]
                assert session.answer_text == final_answers[turn]
                patches = platform.patches[f"om_chat-{turn}"]
                assert len(patches) == 2
                assert "latest progress" in patches[0]
                assert sum(final_answers[turn] in patch for patch in patches) == 1
                assert final_answers[turn] in patches[-1]
                assert all("STALE-FRAME" not in patch and "LATE-FRAME" not in patch for patch in patches)

            animations = tuple(app[server.CARD_ANIMATION_TASKS_KEY].values())
            await asyncio.wait_for(asyncio.gather(*animations), timeout=3)
            # Run the real retention sweep once every session is old enough.
            now = max(session.updated_at for session in app[server.SESSIONS_KEY].values())
            cleanup_runtime_state(server._cleanup_state_for_app(app),
                                  now=now + CleanupPolicy().session_retention_seconds + 1)
            for key in (server.SESSIONS_KEY, server.MESSAGE_LOCKS_KEY, server.MESSAGE_LOCK_USERS_KEY,
                        server.FLUSH_CONTROLLERS_KEY, server.CARD_ANIMATION_TASKS_KEY):
                assert not app[key], key
        await asyncio.sleep(0)
        assert not (asyncio.all_tasks() - initial_tasks)

    await asyncio.wait_for(run(), timeout=25)
