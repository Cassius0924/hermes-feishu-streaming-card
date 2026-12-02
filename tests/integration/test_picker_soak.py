"""Exercise duplicate SDK callbacks across concurrent picker cards."""

import asyncio
from collections import Counter
import random
import time
from types import SimpleNamespace

import pytest

from hermes_feishu_card import hook_runtime


@pytest.mark.parametrize("seed", [607, 883, 1091])
async def test_concurrent_picker_claims(seed, monkeypatch):
    async def run():
        rng = random.Random(seed)
        monkeypatch.setattr(hook_runtime, "_hfc_empty_feishu_callback_response", lambda adapter: None)
        monkeypatch.setattr(hook_runtime, "_hfc_raw_feishu_callback_response", lambda adapter, card: card)
        monkeypatch.setattr(hook_runtime, "_hfc_toast_feishu_callback_response",
                            lambda adapter, content: {"toast": content})

        loop = asyncio.get_running_loop()
        submitted = []
        selections, resumes, picker_updates = Counter(), Counter(), Counter()

        def submit(target_loop, coroutine):
            assert target_loop is loop
            submitted.append(asyncio.run_coroutine_threadsafe(coroutine, loop))
            return True

        async def select(chat_id, model, provider):
            assert (provider, model) == ("fixture", "example")
            await asyncio.sleep(0)
            selections[chat_id] += 1
            return "selected"

        async def resume(runner, original_event):
            assert original_event.text == "/resume example"
            await asyncio.sleep(0)
            resumes[original_event.chat_id] += 1
            return "✅ 会话已恢复"

        async def update_picker(adapter, message_id, card):
            title = card["header"]["title"]["content"]
            assert title == ("模型已更新" if message_id.startswith("om_model_") else "会话已恢复")
            picker_updates[message_id] += 1
            return True

        monkeypatch.setattr(hook_runtime, "_hfc_update_native_command_card", update_picker)
        adapter = SimpleNamespace(
            _loop=loop, _submit_on_loop=submit,
            _hfc_model_picker_state={}, _hfc_resume_picker_state={},
        )
        turns = [f"soak-{seed}-{i}" for i in range(48)]

        for offset in range(0, len(turns), 12):
            batch = turns[offset:offset + 12]
            clicks = []
            for turn in batch:
                chat = f"chat-{turn}"
                data = SimpleNamespace(event=SimpleNamespace(
                    context=SimpleNamespace(open_chat_id=chat),
                    operator=SimpleNamespace(open_id="ou_fixture"),
                ))
                adapter._hfc_model_picker_state[turn] = {
                    "chat_id": chat, "message_id": f"om_model_{turn}", "on_model_selected": select,
                    "providers": [{"slug": "fixture", "models": ["example"]}],
                    "selected_provider": "fixture",
                }
                adapter._hfc_resume_picker_state[turn] = {
                    "chat_id": chat, "message_id": f"om_resume_{turn}", "chat_type": "group",
                    "operator_open_id": "ou_fixture", "allowed_session_ids": {"example"},
                    "expires_at": time.time() + 60,
                    "runner": object(), "original_handler": resume,
                    "event": SimpleNamespace(chat_id=chat, text="/resume"),
                }
                clicks.extend([(hook_runtime._hfc_handle_native_model_action, data, {
                    "hfc_model_picker_id": turn,
                    "hfc_choice": '{"provider":"fixture","model":"example"}',
                })] * 6)
                clicks.extend([(hook_runtime._hfc_handle_native_resume_action, data, {
                    "hfc_resume_picker_id": turn, "hfc_choice": "example",
                })] * 6)

            rng.shuffle(clicks)
            responses = await asyncio.gather(*(
                asyncio.to_thread(handler, adapter, data, action)
                for handler, data, action in clicks
            ))
            titles = Counter(
                response["header"]["title"]["content"]
                for response in responses if response and "header" in response
            )
            assert titles["模型切换中"] == titles["会话恢复中"] == len(batch)
            rejected = titles["会话选择已失效"] + sum(
                bool(response and "toast" in response) for response in responses
            )
            assert rejected == 5 * len(batch)
            assert sum(titles.values()) == 2 * len(batch) + titles["会话选择已失效"]

        await asyncio.gather(*(asyncio.wrap_future(future) for future in submitted))
        assert len(submitted) == 2 * len(turns)
        assert not adapter._hfc_model_picker_state
        assert not adapter._hfc_resume_picker_state
        assert selections == {f"chat-{turn}": 1 for turn in turns}
        assert resumes == {f"chat-{turn}": 1 for turn in turns}
        assert picker_updates == {
            f"om_{kind}_{turn}": 1 for kind in ("model", "resume") for turn in turns
        }

    await asyncio.wait_for(run(), timeout=25)
