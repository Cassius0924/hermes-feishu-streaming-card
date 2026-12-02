from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest

from hermes_feishu_card.flush import FlushController
from hermes_feishu_card.server import SidecarMetrics


def test_flush_controller_reports_real_coalesced_backlog_depth():
    async def scenario():
        metrics = SimpleNamespace(
            update_scheduled=0,
            update_coalesced=0,
            update_queue_peak=0,
            terminal_drains=0,
            terminal_drain_latency_ms=0,
            terminal_drain_timeouts=0,
        )
        controller = FlushController(interval_seconds=0, metrics=metrics)
        entered = asyncio.Event()
        release = asyncio.Event()

        async def render():
            entered.set()
            await release.wait()
            return True

        task = controller.schedule(render)
        await entered.wait()
        controller.schedule(render)
        controller.schedule(render)
        controller.schedule(render)

        assert controller.snapshot()["pending_count"] == 3
        assert metrics.update_scheduled == 4
        assert metrics.update_coalesced == 3
        assert metrics.update_queue_peak == 3
        release.set()
        await task

    asyncio.run(scenario())


@pytest.mark.asyncio
async def test_terminal_flush_interrupts_throttle_and_cannot_be_replaced_by_progress():
    controller = FlushController(interval_seconds=600, metrics=SidecarMetrics())
    updates = []

    async def render(label):
        updates.append(label)
        return True

    await controller.schedule(lambda: render("initial"), terminal=True)
    task = controller.schedule(lambda: render("waiting"))
    await asyncio.sleep(0)
    assert controller.snapshot()["task_active"] == 1
    assert controller.schedule(lambda: render("terminal"), terminal=True) is task
    assert controller.schedule(lambda: render("late")) is task
    assert await controller.drain(1)
    assert updates == ["initial", "terminal"]
    assert not controller.snapshot()["task_active"]


@pytest.mark.asyncio
async def test_terminal_flush_survives_earlier_update_exception():
    controller = FlushController(interval_seconds=0, metrics=SidecarMetrics())
    entered, release = asyncio.Event(), asyncio.Event()
    terminal = asyncio.Event()

    async def fail():
        entered.set()
        await release.wait()
        raise RuntimeError

    async def complete():
        terminal.set()
        return True

    controller.schedule(fail)
    await asyncio.wait_for(entered.wait(), 1)
    controller.schedule(complete, terminal=True)
    release.set()
    assert await controller.drain(1)
    assert terminal.is_set()
