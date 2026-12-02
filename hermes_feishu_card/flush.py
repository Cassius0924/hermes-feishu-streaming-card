from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Awaitable, Callable
from typing import Any


logger = logging.getLogger(__name__)


class FlushController:
    def __init__(self, *, interval_seconds: float, metrics: Any,
                 track_task: Callable[[asyncio.Task[None]], None] | None = None) -> None:
        self.interval_seconds = max(0.0, interval_seconds)
        self.metrics = metrics
        self._track_task = track_task
        self._task: asyncio.Task[None] | None = None
        self._terminal_ready: asyncio.Event | None = None
        self._latest_render: Callable[[], Awaitable[bool]] | None = None
        self._pending = False
        self._pending_terminal = False
        self._pending_count = 0
        self._closed = False
        self._last_flush_at = 0.0

    def schedule(
        self,
        render_update: Callable[[], Awaitable[bool]],
        *,
        terminal: bool = False,
    ) -> asyncio.Task[None]:
        if self._closed and not terminal:
            return self._task or asyncio.create_task(self._noop())
        if not terminal and self._pending_terminal and self._task is not None and not self._task.done():
            return self._task
        self.metrics.update_scheduled += 1
        self._latest_render = render_update
        if self._task is not None and not self._task.done():
            self._pending = True
            self._pending_terminal = self._pending_terminal or terminal
            if terminal and self._terminal_ready is not None:
                self._terminal_ready.set()
            self._pending_count += 1
            self.metrics.update_coalesced += 1
            self.metrics.update_queue_peak = max(
                self.metrics.update_queue_peak,
                self._pending_count,
            )
            return self._task
        self._pending = False
        self._pending_terminal = terminal
        self._pending_count = 0
        self._task = asyncio.create_task(self._run())
        self._task.add_done_callback(self._finished)
        if self._track_task is not None:
            self._track_task(self._task)
        return self._task

    async def drain(self, timeout_seconds: float) -> bool:
        started_at = time.monotonic()
        self.metrics.terminal_drains += 1
        task = self._task
        if task is None or task.done():
            self.metrics.terminal_drain_latency_ms = int(
                (time.monotonic() - started_at) * 1000
            )
            return True
        # The previous render can fail without invalidating the terminal event.
        done, _ = await asyncio.wait({task}, timeout=max(0.0, timeout_seconds))
        if not done:
            self.metrics.terminal_drain_timeouts += 1
        self.metrics.terminal_drain_latency_ms = int(
            (time.monotonic() - started_at) * 1000
        )
        return bool(done)

    def close(self) -> None:
        self._closed = True

    def snapshot(self) -> dict[str, int | float]:
        return {
            "interval_seconds": self.interval_seconds,
            "pending": int(self._pending),
            "pending_terminal": int(self._pending_terminal),
            "pending_count": self._pending_count,
            "closed": int(self._closed),
            "last_flush_at": self._last_flush_at,
            "task_active": int(self._task is not None and not self._task.done()),
        }

    async def _run(self) -> None:
        while True:
            if not self._pending_terminal:
                delay = self.interval_seconds - (time.monotonic() - self._last_flush_at)
                if delay > 0:
                    self._terminal_ready = asyncio.Event()
                    try:
                        await asyncio.wait_for(self._terminal_ready.wait(), timeout=delay)
                    except asyncio.TimeoutError:
                        pass
                    finally:
                        self._terminal_ready = None
            render_update = self._latest_render
            if render_update is None:
                return
            self._latest_render = None
            self._pending = False
            self._pending_terminal = False
            self._pending_count = 0
            try:
                await render_update()
            except Exception as exc:
                if not self._pending_terminal:
                    raise
                logger.warning("card flush failed before terminal update (%s)", type(exc).__name__)
            self._last_flush_at = time.monotonic()
            if not self._pending:
                return

    def _finished(self, task: asyncio.Task[None]) -> None:
        if self._task is task:
            self._task = None
            self._latest_render = None
            self._pending = False
            self._pending_terminal = False
            self._pending_count = 0

    async def _noop(self) -> None:
        return None
