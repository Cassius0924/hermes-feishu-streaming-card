from __future__ import annotations

import json
from email.message import Message
from typing import Any
from urllib.error import HTTPError

import aiohttp


MAX_EVENT_RESPONSE_BYTES = 1024 * 1024


async def post_event(
    url: str, body: bytes, headers: dict[str, str], timeout: float, *,
    trust_env: bool, return_payload: bool,
) -> Any:
    deadline = aiohttp.ClientTimeout(total=timeout, ceil_threshold=float("inf"))
    async with aiohttp.ClientSession(timeout=deadline, trust_env=trust_env) as session:
        async with session.post(url, data=body, headers=headers, allow_redirects=False) as response:
            failure = HTTPError(url, response.status, "sidecar event request failed", Message(), None)
            if 300 <= response.status < 400 or (not return_payload and response.status >= 400):
                raise failure
            if not return_payload:
                return None
            received = bytearray()
            async for chunk in response.content.iter_chunked(8192):
                received.extend(chunk)
                if len(received) > MAX_EVENT_RESPONSE_BYTES:
                    raise ValueError("sidecar event response too large")
            try:
                payload = json.loads(received) if received else None
            except (UnicodeDecodeError, json.JSONDecodeError):
                if response.status >= 400:
                    raise failure from None
                raise
            if response.status >= 400 and (
                not isinstance(payload, dict) or not isinstance(payload.get("ok"), bool)
                or (response.status in (408, 503) and payload.get("retryable") is True)
            ):
                raise failure
            return payload
