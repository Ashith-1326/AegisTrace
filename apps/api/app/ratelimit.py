"""Per-API-key sliding-window rate limiter (in-memory).

Honest limit: state lives in this process, so limits are per-instance.
On a multi-instance deployment each instance enforces the full limit
(effective limit = instances x configured limit); a shared store
(Redis) would be needed for a global limit. For the free-tier
single-instance deployment this is exact.

The clock is injectable so tests are deterministic and never sleep.
"""
from __future__ import annotations
import threading, time
from collections import deque

WINDOW_SECONDS = 60.0

_lock = threading.Lock()
_windows: dict[str, deque] = {}


def check(key_id: str, limit_per_minute: int,
          now: float | None = None) -> tuple[bool, int, int]:
    """Record one request for key_id if within the limit.

    Returns (allowed, retry_after_seconds, remaining_in_window).
    retry_after is 0 when allowed; when denied it is the whole seconds
    until the oldest request in the window expires (at least 1).
    """
    if limit_per_minute <= 0:
        return False, int(WINDOW_SECONDS), 0
    now = time.monotonic() if now is None else now
    cutoff = now - WINDOW_SECONDS
    with _lock:
        window = _windows.setdefault(key_id, deque())
        while window and window[0] <= cutoff:
            window.popleft()
        if len(window) >= limit_per_minute:
            retry_after = max(1, int(window[0] + WINDOW_SECONDS - now) + 1)
            return False, retry_after, 0
        window.append(now)
        return True, 0, limit_per_minute - len(window)


def reset(key_id: str | None = None) -> None:
    """Clear limiter state (tests / key revocation)."""
    with _lock:
        if key_id is None:
            _windows.clear()
        else:
            _windows.pop(key_id, None)
