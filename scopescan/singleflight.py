"""In-memory Singleflight request coalescing (zero external dependencies).

Ensures N concurrent requests for the same key execute the upstream work exactly once;
followers block on a threading.Event and receive a deep copy of the leader's result.
"""

from __future__ import annotations

import copy
import threading
from collections.abc import Callable, Hashable
from typing import Generic, TypeVar

T = TypeVar("T")


class _Call(Generic[T]):
    __slots__ = ("event", "result", "error", "done")

    def __init__(self) -> None:
        self.event = threading.Event()
        self.result: T | None = None
        self.error: BaseException | None = None
        self.done = False


class Singleflight:
    """Thread-safe key-scoped call coalescer."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._inflight: dict[Hashable, _Call[object]] = {}

    def do(
        self,
        key: Hashable,
        fn: Callable[[], T],
        *,
        wait_timeout: float = 15.0,
    ) -> tuple[T, bool]:
        """Run `fn()` once per active `key`, returning `(result, coalesced)`."""
        with self._lock:
            existing = self._inflight.get(key)
            if existing is not None:
                call = existing
                leader = False
            else:
                call = _Call()
                self._inflight[key] = call
                leader = True

        if not leader:
            if not call.event.wait(timeout=wait_timeout):
                raise TimeoutError("Coalesced scan timed out")
            if call.error is not None:
                raise call.error
            return copy.deepcopy(call.result), True  # type: ignore[return-value]

        try:
            res = fn()
            call.result = res
            call.done = True
            return res, False
        except BaseException as exc:
            call.error = exc
            raise
        finally:
            with self._lock:
                self._inflight.pop(key, None)
            call.event.set()
