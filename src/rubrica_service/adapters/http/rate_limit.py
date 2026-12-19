"""Rate limit em memória por chave (janela deslizante).

Um processo só: o estado não é compartilhado.

Com mais de um processo o limite efetivo é multiplicado por eles (ver README, "Limites").
"""

from __future__ import annotations

import threading
import time
from collections import deque
from collections.abc import Callable


class RateLimiter:
    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()
        self._clock = clock

    def allow(self, key: str, limit: int, window_seconds: float) -> bool:
        now = self._clock()
        with self._lock:
            if len(self._hits) > 20_000:  # teto de memória: descarta o que já expirou
                self._hits = {k: v for k, v in self._hits.items() if v and now - v[-1] < 3600}
            hits = self._hits.setdefault(key, deque())
            while hits and now - hits[0] >= window_seconds:
                hits.popleft()
            if len(hits) >= limit:
                return False
            hits.append(now)
            return True
