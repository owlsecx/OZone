from __future__ import annotations

import threading
import time

# ═══════════════════════════════════════════════════════════════
# RATE LIMITER
# ═══════════════════════════════════════════════════════════════


class RateLimiter:
    def __init__(self, max_per_second: int = 150) -> None:
        self._max    = max_per_second
        self._lock   = threading.Lock()
        self._tokens = float(max_per_second)
        self._last   = time.time()

    def acquire(self) -> bool:
        with self._lock:
            now             = time.time()
            self._tokens    = min(
                self._max,
                self._tokens + (now - self._last) * self._max)
            self._last      = now
            if self._tokens < 1:
                need = (1.0 - self._tokens) / self._max
                time.sleep(need)
                self._tokens = 0.0
                self._last = time.time()
                return True
            self._tokens -= 1
            return True
