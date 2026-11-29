"""Sliding-window rate limiter for POST /auth."""

import math
import threading
import time
from collections import defaultdict, deque
from collections.abc import Callable


class RateLimiter:
    """Allow at most `limit` requests per client in any `window`-second span.

    Each client (keyed by IP address) has a queue of the times of its accepted
    requests. A request is accepted only if fewer than `limit` of those times
    fall inside the last `window` seconds. Rejected requests are not recorded,
    so a client that keeps to the limit is never blocked.
    """

    def __init__(
        self,
        limit: int = 10,
        window: float = 1.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        """`clock` is injectable so tests can control time."""
        if limit < 1 or window <= 0:
            raise ValueError("limit must be >= 1 and window must be > 0")
        self.limit = limit
        self.window = window
        self._clock = clock
        self._hits: defaultdict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()  # FastAPI runs sync routes on a thread pool

    @property
    def retry_after_seconds(self) -> int:
        """Value for the Retry-After header on a 429 response."""
        return math.ceil(self.window)

    def allow(self, client: str) -> bool:
        """Record and accept this request, or return False if the client is over the limit."""
        now = self._clock()
        with self._lock:
            hits = self._hits[client]
            while hits and hits[0] <= now - self.window:
                hits.popleft()  # drop requests that have left the window
            if len(hits) >= self.limit:
                return False
            hits.append(now)
            return True
