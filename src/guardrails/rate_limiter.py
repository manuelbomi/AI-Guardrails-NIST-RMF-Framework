"""
Rate Limiter — prevents API abuse and model Denial-of-Service (DoS) attacks.

WHAT IT DOES:
  Tracks how many requests each user sends per minute. If a user exceeds
  the allowed rate, their request is rejected until their token bucket refills.

  We use the "token bucket" algorithm:
    - Each user starts with a bucket of N tokens
    - Every request consumes 1 token
    - Tokens refill at a fixed rate (e.g. 20 per minute)
    - If the bucket is empty, the request is denied

WHY THIS MATTERS:
  NIST AI RMF: MANAGE 2.4 (System reliability and availability)
  OWASP LLM Top 10: LLM04 (Model Denial of Service)
    — An attacker that floods your LLM endpoint can rack up huge API bills
      or starve legitimate users of service. Rate limiting is the standard fix.

HOW TO USE:
  from src.guardrails.rate_limiter import RateLimiter
  limiter = RateLimiter(requests_per_minute=20, burst=5)

  allowed, wait_seconds = limiter.check("user-42")
  if not allowed:
      return 429, f"Too many requests. Try again in {wait_seconds:.1f} seconds."
"""

import time
import threading
import logging
from dataclasses import dataclass, field
from collections import defaultdict
from typing import Dict, Tuple


logger = logging.getLogger(__name__)


@dataclass
class BucketState:
    """
    Tracks one user's current token bucket state.

    tokens       — how many requests they can still make right now
    last_refill  — UNIX timestamp of the last time we added tokens
    """
    tokens: float
    last_refill: float = field(default_factory=time.monotonic)


class RateLimiter:
    """
    Thread-safe token-bucket rate limiter.

    Args:
        requests_per_minute  — steady-state rate limit (refill rate)
        burst                — extra tokens allowed above the base rate
                               (lets users send a small burst before being throttled)
        cleanup_interval_sec — how often to remove stale user buckets from memory
                               (prevents unbounded memory growth)

    Example:
        # Allow 20 requests/min with a burst of 5
        limiter = RateLimiter(requests_per_minute=20, burst=5)
        allowed, wait = limiter.check(user_id="u-123")
    """

    def __init__(
        self,
        requests_per_minute: int = 20,
        burst: int = 5,
        cleanup_interval_sec: int = 300,
    ):
        self.rpm = requests_per_minute
        self.burst = burst
        self.capacity = requests_per_minute + burst     # max tokens in bucket
        self.refill_rate = requests_per_minute / 60.0   # tokens per second

        # Key = user_id, Value = BucketState
        # defaultdict means a new user automatically gets a full bucket
        self._buckets: Dict[str, BucketState] = defaultdict(
            lambda: BucketState(tokens=float(self.capacity))
        )

        # A lock makes this safe to use from multiple threads / async workers
        self._lock = threading.Lock()

        # Track when each bucket was last used so we can clean up stale ones
        self._last_used: Dict[str, float] = {}
        self._cleanup_interval = cleanup_interval_sec

        logger.info(
            "RateLimiter started | %d rpm | burst=%d | capacity=%d tokens",
            requests_per_minute, burst, self.capacity,
        )

    def check(self, user_id: str) -> Tuple[bool, float]:
        """
        Check whether a user is allowed to make a request RIGHT NOW.

        Returns:
            (True,  0.0)              — allowed; request can proceed
            (False, wait_seconds)     — denied; tell the user to wait this many seconds

        This is atomic: it both checks AND consumes the token in one step,
        so two simultaneous requests cannot both pass for the same last token.
        """
        with self._lock:
            now = time.monotonic()
            bucket = self._buckets[user_id]
            self._last_used[user_id] = now

            # ── Refill tokens based on elapsed time ──────────────────────────
            # If 3 seconds have passed and the refill rate is 20/60 = 0.333/s,
            # then we add 3 × 0.333 = 1.0 token back to the bucket.
            elapsed = now - bucket.last_refill
            tokens_to_add = elapsed * self.refill_rate
            bucket.tokens = min(self.capacity, bucket.tokens + tokens_to_add)
            bucket.last_refill = now

            # ── Can we give this user a token? ───────────────────────────────
            if bucket.tokens >= 1.0:
                bucket.tokens -= 1.0
                return True, 0.0
            else:
                # How long until 1 token is available again?
                wait = (1.0 - bucket.tokens) / self.refill_rate
                logger.warning("Rate limit hit | user=%s | wait=%.1fs", user_id, wait)
                return False, wait

    def cleanup_stale_buckets(self) -> int:
        """
        Remove buckets for users who have not sent a request in a while.
        Call this periodically (e.g. from a background thread or cron job).

        Returns the number of buckets removed.
        """
        now = time.monotonic()
        removed = 0
        with self._lock:
            stale_users = [
                uid for uid, last in self._last_used.items()
                if now - last > self._cleanup_interval
            ]
            for uid in stale_users:
                del self._buckets[uid]
                del self._last_used[uid]
                removed += 1
        if removed > 0:
            logger.info("Cleaned up %d stale rate-limit buckets", removed)
        return removed

    def get_status(self, user_id: str) -> dict:
        """
        Returns the current token count for a user.
        Useful for health check endpoints and dashboards.
        """
        with self._lock:
            bucket = self._buckets.get(user_id)
            if bucket is None:
                return {"user_id": user_id, "tokens": self.capacity, "at_limit": False}
            return {
                "user_id": user_id,
                "tokens": round(bucket.tokens, 2),
                "capacity": self.capacity,
                "at_limit": bucket.tokens < 1.0,
            }
