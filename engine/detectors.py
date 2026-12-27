"""Detection math. No I/O here, so everything can be tested with plain numbers."""

import json
import statistics
from collections import Counter, deque
from typing import Optional, Tuple


class LatencyDetector:
    """MAD z-score for sudden spikes, CUSUM for slow drift, hour-of-day baseline for context."""

    WARMUP = 40        # samples before the drift reference is set
    SLACK = 1.0        # sigmas of excess that CUSUM ignores
    LIMIT = 10.0       # accumulated sigmas that count as drift

    def __init__(self, z_threshold: float = 3.5, size: int = 30, min_samples: int = 6):
        self.z_threshold = z_threshold
        self.min_samples = min_samples
        self.window: deque = deque(maxlen=size)
        self.warm: list = []
        self.mean: Optional[float] = None
        self.sigma = 0.0
        self.cusum = 0.0
        self.fast: Optional[float] = None
        self.spikes = 0

    def check(self, ms: float, hourly: Optional[Tuple[float, float]] = None) -> Tuple[Optional[str], Optional[float]]:
        """Return (SPIKE | SLOW_DRIFT | SLOW_FOR_HOUR | None, baseline_ms)."""
        self.fast = ms if self.fast is None else 0.8 * self.fast + 0.2 * ms
        slow, baseline = self._spike(ms)
        self.spikes = self.spikes + 1 if slow else 0
        spike = self.spikes >= 2  # one slow sample is noise, two in a row is a problem
        drift = self._drift(ms, hourly)
        self.window.append(ms)
        if hourly:
            mean, std = hourly
            baseline = round(mean, 1)
            if ms <= mean + 2 * std:  # normal for this time of day
                return None, baseline
            if self.fast > mean + max(4 * std, 150):
                return ("SPIKE" if spike else "SLOW_FOR_HOUR"), baseline
        elif self.mean is not None:
            baseline = round(self.mean, 1)
        return ("SPIKE" if spike else "SLOW_DRIFT" if drift else None), baseline

    def _spike(self, ms: float) -> Tuple[bool, Optional[float]]:
        if len(self.window) < self.min_samples:
            return False, None
        median = statistics.median(self.window)
        mad = statistics.median(abs(x - median) for x in self.window) or 15.0
        z = 0.6745 * (ms - median) / mad
        return z > self.z_threshold and ms > median + 150, round(median, 1)

    def _drift(self, ms: float, hourly: Optional[Tuple[float, float]]) -> bool:
        if self.mean is None:
            if hourly:
                self.mean, self.sigma = hourly[0], max(hourly[1], 0.05 * hourly[0], 5.0)
            else:
                self.warm.append(ms)
                if len(self.warm) < self.WARMUP:
                    return False
                self.mean = statistics.median(self.warm)
                mad = statistics.median(abs(x - self.mean) for x in self.warm)
                self.sigma = max(1.4826 * mad, 0.05 * self.mean, 5.0)
                self.warm = []
                return False
        z = max(-3.0, min(3.0, (ms - self.mean) / self.sigma))
        self.cusum = max(0.0, min(self.cusum + z - self.SLACK, 2 * self.LIMIT))
        if self.cusum < self.LIMIT / 2:  # freeze the reference while drift is suspected
            self.mean += 0.003 * (ms - self.mean)
        return self.cusum > self.LIMIT and self.fast > self.mean * 1.25 + 30


class ContentDetector:
    """Learns what a normal response looks like and flags answers that arrive but look broken."""

    MIN_SAMPLES = 6
    CONFIRM = 2

    def __init__(self, relearn_after: int = 120):
        self.relearn_after = relearn_after  # accept a lasting change as the new normal
        self.seen: deque = deque(maxlen=40)
        self.streak = 0

    def check(self, status: int, headers, body: bytes, truncated: bool = False) -> Optional[str]:
        ctype = headers.get("Content-Type", "").split(";")[0].strip().lower()
        keys, is_json = None, "json" in ctype and not truncated
        if is_json:
            try:
                data = json.loads(body)
                keys = frozenset(data) if isinstance(data, dict) else frozenset()
            except ValueError:
                pass
        if headers.get("cf-mitigated") == "challenge":
            problem = "BOT_CHALLENGE"
        else:
            problem = self._compare(status, ctype, len(body), keys, is_json)

        if problem is None:
            self.streak = 0
            self.seen.append((status, ctype, len(body), keys))
            return None
        self.streak += 1
        if self.streak >= self.relearn_after and problem != "BOT_CHALLENGE":
            self.seen.clear()
            self.streak = 0
            return None
        return problem if self.streak >= self.CONFIRM else None

    def _compare(self, status, ctype, size, keys, is_json) -> Optional[str]:
        if len(self.seen) < self.MIN_SAMPLES:
            return None

        def usual(index):
            value, count = Counter(s[index] for s in self.seen).most_common(1)[0]
            return value if count >= 0.8 * len(self.seen) else None

        usual_status, usual_type = usual(0), usual(1)
        if usual_status is not None and status != usual_status:
            return "UNEXPECTED_STATUS"
        if usual_type and ctype != usual_type:
            return "CONTENT_TYPE_CHANGED"
        median = statistics.median(s[2] for s in self.seen)
        if median >= 1024 and size < 0.25 * median:
            return "CONTENT_SHRANK"
        known = [s[3] for s in self.seen]
        if is_json and all(k is not None for k in known):
            expected = frozenset.intersection(*known)
            if keys is None or (expected and len(expected - keys) > len(expected) / 2):
                return "JSON_SHAPE_CHANGED"
        return None


class EdgeTracker:
    """Notices when a platform starts answering from a new place, CDN or without HTTP/3."""

    LEARN, CONFIRM = 20, 3

    def __init__(self) -> None:
        self.known = {k: deque(maxlen=200) for k in ("pop", "cdn", "network", "http3")}
        self.pending: dict = {}

    def observe(self, field: str, value) -> Optional[Tuple]:
        """Return (usual, new) once a never-seen value has repeated CONFIRM times."""
        if value is None:
            return None
        known = self.known[field]
        if len(known) < self.LEARN or value in known:
            known.append(value)
            self.pending.pop(field, None)
            return None
        last, count = self.pending.get(field, (value, 0))
        count = count + 1 if last == value else 1
        if count < self.CONFIRM:
            self.pending[field] = (value, count)
            return None
        usual = Counter(known).most_common(1)[0][0]
        self.pending.pop(field, None)
        known.append(value)
        return usual, value
