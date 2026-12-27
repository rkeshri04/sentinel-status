"""SQLite persistence: hour-of-day baselines, TLS facts, incidents and check history."""

import json
import sqlite3
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SCHEMA = """
CREATE TABLE IF NOT EXISTS hourly (name TEXT, hour INT, n INT, mean REAL, var REAL, days INT, last_day TEXT, PRIMARY KEY (name, hour));
CREATE TABLE IF NOT EXISTS tls (host TEXT PRIMARY KEY, issuer TEXT, alpn TEXT);
CREATE TABLE IF NOT EXISTS incidents (id INTEGER PRIMARY KEY, data TEXT);
CREATE TABLE IF NOT EXISTS checks (name TEXT, ts INT, status TEXT, reason TEXT, ms REAL, PRIMARY KEY (name, ts)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS checks_by_time ON checks (ts);
CREATE TABLE IF NOT EXISTS history (name TEXT, hour INT, n INT, failed INT, slow INT, ms_n INT, ms_sum REAL, PRIMARY KEY (name, hour)) WITHOUT ROWID;
"""
HOUR, DAY = 3600, 86400
FAILING = ("DOWN", "SOFT_OUTAGE")


def uptime(checks: int, failed: int) -> Optional[float]:
    """Percentage of checks that didn't fail, rounded down so that 100 always means none did."""
    return (checks - failed) * 100_000 // checks / 1000 if checks else None


class Store:
    MIN_DAYS, MIN_SAMPLES = 3, 100
    KEEP_CHECKS, KEEP_HISTORY = 7 * DAY, 400 * DAY  # every check for a week, hourly totals for over a year

    def __init__(self, path: str = ":memory:"):
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(path)
        self.db.executescript(SCHEMA)
        if path != ":memory:":
            self.db.execute("PRAGMA journal_mode=WAL")
        self.hourly: Dict[Tuple[str, int], list] = {
            (r[0], r[1]): list(r[2:]) for r in self.db.execute("SELECT * FROM hourly")
        }
        self._dirty: set = set()
        self._pruned = 0

    def expected(self, name: str, now: Optional[datetime] = None) -> Optional[Tuple[float, float]]:
        """(mean, std) for this UTC hour, once several days have been seen."""
        row = self.hourly.get((name, (now or datetime.now(timezone.utc)).hour))
        if not row or row[0] < self.MIN_SAMPLES or row[3] < self.MIN_DAYS:
            return None
        return row[1], max(row[2] ** 0.5, 5.0)

    def learn(self, name: str, ms: float, now: Optional[datetime] = None) -> None:
        now = now or datetime.now(timezone.utc)
        key, day = (name, now.hour), now.date().isoformat()
        row = self.hourly.setdefault(key, [0, ms, 0.0, 0, ""])
        n, mean, var, days, last_day = row
        weight = max(1 / (n + 1), 0.005)  # plain average at first, then slowly forgets
        delta = ms - mean
        row[:] = [n + 1, mean + weight * delta, (1 - weight) * (var + weight * delta * delta), days + (day != last_day), day]
        self._dirty.add(key)

    def tls_seen(self, host: str, issuer: str, alpn: str) -> Optional[Tuple[str, str]]:
        """Store the latest TLS facts and return the previous ones."""
        old = self.db.execute("SELECT issuer, alpn FROM tls WHERE host=?", (host,)).fetchone()
        self.db.execute("INSERT OR REPLACE INTO tls VALUES (?,?,?)", (host, issuer, alpn))
        self.db.commit()
        return old

    def save_incident(self, incident: Dict[str, Any]) -> None:
        self.db.execute("INSERT OR REPLACE INTO incidents VALUES (?,?)", (incident["id"], json.dumps(incident)))

    def load_incidents(self, limit: int = 100) -> List[Dict[str, Any]]:
        rows = self.db.execute("SELECT data FROM incidents ORDER BY id DESC LIMIT ?", (limit,))
        return [json.loads(r[0]) for r in rows]

    def record(self, results: List[Dict[str, Any]], now: Optional[float] = None) -> None:
        """Add one cycle to the history. Call flush() to commit it."""
        ts = int(now or time.time())
        hour = ts - ts % HOUR
        for r in results:
            ms = r["total_ms"] if "timings" in r else None  # without a response, total_ms isn't a measurement
            self.db.execute("INSERT OR REPLACE INTO checks VALUES (?,?,?,?,?)", (r["name"], ts, r["status"], r["reason"], ms))
            self.db.execute(
                "INSERT INTO history VALUES (?,?,1,?,?,?,?) ON CONFLICT (name, hour) DO UPDATE SET n=n+1, failed=failed+excluded.failed, "
                "slow=slow+excluded.slow, ms_n=ms_n+excluded.ms_n, ms_sum=ms_sum+excluded.ms_sum",
                (r["name"], hour, r["status"] in FAILING, r["status"] == "DEGRADED", ms is not None, ms or 0.0))
        if hour != self._pruned:
            self.db.execute("DELETE FROM checks WHERE ts < ?", (ts - self.KEEP_CHECKS,))
            self.db.execute("DELETE FROM history WHERE hour < ?", (ts - self.KEEP_HISTORY,))
            self._pruned = hour

    def daily(self, days: int, now: Optional[float] = None) -> Dict[str, Dict[str, Any]]:
        """Uptime and average response time per platform, in total and for each UTC day that has data."""
        today = int(now or time.time()) // DAY
        rows = self.db.execute(
            "SELECT name, hour / 86400 AS day, SUM(n), SUM(failed), SUM(slow), SUM(ms_n), SUM(ms_sum) FROM history "
            "WHERE hour >= ? GROUP BY name, day ORDER BY name, day", ((today - days + 1) * DAY,))
        by_name: Dict[str, list] = defaultdict(list)
        for name, *row in rows:
            by_name[name].append(row)

        def summary(n, failed, slow, ms_n, ms_sum):
            return {"uptime_percent": uptime(n, failed), "checks": n, "failed": failed, "slow": slow,
                    "avg_ms": round(ms_sum / ms_n, 1) if ms_n else None}

        return {name: {**summary(*(sum(column) for column in list(zip(*found))[1:])),
                       "daily": [{"date": datetime.fromtimestamp(day * DAY, timezone.utc).date().isoformat(), **summary(*rest)}
                                 for day, *rest in found]}
                for name, found in by_name.items()}

    def recent(self, name: str, hours: int, now: Optional[float] = None) -> List[Tuple[int, str, str, Optional[float]]]:
        """Every stored check of one platform as (ts, status, reason, ms), oldest first."""
        since = int(now or time.time()) - hours * HOUR
        return self.db.execute("SELECT ts, status, reason, ms FROM checks WHERE name=? AND ts >= ? ORDER BY ts", (name, since)).fetchall()

    def flush(self) -> None:
        self.db.executemany("INSERT OR REPLACE INTO hourly VALUES (?,?,?,?,?,?,?)", [(*k, *self.hourly[k]) for k in self._dirty])
        self._dirty.clear()
        self.db.commit()

    def close(self) -> None:
        self.flush()
        self.db.close()
