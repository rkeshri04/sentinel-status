"""SQLite persistence: hour-of-day baselines, TLS facts and incidents."""

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SCHEMA = """
CREATE TABLE IF NOT EXISTS hourly (name TEXT, hour INT, n INT, mean REAL, var REAL, days INT, last_day TEXT, PRIMARY KEY (name, hour));
CREATE TABLE IF NOT EXISTS tls (host TEXT PRIMARY KEY, issuer TEXT, alpn TEXT);
CREATE TABLE IF NOT EXISTS incidents (id INTEGER PRIMARY KEY, data TEXT);
"""


class Store:
    MIN_DAYS, MIN_SAMPLES = 3, 100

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

    def flush(self) -> None:
        self.db.executemany("INSERT OR REPLACE INTO hourly VALUES (?,?,?,?,?,?,?)", [(*k, *self.hourly[k]) for k in self._dirty])
        self._dirty.clear()
        self.db.commit()

    def close(self) -> None:
        self.flush()
        self.db.close()
