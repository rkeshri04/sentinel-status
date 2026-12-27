"""Reads the vendors' own status pages, component by component."""

import asyncio
import re
import time
from typing import Any, Dict, List, Optional

import aiohttp

FINE = ("operational", "under_maintenance")


def pick_problems(components: List[dict], pattern: Optional[str]) -> Dict[str, List[dict]]:
    """Split troubled components into those that match what we probe, and the rest."""
    bad = [{"name": c["name"].strip(), "status": c["status"]} for c in components if not c.get("group") and c["status"] not in FINE]
    ours = [c for c in bad if not pattern or re.search(pattern, c["name"])]
    return {"matching": ours, "other": [c for c in bad if c not in ours]}


class VendorStatus:
    def __init__(self) -> None:
        self.state: Dict[str, Dict[str, Any]] = {}
        self._since: Dict[str, float] = {}

    async def run(self, session: aiohttp.ClientSession, platforms: List[dict]) -> None:
        pages = {p["status_page"] for p in platforms if p.get("status_page")}
        found = dict(zip(pages, await asyncio.gather(*(self._read(session, page) for page in pages))))
        for p in platforms:
            if p.get("status_page"):
                self.update(p["name"], found[p["status_page"]], p.get("components"))

    async def _read(self, session, page: str) -> Optional[List[dict]]:
        try:
            async with session.get(f"{page}/api/v2/components.json", timeout=aiohttp.ClientTimeout(total=10)) as resp:
                return (await resp.json(content_type=None))["components"] if resp.status == 200 else None
        except (aiohttp.ClientError, asyncio.TimeoutError, ValueError, KeyError, TypeError):
            return None

    def update(self, name: str, components: Optional[List[dict]], pattern: Optional[str], now: Optional[float] = None) -> None:
        if components is None:
            self.state[name] = {"state": "UNKNOWN", "components": [], "since": self._since.get(name)}
            return
        problems = pick_problems(components, pattern)
        if problems["matching"]:
            self._since.setdefault(name, now or time.time())
        else:
            self._since.pop(name, None)
        state = "PROBLEM" if problems["matching"] else "PROBLEM_ELSEWHERE" if problems["other"] else "OPERATIONAL"
        self.state[name] = {"state": state, "components": (problems["matching"] or problems["other"])[:8], "since": self._since.get(name)}
