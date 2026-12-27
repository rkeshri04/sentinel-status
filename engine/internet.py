"""Internet-wide signals: live BGP updates from RIPE RIS, country outages from IODA and Cloudflare Radar."""

import asyncio
import json
import os
import time
from collections import defaultdict
from typing import Any, Callable, Dict, List, Set

import aiohttp

RIS_URL = "wss://ris-live.ripe.net/v1/ws/"
IODA_URL = "https://api.ioda.inetintel.cc.gatech.edu/v2/outages/events"
RADAR_URL = "https://api.cloudflare.com/client/v4/radar/annotations/outages"


class BgpWatcher:
    """Watches the routes that carry our platforms.

    Single peers withdraw and change routes all the time, so a signal needs many peers to agree.
    """

    WITHDRAW_PEERS, ORIGIN_PEERS, WINDOW = 40, 10, 120

    def __init__(self, signal: Callable[..., None]):
        self.signal = signal
        self.watched: Dict[str, Dict[str, Any]] = {}  # prefix -> {asn, platforms}
        self.connected = False
        self.messages = 0
        self._withdrawn: Dict[str, Dict[str, float]] = defaultdict(dict)
        self._origins: Dict[tuple, Dict[str, float]] = defaultdict(dict)

    def watch(self, prefix: str, asn: int, platform: str) -> None:
        self.watched.setdefault(prefix, {"asn": asn, "platforms": set()})["platforms"].add(platform)

    def handle(self, data: Dict[str, Any], now: float) -> None:
        peer = data.get("peer", "")
        for prefix in data.get("withdrawals") or []:
            if prefix in self.watched:
                self._count(self._withdrawn[prefix], peer, now)
                if len(self._withdrawn[prefix]) >= self.WITHDRAW_PEERS:
                    self._raise("BGP_WITHDRAWAL", prefix, f"Many networks lost their route to {prefix}")
        path = data.get("path") or []
        origin = path[-1] if path else None
        for item in data.get("announcements") or []:
            for prefix in item.get("prefixes", []):
                if prefix not in self.watched:
                    continue
                self._withdrawn[prefix].pop(peer, None)
                if isinstance(origin, int) and origin != self.watched[prefix]["asn"]:
                    seen = self._origins[prefix, origin]
                    self._count(seen, peer, now)
                    if len(seen) >= self.ORIGIN_PEERS:
                        self._raise("BGP_ORIGIN_CHANGED", prefix, f"{prefix} is now announced by AS{origin}, not AS{self.watched[prefix]['asn']}")

    def _count(self, peers: Dict[str, float], peer: str, now: float) -> None:
        peers[peer] = now
        for old in [p for p, t in peers.items() if now - t > self.WINDOW]:
            del peers[old]

    def _raise(self, kind: str, prefix: str, text: str) -> None:
        names = sorted(self.watched[prefix]["platforms"])
        self.signal(kind, names[0], f"{text}. Used by {', '.join(names)}", key=f"{kind}:{prefix}", quiet=600)

    async def run(self, session: aiohttp.ClientSession) -> None:
        delay = 5
        while True:
            try:
                async with session.ws_connect(RIS_URL, params={"client": "route-watch"}, heartbeat=30) as ws:
                    self.connected, subscribed = True, set()
                    while True:
                        for prefix in set(self.watched) - subscribed:
                            await ws.send_json({"type": "ris_subscribe", "data": {"prefix": prefix, "moreSpecific": False, "type": "UPDATE"}})
                            subscribed.add(prefix)
                        try:
                            msg = await ws.receive(timeout=15)
                        except asyncio.TimeoutError:
                            continue  # quiet is normal; loop to pick up new prefixes
                        if msg.type != aiohttp.WSMsgType.TEXT:
                            break
                        delay = 5
                        body = json.loads(msg.data)
                        if body.get("type") == "ris_message":
                            self.messages += 1
                            self.handle(body["data"], time.time())
            except (aiohttp.ClientError, OSError, ValueError, asyncio.TimeoutError):
                pass
            self.connected = False
            await asyncio.sleep(delay)
            delay = min(delay * 2, 300)


def merge_ioda(events: List[dict], now: float) -> List[Dict[str, Any]]:
    """Keep countries with a current outage in at least two independent data sources."""
    sources: Dict[str, Set[str]] = defaultdict(set)
    since: Dict[str, float] = {}
    names: Dict[str, str] = {}
    for e in events:
        if e["start"] + e["duration"] < now - 3600 or now - e["start"] > 14 * 86400:
            continue
        code = e["location"].split("/")[-1]
        names[code] = e.get("location_name", code)
        sources[code].add(e["datasource"].split("-")[0])
        since[code] = min(since.get(code, now), e["start"])
    return sorted(({"code": c, "name": names[c], "since": since[c], "sources": sorted(s)} for c, s in sources.items() if len(s) >= 2),
                  key=lambda x: -x["since"])


class InternetHealth:
    def __init__(self) -> None:
        self.state: Dict[str, Any] = {"countries": [], "reported": [], "checked": None}

    async def run(self, session: aiohttp.ClientSession) -> None:
        now, timeout = int(time.time()), aiohttp.ClientTimeout(total=30)
        try:
            params = {"from": now - 86400, "until": now, "entityType": "country", "limit": 500}
            async with session.get(IODA_URL, params=params, timeout=timeout) as resp:
                if resp.status == 200:
                    self.state.update(countries=merge_ioda((await resp.json())["data"], now), checked=now)
        except (aiohttp.ClientError, asyncio.TimeoutError, ValueError, KeyError, TypeError):
            pass
        token = os.getenv("CLOUDFLARE_RADAR_TOKEN")
        if not token:
            return
        try:
            async with session.get(RADAR_URL, params={"dateRange": "1d", "limit": 50, "format": "json"},
                                   headers={"Authorization": f"Bearer {token}"}, timeout=timeout) as resp:
                if resp.status == 200:
                    notes = (await resp.json())["result"]["annotations"]
                    self.state["reported"] = [
                        {"locations": n.get("locations", []), "cause": (n.get("outage") or {}).get("outageCause"),
                         "description": n.get("description"), "started": n.get("startDate")}
                        for n in notes if not n.get("endDate")]
        except (aiohttp.ClientError, asyncio.TimeoutError, ValueError, KeyError, TypeError):
            pass
