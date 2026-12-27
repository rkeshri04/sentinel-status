"""Core monitoring engine: runs the probes and combines every detector into one snapshot."""

import asyncio
import time
from collections import deque
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

import aiohttp
from yarl import URL

from .alerts import SEVERITY, AlertRules, Notifier, make_alert
from .config import DEFAULT_PLATFORMS
from .deepchecks import DeepChecks
from .detectors import ContentDetector, EdgeTracker, LatencyDetector
from .diagnosis import diagnose
from .graph import assess, build_edges
from .internet import BgpWatcher, InternetHealth
from .netguard import GuardedResolver, RecordingResolver, check_url, is_internal
from .storage import FAILING, Store, uptime
from .tls import TlsWatcher, ssl_context
from .topology import RESOLVERS, AsnLookup, DnsWatcher, read_edge
from .tracing import create_trace_config
from .vendor_status import VendorStatus
from .verifier import GlobalVerifierPlugin

BODY_LIMIT = 64 * 1024
PROBE_SPACING = 0.075  # seconds between probe starts; a burst drops packets and inflates every timing
RECOVER_AFTER, RECOVER_LIMIT = 3, 20  # healthy checks in a row that close an incident; doubles with every relapse
DEEP_TICK = 60  # how often to look for deeper checks that are due
SMALL_STACK = 10  # with fewer platforms, most of them failing at once can be real


def utc_timestamp(when: Optional[float] = None) -> str:
    moment = datetime.now(timezone.utc) if when is None else datetime.fromtimestamp(when, timezone.utc)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


class SentinelEngine:
    """Stateful async monitoring engine designed to run in the background."""

    def __init__(
        self,
        platforms: Optional[List[dict]] = None,
        interval: float = 10.0,
        timeout: float = 4.0,
        z_threshold: float = 3.5,
        history_size: int = 30,
        min_baseline_samples: int = 6,
        global_verify: bool = True,
        global_cooldown: int = 180,
        db_path: str = ":memory:",
        watchers: bool = True,
        alert_rules: Optional[AlertRules] = None,
        notifier: Optional[Notifier] = None,
        deep: Optional[DeepChecks] = None,
    ):
        self.platforms = platforms or DEFAULT_PLATFORMS
        self.interval = interval
        self.timeout = timeout
        self.watchers = watchers
        self.store = Store(db_path)
        self.alert_rules = alert_rules or AlertRules()
        self.notifier = notifier or Notifier()
        self.deep = deep or DeepChecks()
        self.verifier = GlobalVerifierPlugin(cooldown_sec=global_cooldown) if global_verify else None
        names = [p["name"] for p in self.platforms]
        self.latency = {n: LatencyDetector(z_threshold, history_size, min_baseline_samples) for n in names}
        self.content = {n: ContentDetector() for n in names}
        self.edges = {n: EdgeTracker() for n in names}
        self.hosts = {p["name"]: urlparse(p["url"]).hostname for p in self.platforms}

        self.signals: deque = deque(maxlen=200)
        self._signal_times: Dict[str, float] = {}
        self.asn = AsnLookup()
        self.networks: Dict[str, dict] = {}  # last known owner, since many hosts rotate IPs every probe
        self.dns = DnsWatcher(self.asn, self._signal)
        self.tls = TlsWatcher(self.store, self._signal)
        self.vendor = VendorStatus()
        self.bgp = BgpWatcher(self._signal)
        self.internet = InternetHealth()

        # Shared state exposed to the API
        self.latest_snapshot: Dict[str, Any] = {"status": "INITIALIZING", "platforms": {}, "correlations": [], "risks": []}
        self.dependency_edges: List[Dict[str, str]] = build_edges(self.platforms, {})
        self.incidents: deque = deque(self.store.load_incidents(), maxlen=100)
        self._open: Dict[str, dict] = {}
        self._next_id = max((i["id"] for i in self.incidents), default=0) + 1
        for old in self.incidents:  # a restart ends anything left open
            old.setdefault("flaps", 0)  # saved before relapses were counted
            old.setdefault("recovering", False)
            old.setdefault("diagnosis", None)
            if old["ended"] is None:
                old.update(ended=old["last_seen"], recovering=False, _interrupted=True)
                self.store.save_incident(old)

        self._stop_event = asyncio.Event()
        self._session: Optional[aiohttp.ClientSession] = None
        self._guarded: Optional[aiohttp.ClientSession] = None
        self._resolver: Optional[RecordingResolver] = None
        self._tasks: set = set()

    # ---- signals -------------------------------------------------------

    def _signal(self, kind: str, target: Optional[str], message: str, key: Optional[str] = None, quiet: float = 3600) -> None:
        """Record a noteworthy change, at most once per `quiet` seconds for the same key."""
        key, now = key or f"{kind}:{message}", time.time()
        if now - self._signal_times.get(key, 0) < quiet:
            return
        self._signal_times[key] = now
        platform = next((n for n, h in self.hosts.items() if target in (n, h)), None)
        self.signals.appendleft({"timestamp": utc_timestamp(now), "type": kind, "platform": platform, "message": message})

    # ---- probing -------------------------------------------------------

    @staticmethod
    def _split_timings(raw: Dict[str, float], headers_ms: float, total_ms: float) -> Dict[str, float]:
        """Turn hook timings into four parts that add up to the total."""
        conn = min(raw.get("conn_ms", 0.0), headers_ms)
        dns = min(raw.get("dns_ms", 0.0), conn)
        return {"dns_ms": round(dns, 1), "tcp_tls_ms": round(conn - dns, 1),
                "backend_ttfb_ms": round(headers_ms - conn, 1), "download_ms": round(total_ms - headers_ms, 1)}

    @staticmethod
    def _bottleneck(t: Dict[str, float]) -> str:
        if t["dns_ms"] > 250 and t["dns_ms"] >= max(t["tcp_tls_ms"], t["backend_ttfb_ms"]):
            return "DNS_LAG"
        if t["tcp_tls_ms"] > 350 and t["tcp_tls_ms"] >= t["backend_ttfb_ms"]:
            return "TCP_TLS_LAG"
        return "BACKEND_TTFB_LAG"

    async def _fetch(self, session: aiohttp.ClientSession, url: str, guarded: bool = False) -> Dict[str, Any]:
        """GET a URL and read up to BODY_LIMIT. Guarded fetches re-check the address on every redirect."""
        timings: Dict[str, float] = {}
        start = time.perf_counter()
        try:
            async with asyncio.timeout(self.timeout):
                for _ in range(6):
                    if guarded:
                        check_url(url)
                    async with session.get(url, allow_redirects=not guarded, trace_request_ctx=timings) as resp:
                        if guarded and resp.status in (301, 302, 303, 307, 308) and "Location" in resp.headers:
                            url = urljoin(str(resp.url), resp.headers["Location"])
                            continue
                        headers_ms = (time.perf_counter() - start) * 1000
                        body = bytearray()
                        async for chunk in resp.content.iter_chunked(16384):
                            body += chunk
                            if len(body) >= BODY_LIMIT:
                                break
                        total_ms = (time.perf_counter() - start) * 1000
                        return {"http_status": resp.status, "total_ms": round(total_ms, 1), "headers": resp.headers,
                                "body": bytes(body[:BODY_LIMIT]), "truncated": len(body) >= BODY_LIMIT,
                                "timings": self._split_timings(timings, headers_ms, total_ms)}
                return {"error": "TOO_MANY_REDIRECTS", "total_ms": 0.0}
        except asyncio.TimeoutError:
            return {"error": "TIMEOUT", "total_ms": self.timeout * 1000}
        except (aiohttp.ClientError, OSError) as exc:
            return {"error": f"CONN_ERROR ({type(exc).__name__})", "total_ms": 0.0}

    async def probe_url(self, url: str, name: str = "custom") -> Dict[str, Any]:
        """Check any public URL once. Raises BlockedAddress for private or reserved addresses."""
        if not self._guarded:
            raise RuntimeError("SentinelEngine session is not initialized.")
        raw = await self._fetch(self._guarded, url, guarded=True)
        result = {"name": name, "url": url, "status": "OK", "total_ms": raw["total_ms"], "reason": "HEALTHY"}
        if "error" in raw:
            return {**result, "status": "DOWN", "reason": raw["error"]}
        result.update(http_status=raw["http_status"], timings=raw["timings"], edge=read_edge(raw["headers"]))
        if raw["http_status"] >= 500:
            result.update(status="DOWN", reason=f"HTTP_{raw['http_status']}")
        elif raw["headers"].get("cf-mitigated") == "challenge":
            result.update(status="SOFT_OUTAGE", reason="BOT_CHALLENGE")
        return result

    async def _probe_platform(self, p: dict, delay: float = 0.0) -> Dict[str, Any]:
        await asyncio.sleep(delay)
        name, url = p["name"], p["url"]
        raw = await self._fetch(self._session, url)
        if "error" in raw or raw["http_status"] >= 500:
            await asyncio.sleep(1)  # one retry, so a single dropped packet isn't an outage
            raw = await self._fetch(self._session, url)
        return self.judge(p, raw)

    def judge(self, p: dict, raw: Dict[str, Any]) -> Dict[str, Any]:
        """Apply every detector to one raw probe."""
        name, host = p["name"], self.hosts[p["name"]]
        network = self.networks.get(name)
        result: Dict[str, Any] = {
            "name": name, "group": p.get("group", "Other"), "url": p["url"], "status": "OK", "reason": "HEALTHY",
            "total_ms": raw["total_ms"], "baseline_ms": None,
            "network": network,
            "tls": self.tls.state.get(host), "vendor": self.vendor.state.get(name),
            "dns": (self.dns.state.get(host) or {}).get("status"), "deep": self.deep.state.get(name),
        }
        if "error" in raw:
            result.update(status="DOWN", reason=raw["error"])
            return result

        code, headers = raw["http_status"], raw["headers"]
        edge = read_edge(headers)
        result.update(http_status=code, timings=raw["timings"], edge=edge)
        if code >= 500:
            result.update(status="DOWN", reason=f"HTTP_{code}")
            return result
        self._track_edge(name, edge, network, "h3=" in headers.get("alt-svc", ""))
        if self.deep.failing(name):  # the gateway answers, but the product behind it doesn't work
            result.update(status="SOFT_OUTAGE", reason="DEEP_CHECK_FAILED")
            return result
        if code == 429:  # alive, but the response says nothing about speed or content
            result["reason"] = "RATE_LIMITED"
            return result

        problem = self.content[name].check(code, headers, raw["body"], raw["truncated"])
        if problem:
            result.update(status="SOFT_OUTAGE", reason=problem)
            return result
        if self.content[name].streak:
            return result  # looks odd but unconfirmed, so don't learn from it
        kind, baseline = self.latency[name].check(raw["total_ms"], self.store.expected(name))
        result["baseline_ms"] = baseline
        if kind:
            result.update(status="DEGRADED", reason=self._bottleneck(raw["timings"]) if kind == "SPIKE" else kind)
        else:
            self.store.learn(name, raw["total_ms"])
        return result

    def _track_edge(self, name: str, edge: dict, network: Optional[dict], http3: bool) -> None:
        tracker = self.edges[name]
        if move := tracker.observe("cdn", edge["cdn"]):
            self._signal("CDN_CHANGED", name, f"{name} moved from {move[0]} to {move[1]}")
        elif move := tracker.observe("pop", edge["pop"]):
            self._signal("EDGE_MOVED", name, f"{name} now answers from {move[1]}, usually {move[0]}")
        if network and (move := tracker.observe("network", network["owner"])):
            self._signal("NETWORK_CHANGED", name, f"{name} moved from {move[0]}'s network to {move[1]}'s")
        if (move := tracker.observe("http3", http3)) and move[0]:
            self._signal("HTTP3_DROPPED", name, f"{name} no longer offers HTTP/3")

    # ---- incidents -----------------------------------------------------

    def _update_incidents(self, results: List[dict], ts: str, muted: bool) -> List[Tuple[dict, dict]]:
        """Open, extend and close incidents, and return those to check from other regions.

        One outage is one entry however long it lasts.
        """
        to_verify, now = [], time.time()
        for r in results:
            incident = self._open.get(r["name"])
            if r["status"] == "OK":
                if incident:
                    self._recover(incident, ts)
                continue
            if muted:
                continue
            if not incident:
                incident = {"id": self._next_id, "timestamp": ts, "name": r["name"], "url": r["url"], "status": r["status"],
                            "reason": r["reason"], "total_ms": r["total_ms"], "ended": None, "checks": 0,
                            "flaps": 0, "recovering": False,
                            "vendor_acknowledged": None, "lead_minutes": None, "global_verify": None, "diagnosis": None, "_started": now}
                self._next_id += 1
                self._open[r["name"]] = incident
                self.incidents.appendleft(incident)
                to_verify.append((r, incident))
            if incident["recovering"]:
                incident.update(recovering=False, flaps=incident["flaps"] + 1)
            incident["checks"] += 1
            incident["last_seen"] = ts
            if SEVERITY[r["status"]] > SEVERITY[incident["status"]]:
                # The regions were checked while it was in better shape, so ask them again.
                incident.update(status=r["status"], reason=r["reason"], total_ms=r["total_ms"], global_verify=None)
                to_verify.append((r, incident))
            since = (r.get("vendor") or {}).get("since")
            # A vendor problem hours older than ours is almost certainly a different one.
            if since and incident["lead_minutes"] is None and since > incident["_started"] - 6 * 3600:
                incident["vendor_acknowledged"] = utc_timestamp(since)
                incident["lead_minutes"] = round((since - incident["_started"]) / 60, 1)
            r["global_verify"] = incident["global_verify"]
            self.store.save_incident(incident)
        return to_verify

    def _recover(self, incident: dict, ts: str) -> None:
        """Close an incident once it stays healthy. An unstable service has to stay healthy for longer."""
        if not incident["recovering"]:
            incident.update(recovering=True, _healthy_since=ts, _healthy=0)
        incident["_healthy"] += 1
        if incident["_healthy"] >= min(RECOVER_AFTER * 2 ** incident["flaps"], RECOVER_LIMIT):
            incident.update(ended=incident["_healthy_since"], recovering=False)
            del self._open[incident["name"]]
        self.store.save_incident(incident)

    def _diagnose(self, results: List[dict], correlations: List[dict], offline: bool) -> None:
        """Say for every problem whether the platform or our own network is the likely cause."""
        for r in results:
            if r["status"] == "OK":
                continue
            r["diagnosis"] = diagnose(r, [o for o in results if o is not r], correlations, offline)
            if (incident := self._open.get(r["name"])) and not offline:
                incident["diagnosis"] = r["diagnosis"]
                self.store.save_incident(incident)

    def diagnose_once(self, result: Dict[str, Any]) -> Dict[str, Any]:
        """The same for an on-demand check, compared with the latest cycle."""
        snap = self.latest_snapshot
        others = [r for r in snap["platforms"].values() if r["url"] != result["url"]]
        return diagnose(result, others, [], snap.get("local_network_degraded", False))

    def _due_alerts(self) -> List[dict]:
        """Collect the alerts to send now, and remember them so that none is sent twice."""
        if not self.notifier.channels:
            return []
        alerts, now = [], datetime.now(timezone.utc)
        for incident in self.incidents:
            event = self.alert_rules.due(incident, now)
            if event:
                alerts.append(make_alert(event, incident))
                incident["_alerted"] = None if incident["ended"] else incident["status"]
                self.store.save_incident(incident)
        return alerts

    async def _verify_incident(self, result: dict, incident: dict) -> None:
        verdict = await self.verifier.verify(self._session, result["name"], result["url"])
        if verdict["verdict"] != "SKIPPED_COOLDOWN":
            incident["global_verify"] = result["global_verify"] = verdict
            self.store.save_incident(incident)

    def detection_stats(self) -> Dict[str, Any]:
        """How far ahead of the vendors' own status pages this engine was."""
        leads = [i["lead_minutes"] for i in self.incidents if i["lead_minutes"] is not None]
        return {"incidents": len(self.incidents), "acknowledged_by_vendor": len(leads),
                "mean_lead_minutes": round(sum(leads) / len(leads), 1) if leads else None}

    def uptime_history(self, days: int) -> Dict[str, Any]:
        """Uptime per monitored platform. Platforms that are no longer monitored are left out."""
        found = self.store.daily(days)
        return {name: found[name] for name in self.hosts if name in found}

    def check_history(self, name: str, hours: int) -> Dict[str, Any]:
        """Every stored check of one platform."""
        rows = self.store.recent(name, hours)
        return {"name": name, "hours": hours, "uptime_percent": uptime(len(rows), sum(status in FAILING for _, status, _, _ in rows)),
                "checks": [{"timestamp": utc_timestamp(ts), "status": status, "reason": reason, "total_ms": ms} for ts, status, reason, ms in rows]}

    # ---- main loop -----------------------------------------------------

    async def run_cycle(self) -> None:
        ts = utc_timestamp()
        results = await asyncio.gather(*(self._probe_platform(p, i * PROBE_SPACING) for i, p in enumerate(self.platforms)))
        by_name = {r["name"]: r for r in results}
        for r in results:
            if r["status"] == "DOWN":
                self.deep.reset(r["name"])
        issues = [r for r in results if r["status"] != "OK"]
        local_outage = len(issues) > len(self.platforms) * 0.6
        if local_outage and len(self.platforms) < SMALL_STACK:
            local_outage = await self._offline()

        self.dependency_edges = build_edges(self.platforms, by_name)
        impact = {"correlations": [], "risks": []}
        if not local_outage:
            # Slowness alone shouldn't predict that everything downstream will fail.
            impact = assess(self.dependency_edges, {r["name"] for r in issues if r["status"] in FAILING})
        for result, incident in self._update_incidents(results, ts, local_outage):
            if self.verifier and not self._is_internal(result["name"]):
                self._spawn(self._verify_incident(result, incident))
        self._diagnose(results, impact["correlations"], local_outage)
        if not local_outage:  # our own lost connection must not count against anyone's uptime
            self.store.record(results)
            if alerts := self._due_alerts():
                self._spawn(self.notifier.send(self._session, alerts))
        self.store.flush()

        self.latest_snapshot = {
            "timestamp": ts,
            "interval_sec": self.interval,
            "local_network_degraded": local_outage,
            "summary": {"total": len(results), "healthy": len(results) - len(issues), "anomalies": len(issues)},
            **impact,
            "detection": self.detection_stats(),
            "platforms": by_name,
        }
        if self.watchers:
            self._spawn(self._learn_networks())

    async def _offline(self) -> bool:
        """True when none of the public DNS resolvers can be reached either."""
        async def reachable(ip: str) -> bool:
            try:
                async with asyncio.timeout(3):
                    _, writer = await asyncio.open_connection(ip, 443)  # they all serve DNS over HTTPS, and port 53 is often blocked
            except (OSError, asyncio.TimeoutError):
                return False
            writer.close()
            return True

        return not any(await asyncio.gather(*(reachable(ip) for ip in RESOLVERS.values())))

    def _is_internal(self, name: str) -> bool:
        host = self.hosts[name]
        return is_internal(host, self._resolver.last.get(host))

    def _public_hosts(self) -> List[str]:
        return sorted({host for name, host in self.hosts.items() if not self._is_internal(name)})

    async def _learn_networks(self) -> None:
        for p in self.platforms:
            if self._is_internal(p["name"]):
                continue
            ip = self._resolver.last.get(self.hosts[p["name"]])
            info = await self.asn.get(ip) if ip else None
            if info:
                self.networks[p["name"]] = {"ip": ip, **info}
                self.bgp.watch(info["prefix"], info["asn"], p["name"])

    def _spawn(self, work: Awaitable) -> None:
        task = asyncio.ensure_future(work)
        self._tasks.add(task)
        task.add_done_callback(self._finished)

    def _finished(self, task: asyncio.Task) -> None:
        self._tasks.discard(task)
        if not task.cancelled() and task.exception():
            asyncio.get_running_loop().call_exception_handler({"message": "Sentinel background task failed", "exception": task.exception()})

    async def _every(self, seconds: float, delay: float, work: Callable[[], Awaitable]) -> None:
        await asyncio.sleep(delay)
        while True:
            try:
                await work()
            except Exception as exc:  # one bad round must not end the watcher
                asyncio.get_running_loop().call_exception_handler({"message": "Sentinel watcher failed", "exception": exc})
            await asyncio.sleep(seconds)

    async def _run_deep_checks(self) -> None:
        platforms = self.latest_snapshot["platforms"].values()
        await self.deep.run(self._session, {r["name"] for r in platforms if r["status"] == "DOWN"})

    def _start_watchers(self) -> None:
        https = sorted({self.hosts[p["name"]] for p in self.platforms if URL(p["url"]).scheme == "https" and URL(p["url"]).port == 443})
        self._spawn(self._every(60, 4, lambda: self.vendor.run(self._session, self.platforms)))
        self._spawn(self._every(3600, 12, lambda: self.tls.run(https)))
        self._spawn(self._every(300, 18, lambda: self.dns.run(self._public_hosts())))
        self._spawn(self._every(600, 8, lambda: self.internet.run(self._session)))
        self._spawn(self.bgp.run(self._session))
        if self.deep.platforms:
            self._spawn(self._every(DEEP_TICK, 6, self._run_deep_checks))

    async def start(self) -> None:
        """Start the background monitoring loop until stop() is called."""
        self._resolver = RecordingResolver()
        self._session = aiohttp.ClientSession(
            connector=aiohttp.TCPConnector(limit=100, force_close=True, ssl=ssl_context(), resolver=self._resolver),
            trace_configs=[create_trace_config()])
        self._guarded = aiohttp.ClientSession(
            connector=aiohttp.TCPConnector(limit=20, force_close=True, ssl=ssl_context(), resolver=GuardedResolver()),
            trace_configs=[create_trace_config()])
        if self.watchers:
            self._start_watchers()
        try:
            while not self._stop_event.is_set():
                started = time.monotonic()
                await self.run_cycle()
                try:
                    await asyncio.wait_for(self._stop_event.wait(), timeout=max(0.0, self.interval - (time.monotonic() - started)))
                except asyncio.TimeoutError:
                    pass
        finally:
            for task in list(self._tasks):
                task.cancel()
            await asyncio.gather(*self._tasks, return_exceptions=True)
            await self._session.close()
            await self._guarded.close()
            self._session = self._guarded = None
            self.store.close()

    def stop(self) -> None:
        self._stop_event.set()
