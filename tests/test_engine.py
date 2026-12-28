"""Offline tests: no network needed. Run with `python -m pytest` from the project root."""

import asyncio
import importlib
import random
import re
import sys
import time
from datetime import datetime, time as clock, timedelta, timezone
from pathlib import Path

import pytest

from engine import BlockedAddress, SentinelEngine
from engine.alerts import AlertRules, Notifier, describe, slack_message
from engine.deepchecks import DeepChecks, classify
from engine.detectors import ContentDetector, EdgeTracker, LatencyDetector
from engine.diagnosis import diagnose
from engine.graph import assess
from engine.internet import BgpWatcher, merge_ioda
from engine.netguard import GuardedResolver, check_url, is_internal, is_public
from engine.settings import Settings, SettingsError, load, parse, probe_enabled
from engine.storage import Store, uptime
from engine.tls import TlsWatcher
from engine.topology import judge_dns, read_edge
from engine.vendor_status import VendorStatus

JSON = {"Content-Type": "application/json"}


@pytest.mark.parametrize("ip", ["127.0.0.1", "10.0.0.5", "192.168.1.1", "172.16.0.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "224.0.0.1",
                                "::1", "fe80::1%en0", "fd00::1", "::ffff:127.0.0.1", "64:ff9b::7f00:1", "2002:7f00:1::"])
def test_private_addresses_are_blocked(ip):
    assert not is_public(ip)


def test_public_addresses_and_urls():
    assert is_public("1.1.1.1") and is_public("2606:4700:4700::1111")
    check_url("https://example.com/")
    for url in ("http://127.0.0.1/", "http://[::1]:8000/", "ftp://example.com/", "file:///etc/passwd"):
        with pytest.raises(BlockedAddress):
            check_url(url)


def test_hostname_pointing_at_private_ip_is_blocked():
    async def resolve(host):
        return await GuardedResolver().resolve(host, 80)

    for host in ("localhost", "2130706433"):  # the second is 127.0.0.1 written as an integer
        with pytest.raises((BlockedAddress, OSError)):
            asyncio.run(resolve(host))


def test_redirect_to_private_address_is_blocked():
    """A public site must not be able to bounce the checker inside the network."""
    from contextlib import asynccontextmanager

    class Response:
        status, url, headers = 302, "https://example.com/", {"Location": "http://169.254.169.254/latest/meta-data"}

    class Session:
        calls = []

        @asynccontextmanager
        async def get(self, url, **kw):
            self.calls.append(url)
            yield Response()

    async def go():
        engine = SentinelEngine(platforms=[{"name": "A", "url": "https://a.test"}])
        engine._guarded = Session()
        with pytest.raises(BlockedAddress):
            await engine.probe_url("https://example.com/")
        assert Session.calls == ["https://example.com/"]

    asyncio.run(go())


def feed(detector, values):
    return [detector.check(v)[0] for v in values]


def test_spike_detected():
    assert feed(LatencyDetector(), [200, 205, 198, 202, 201, 199, 900, 910])[-2:] == [None, "SPIKE"]


def test_slow_creep_is_caught_by_cusum_only():
    rng = random.Random(1)
    values = [200 + rng.gauss(0, 15) for _ in range(100)] + [200 + 2 * i + rng.gauss(0, 15) for i in range(150)]
    found = feed(LatencyDetector(), values)
    assert "SPIKE" not in found and "SLOW_DRIFT" in found and not any(found[:100])


def test_noise_rarely_alerts():
    alerts = 0
    for seed in range(20):
        rng = random.Random(seed)
        alerts += sum(k is not None for k in feed(LatencyDetector(), [rng.lognormvariate(5.3, 0.25) for _ in range(2880)]))
    assert alerts / (20 * 2880) < 0.002


def test_drift_recovers():
    detector = LatencyDetector()
    assert feed(detector, [200] * 60 + [400] * 40)[-1] == "SLOW_DRIFT"
    assert feed(detector, [200] * 40)[-1] is None


def test_hourly_baseline():
    store, day = Store(), datetime(2026, 1, 1, 20, tzinfo=timezone.utc)
    for d in range(4):
        for i in range(60):
            store.learn("A", 600 + (i % 5) * 10, day + timedelta(days=d))
    hourly = store.expected("A", day)
    assert 600 < hourly[0] < 640 and store.expected("A", day.replace(hour=4)) is None
    busy = LatencyDetector()
    assert [busy.check(v, hourly)[0] for v in [200] * 10 + [620] * 3][-1] is None  # prime time is normal
    assert [LatencyDetector().check(v, (200, 10))[0] for v in [900]] == ["SLOW_FOR_HOUR"]


def test_soft_outages():
    def trained(status=200, headers=JSON, body=b'{"id":1,"url":"x","name":"y"}'):
        d = ContentDetector()
        for _ in range(8):
            assert d.check(status, headers, body) is None
        return d

    html = {"Content-Type": "text/html"}
    cases = [(trained(), (200, html, b"<html>maintenance</html>"), "CONTENT_TYPE_CHANGED"),
             (trained(), (200, JSON, b'{"error":"x"}'), "JSON_SHAPE_CHANGED"),
             (trained(), (200, JSON, b""), "JSON_SHAPE_CHANGED"),
             (trained(), (404, JSON, b"{}"), "UNEXPECTED_STATUS"),
             (trained(200, html, b"x" * 120_000), (200, html, b"x" * 3000), "CONTENT_SHRANK"),
             (ContentDetector(), (403, {"cf-mitigated": "challenge"}, b""), "BOT_CHALLENGE")]
    for detector, response, expected in cases:
        assert detector.check(*response) is None  # a single odd response is not enough
        assert detector.check(*response) == expected


def test_lasting_change_becomes_normal():
    d = ContentDetector(relearn_after=5)
    for _ in range(8):
        d.check(200, JSON, b'{"a":1}')
    assert [bool(d.check(401, JSON, b'{"b":1}')) for _ in range(7)] == [False, True, True, True, False, False, False]


def test_edge_headers_and_moves():
    assert read_edge({"cf-ray": "a70-IAD"}) == {"cdn": "Cloudflare", "pop": "IAD"}
    assert read_edge({"x-served-by": "cache-bfi-kbfi7400063-BFI, cache-iad-kiad1-IAD"}) == {"cdn": "Fastly", "pop": "IAD"}
    assert read_edge({"x-amz-cf-pop": "IAD55-P8"})["pop"] == "IAD"
    assert read_edge({"x-vercel-id": "iad1:iad1:sfo1::x"}) == {"cdn": "Vercel", "pop": "IAD"}
    t = EdgeTracker()
    assert not any(t.observe("pop", p) for p in ["IAD", "ATL"] * 15)  # flapping between known sites is normal
    assert [t.observe("pop", "LHR") for _ in range(4)][2][1] == "LHR"


def test_dns_verdicts():
    ok = {"Cloudflare": ["1.1.1.1"], "Google": ["1.0.0.1"], "Quad9": ["1.1.1.1"], "Authoritative": ["1.1.1.1"]}
    same = {k: {13335} for k in ok}
    assert judge_dns(ok, same)["status"] == "CONSISTENT"
    assert judge_dns(ok, {**same, "Quad9": {666}}) == {"status": "DIVERGENT", "resolver": "Quad9"}
    assert judge_dns({**ok, "Quad9": "NXDOMAIN"}, same) == {"status": "RESOLVER_FAILURE", "resolver": "Quad9"}
    assert judge_dns({**ok, "Google": ["10.0.0.1"]}, same) == {"status": "POISONED", "resolver": "Google"}
    assert judge_dns({k: "TIMEOUT" for k in ok}, {})["status"] == "UNKNOWN"


def test_bgp_needs_many_peers():
    raised = []
    b = BgpWatcher(lambda kind, *a, **k: raised.append(kind))
    b.watch("192.0.2.0/24", 64500, "A")
    for i in range(39):
        b.handle({"peer": f"p{i}", "withdrawals": ["192.0.2.0/24"]}, 1000)
    assert not raised
    b.handle({"peer": "p39", "withdrawals": ["192.0.2.0/24"]}, 2000)  # the earlier ones have expired
    assert not raised
    for i in range(40):
        b.handle({"peer": f"p{i}", "withdrawals": ["192.0.2.0/24"]}, 2001)
    assert "BGP_WITHDRAWAL" in raised
    for i in range(10):
        b.handle({"peer": f"p{i}", "path": [1, 666], "announcements": [{"prefixes": ["192.0.2.0/24"]}]}, 2002)
    assert "BGP_ORIGIN_CHANGED" in raised


def test_country_needs_two_sources():
    e = {"location": "country/NG", "location_name": "Nigeria", "start": 900, "duration": 100}
    assert merge_ioda([{**e, "datasource": "bgp"}], 1000) == []
    assert merge_ioda([{**e, "datasource": "bgp"}, {**e, "datasource": "ping-slash24"}], 1000)[0]["code"] == "NG"


def test_blast_radius():
    edges = [{"from": a, "to": b, "source": "declared"} for a, b in
             [("AWS", "Vercel"), ("AWS", "Stripe"), ("AWS", "AWS us-east-1"), ("Vercel", "Site"), ("Fastly", "PyPI")]]
    out = assess(edges, {"AWS us-east-1"})
    assert out["correlations"] == [] and out["risks"][0]["at_risk"] == ["Site", "Stripe", "Vercel"]
    assert assess(edges, set()) == {"correlations": [], "risks": []}


def test_tls_changes():
    raised = []
    w = TlsWatcher(Store(), lambda kind, *a, **k: raised.append(kind))
    w.record("h", "CA One", "h2", "TLSv1.3", time.time() + 90 * 86400)
    assert not raised
    w.record("h", "CA Two", "http/1.1", "TLSv1.3", time.time() + 5 * 86400)
    assert raised == ["CERT_EXPIRING", "CERT_ISSUER_CHANGED", "HTTP2_DROPPED"]


def test_vendor_components():
    v = VendorStatus()
    parts = [{"name": "API Requests", "status": "operational"}, {"name": "Actions", "status": "major_outage"}]
    v.update("GitHub", parts, "^API Requests")
    assert v.state["GitHub"]["state"] == "PROBLEM_ELSEWHERE" and v.state["GitHub"]["since"] is None
    parts[0]["status"] = "partial_outage"
    v.update("GitHub", parts, "^API Requests", now=500)
    v.update("GitHub", parts, "^API Requests", now=900)
    assert v.state["GitHub"]["state"] == "PROBLEM" and v.state["GitHub"]["since"] == 500


def test_incident_lifecycle_lead_time_and_restart(tmp_path):
    db = str(tmp_path / "s.db")
    engine = SentinelEngine(platforms=[{"name": "A", "url": "https://a.test"}], db_path=db)
    bad = {"name": "A", "url": "https://a.test", "status": "DOWN", "reason": "TIMEOUT", "total_ms": 1, "vendor": None}
    assert len(engine._update_incidents([dict(bad)], "t1", False)) == 1
    assert engine._update_incidents([{**bad, "vendor": {"since": time.time() + 300}}], "t2", False) == []
    assert len(engine.incidents) == 1 and engine.incidents[0]["lead_minutes"] == pytest.approx(5, abs=0.1)
    engine.store.close()

    again = SentinelEngine(platforms=[{"name": "A", "url": "https://a.test"}], db_path=db)
    assert again.incidents[0]["ended"] == "t2" and again.detection_stats()["mean_lead_minutes"] == pytest.approx(5, abs=0.1)
    again._update_incidents([dict(bad)], "t3", False)
    for ts in ("t4", "t5"):
        again._update_incidents([{**bad, "status": "OK"}], ts, False)
        assert again.incidents[0]["ended"] is None and again.incidents[0]["recovering"]
    again._update_incidents([{**bad, "status": "OK"}], "t6", False)
    assert again.incidents[0]["ended"] == "t4" and again.incidents[0]["id"] == 2  # it ended when it recovered, not when we were sure


def test_flapping_is_one_incident_that_takes_longer_to_close():
    engine = SentinelEngine(platforms=[{"name": "A", "url": "https://a.test"}])
    ok = {"name": "A", "url": "https://a.test", "status": "OK", "reason": "HEALTHY", "total_ms": 1}
    bad = {**ok, "status": "DOWN", "reason": "TIMEOUT"}

    def feed(result, times):
        for _ in range(times):
            engine._update_incidents([dict(result)], "t", False)

    for _ in range(2):
        feed(bad, 1)
        feed(ok, 2)
    feed(bad, 1)
    assert len(engine.incidents) == 1 and engine.incidents[0]["flaps"] == 2 and engine.incidents[0]["checks"] == 3
    feed(ok, 11)
    assert engine.incidents[0]["ended"] is None
    feed(ok, 1)
    assert engine.incidents[0]["ended"] and not engine._open


def test_history_totals_and_retention():
    store, now = Store(), 1_800_000_000 // 86400 * 86400 + 3600
    ok = {"name": "A", "status": "OK", "reason": "HEALTHY", "total_ms": 100, "timings": {}}
    down = {"name": "A", "status": "DOWN", "reason": "TIMEOUT", "total_ms": 5000}
    store.record([ok], now - 8 * 86400)
    for i in range(3):
        store.record([{**ok, "total_ms": 200 + i * 100}], now + i * 30)
    store.record([down], now + 90)

    found = store.daily(30, now)["A"]
    assert (found["checks"], found["failed"], found["uptime_percent"], found["avg_ms"]) == (5, 1, 80.0, 250.0)  # timeouts don't skew the average
    assert [d["checks"] for d in found["daily"]] == [1, 4]
    assert store.daily(1, now)["A"]["uptime_percent"] == 75.0
    assert len(store.recent("A", 9999, now)) == 4  # single checks are dropped after a week, totals are kept
    assert store.recent("A", 1, now + 90)[-1] == (now + 90, "DOWN", "TIMEOUT", None)


def test_uptime_never_rounds_up_to_100():
    assert uptime(1_000_000, 1) == 99.999 and uptime(10, 0) == 100 and uptime(0, 0) is None


def test_lost_connection_is_not_recorded():
    async def go(failing, no_internet):
        engine = SentinelEngine(platforms=[{"name": n, "url": f"https://{n}.test"} for n in "abcd"], global_verify=False, watchers=False)

        async def probe(p, delay=0.0):
            status = "DOWN" if p["name"] in failing else "OK"
            return {"name": p["name"], "url": p["url"], "status": status, "reason": "TIMEOUT", "total_ms": 1}

        async def offline():
            return no_internet

        engine._probe_platform, engine._offline = probe, offline
        await engine.run_cycle()
        return engine.uptime_history(1)

    assert asyncio.run(go("abcd", no_internet=True)) == {}
    assert asyncio.run(go("abcd", no_internet=False))["a"]["uptime_percent"] == 0  # a small stack can really fail all at once
    assert asyncio.run(go("a", no_internet=True))["a"]["uptime_percent"] == 0


NOON = datetime(2026, 1, 1, 12, tzinfo=timezone.utc)
INCIDENT = {"name": "A", "status": "DOWN", "reason": "TIMEOUT", "checks": 2, "recovering": False, "timestamp": "2026-01-01T12:00:00Z", "ended": None}


def test_alert_rules():
    rules = AlertRules(platforms={"Quiet": "NEVER", "Picky": "DEGRADED"})
    slow = {**INCIDENT, "status": "DEGRADED"}
    assert rules.due(INCIDENT, NOON) == "problem"
    assert rules.due({**INCIDENT, "checks": 1}, NOON) is None
    assert rules.due({**INCIDENT, "recovering": True}, NOON) is None
    assert rules.due(slow, NOON) is None and rules.due({**slow, "name": "Picky"}, NOON) == "problem"
    assert rules.due({**INCIDENT, "name": "Quiet"}, NOON) is None
    assert rules.due({**INCIDENT, "_alerted": "SOFT_OUTAGE"}, NOON) == "worse"
    assert rules.due({**INCIDENT, "_alerted": "DOWN"}, NOON) is None
    assert rules.due({**INCIDENT, "ended": "t"}, NOON) is None  # nobody heard about it, so nobody needs to hear it's over
    assert rules.due({**INCIDENT, "ended": "t", "_alerted": "DOWN"}, NOON) == "recovered"


def test_quiet_hours_hold_back_everything_but_down():
    rules = AlertRules(quiet_hours=(clock(22), clock(7)), timezone=timezone(timedelta(hours=2)))
    faulty = {**INCIDENT, "status": "SOFT_OUTAGE"}
    late = NOON.replace(hour=20)  # 22:00 local time
    assert rules.due(faulty, late) is None and rules.due(INCIDENT, late) == "problem"
    assert rules.due(faulty, NOON.replace(hour=4)) is None and rules.due(faulty, NOON.replace(hour=5)) == "problem"


def test_alert_wording():
    assert describe("problem", INCIDENT) == "A is down: it timed out."
    assert describe("worse", {**INCIDENT, "reason": "HTTP_503"}) == "A got worse and is now down: server error (HTTP 503)."
    assert describe("recovered", {**INCIDENT, "ended": "2026-01-01T12:22:10Z"}) == "A is healthy again after 22 minutes."
    assert slack_message([{"message": "a <b>"}, {"message": "c & d"}]) == {"text": "a &lt;b&gt;\nc &amp; d"}


def test_each_alert_is_sent_once_even_across_a_restart(tmp_path):
    def engine():
        return SentinelEngine(platforms=[{"name": "A", "url": "https://a.test"}], db_path=str(tmp_path / "s.db"), notifier=Notifier("https://hook.test"))

    def cycle(engine, status):
        r = {"name": "A", "url": "https://a.test", "status": status, "reason": "TIMEOUT", "total_ms": 1}
        engine._update_incidents([r], "2026-01-01T12:00:00Z", False)
        return [a["event"] for a in engine._due_alerts()]

    first = engine()
    assert [cycle(first, s) for s in ["SOFT_OUTAGE"] * 3 + ["DOWN"] * 2] == [[], ["problem"], [], ["worse"], []]
    first.store.close()
    second = engine()
    assert [cycle(second, "DOWN") for _ in range(3)] == [["interrupted"], ["problem"], []]
    assert [cycle(second, "OK") for _ in range(4)] == [[], [], ["recovered"], []]


def test_alert_delivery_retries_and_keeps_secrets_out_of_logs(caplog):
    from contextlib import asynccontextmanager
    from types import SimpleNamespace

    class Session:
        def __init__(self, *codes):
            self.codes, self.sent = list(codes), []

        @asynccontextmanager
        async def post(self, url, json, **kw):
            self.sent.append(json)
            yield SimpleNamespace(status=self.codes.pop(0))

    async def go(*codes):
        notifier, session = Notifier("https://hook.test/secret"), Session(*codes)
        notifier.RETRY_DELAYS = (0, 0)
        return await notifier.send(session, [{"message": "m"}]), len(session.sent), notifier.undelivered

    assert asyncio.run(go(503, 200)) == (True, 2, 0)
    assert asyncio.run(go(503, 429, 500)) == (False, 3, 1)
    assert asyncio.run(go(404)) == (False, 1, 1)
    assert "HTTP 404" in caplog.text and "secret" not in caplog.text
    with pytest.raises(ValueError):
        Notifier("hooks.test")


def test_example_config_is_valid():
    settings = load(Path(__file__).parents[1] / "sentinel.example.toml", required=True)
    names = [p["name"] for p in settings.platforms]
    assert "Stripe" in names and "My API" in names and "npm" not in names
    assert settings.alert_rules.platforms == {"Stripe": "DEGRADED"} and settings.alert_rules.quiet_hours == (clock(22), clock(7))


def test_config_picks_changes_and_adds_platforms(tmp_path):
    assert load(tmp_path / "missing.toml").platforms == Settings().platforms
    assert parse({}) == Settings()
    found = parse({"watch": ["github"], "platforms": [{"name": "stripe", "alert": "never"}, {"name": "Mine", "url": "http://10.0.0.5:8080/health"}]})
    github, stripe, mine = found.platforms
    assert github["url"] == "https://api.github.com/rate_limit"
    assert stripe["name"] == "Stripe" and stripe["status_page"] and found.alert_rules.platforms == {"Stripe": "NEVER"}
    assert mine["group"] == "My services" and mine["depends_on"] == []


@pytest.mark.parametrize("data, message", [
    ({"intervall": 60}, "unknown setting 'intervall'"),
    ({"interval": 5}, "at least 30"),
    ({"interval": True}, "must be a number"),
    ({"timeout": 60}, "between 1 and 20"),
    ({"watch": ["Githb"]}, "'Githb' isn't built in"),
    ({"watch": []}, "nothing to watch"),
    ({"watch": [1]}, "list of names"),
    ({"platforms": [{"url": "https://a.test"}]}, "needs a name"),
    ({"platforms": [{"name": "A"}]}, "needs a url"),
    ({"platforms": [{"name": "A", "url": "a.test"}]}, "isn't a full"),
    ({"platforms": [{"name": "A", "url": "https://me:secret@a.test"}]}, "don't put a password"),
    ({"platforms": [{"name": "A", "url": "https://a.test", "components": "("}]}, "valid pattern"),
    ({"platforms": [{"name": "A", "url": "https://a.test"}, {"name": "a", "url": "https://b.test"}]}, "listed twice"),
    ({"alerts": {"min_status": "bad"}}, "must be one of slow"),
    ({"alerts": {"quiet_hours": "10pm"}}, "must look like"),
    ({"alerts": {"timezone": "Mars"}}, "unknown timezone"),
    ({"alerts": {"after_checks": 0}}, "at least 1"),
    ({"deep_interval": 5}, "at least 60"),
    ({"deep_checks": [{"platform": "Nope"}]}, "isn't being watched"),
    ({"deep_checks": [{"platform": "npm"}]}, "needs a url"),
    ({"deep_checks": [{"platform": "OpenAI", "url": "http://api.openai.com/"}]}, "only be sent to an https"),
    ({"deep_checks": [{"platform": "npm", "url": "https://a.test", "headers": {"X": "{key}"}}]}, "must name the variable"),
])
def test_config_mistakes_are_explained(data, message):
    with pytest.raises(SettingsError, match=re.escape(message)):
        parse(data)


@pytest.mark.parametrize("value, enabled", [(None, True), ("", True), ("0", True), ("False", True), ("1", False), ("true", False), ("ture", False)])
def test_probe_switch(value, enabled):
    assert probe_enabled({} if value is None else {"SENTINEL_DISABLE_PROBE": value}) is enabled


def test_disabled_probe_never_sends_a_request(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINEL_DB", str(tmp_path / "test.db"))
    monkeypatch.setenv("SENTINEL_DISABLE_PROBE", "1")
    monkeypatch.delitem(sys.modules, "api.v1.main", raising=False)
    main = importlib.import_module("api.v1.main")

    async def unexpected(*args, **kwargs):
        pytest.fail("a request was sent")

    monkeypatch.setattr(main.engine, "probe_url", unexpected)
    with pytest.raises(main.HTTPException) as error:
        asyncio.run(main.probe_custom_url(main.ProbeRequest(url="https://example.com")))
    assert error.value.status_code == 403
    assert asyncio.run(main.health())["probe_enabled"] is False


def test_internal_hosts_are_recognised():
    for host, ip in [("db", None), ("app.internal", None), ("10.0.0.5", None), ("::1", None), ("app.example.com", "192.168.1.4")]:
        assert is_internal(host, ip)
    for host, ip in [("example.com", None), ("example.com", "1.1.1.1"), ("1.1.1.1", None)]:
        assert not is_internal(host, ip)


FINE = [{"name": n, "status": "OK"} for n in "bcdef"]
EVERYWHERE = {"failed_regions": list("12345"), "healthy_regions": [1]}
NOWHERE = {"failed_regions": [], "healthy_regions": list("123456")}


@pytest.mark.parametrize("result, expected", [
    ({"reason": "TIMEOUT"}, ("PLATFORM", "LOW")),
    ({"reason": "TIMEOUT", "global_verify": EVERYWHERE}, ("PLATFORM", "HIGH")),
    ({"reason": "TIMEOUT", "global_verify": NOWHERE}, ("LOCAL", "MEDIUM")),
    ({"reason": "TIMEOUT", "global_verify": {"verdict": "LOCAL_ISP_ONLY", "failed_regions": [], "healthy_regions": []}}, ("PLATFORM", "LOW")),
    ({"reason": "HTTP_503", "global_verify": NOWHERE}, ("PLATFORM", "MEDIUM")),  # reachable, but still broken
    ({"reason": "HTTP_503", "vendor": {"state": "PROBLEM"}}, ("PLATFORM", "HIGH")),
    ({"reason": "HTTP_503", "vendor": {"state": "OPERATIONAL"}}, ("PLATFORM", "MEDIUM")),
    ({"reason": "CONN_ERROR (ClientConnectorDNSError)", "dns": "CONSISTENT"}, ("LOCAL", "MEDIUM")),
    ({"reason": "CONN_ERROR (ClientConnectorCertificateError)", "global_verify": NOWHERE}, ("PLATFORM", "MEDIUM")),
    ({"reason": "DNS_LAG", "status": "DEGRADED"}, ("UNCLEAR", "LOW")),
    ({"reason": "BACKEND_TTFB_LAG", "status": "DEGRADED"}, ("PLATFORM", "MEDIUM")),
])
def test_diagnosis(result, expected):
    found = diagnose({"name": "a", "status": "DOWN", **result}, FINE, [])
    assert (found["side"], found["confidence"]) == expected


def test_diagnosis_compares_with_other_platforms():
    timeout = {"name": "a", "status": "DOWN", "reason": "TIMEOUT"}
    troubled = [{**r, "status": "DOWN"} for r in FINE[:3]] + FINE[3:]
    assert diagnose(timeout, troubled, [])["side"] == "LOCAL"
    assert diagnose(timeout, troubled, [{"provider": "AWS", "affected": ["a", "b"]}])["side"] == "PLATFORM"
    assert diagnose(timeout, FINE, [], offline=True)["confidence"] == "HIGH"
    assert diagnose(timeout, [], [])["side"] == "UNCLEAR"


def test_alert_names_the_likely_side():
    diagnosis = diagnose({"name": "A", "status": "DOWN", "reason": "TIMEOUT", "vendor": {"state": "OPERATIONAL"}}, FINE, [])
    assert describe("problem", {**INCIDENT, "diagnosis": diagnosis}) == (
        "A is down: it timed out. Probably on A's side (low confidence). All 5 other platforms are fine from here.")


def test_worse_incident_is_verified_again():
    engine = SentinelEngine(platforms=[{"name": "A", "url": "https://a.test"}])
    slow = {"name": "A", "url": "https://a.test", "status": "DEGRADED", "reason": "SLOW_DRIFT", "total_ms": 900}
    assert engine._update_incidents([dict(slow)], "t", False)
    engine.incidents[0]["global_verify"] = {"verdict": "LOCAL_ISP_ONLY"}
    assert not engine._update_incidents([dict(slow)], "t", False)
    assert engine._update_incidents([{**slow, "status": "DOWN", "reason": "TIMEOUT"}], "t", False)
    assert engine.incidents[0]["global_verify"] is None


def test_deep_check_verdicts():
    good = b'{"output": []}'
    cases = [(200, good, "OK"), (200, b"{}", "FAILING"), (200, b"<html>", "FAILING"), (503, b"", "FAILING"), (529, b"", "FAILING"),
             (401, b"", "KEY_REJECTED"), (429, b"", "RATE_LIMITED"), (404, b"", "MISCONFIGURED"), (302, b"", "MISCONFIGURED")]
    for code, body, expected in cases:
        assert classify(code, body, "output")["status"] == expected


def test_deep_checks_need_their_own_key():
    checks = Settings().deep_checks
    assert DeepChecks(checks, env={"OPENAI_API_KEY": "k"}).platforms == []
    ready = DeepChecks(checks, env={"SENTINEL_OPENAI_KEY": " k\n"})
    assert ready.platforms == ["OpenAI"] and ready.checks["OpenAI"]["headers"] == {"Authorization": "Bearer k"}
    with pytest.raises(ValueError, match="must be a test key") as error:
        DeepChecks(checks, env={"SENTINEL_STRIPE_TEST_KEY": "sk_live_secret"})
    assert "secret" not in str(error.value)
    mine = parse({"watch": ["OpenAI"], "deep_checks": [{"platform": "openai", "json": {"model": "other"}}]}).deep_checks
    assert [c["platform"] for c in mine] == ["OpenAI"] and mine[0]["json"] == {"model": "other"} and mine[0]["expect"] == "output"


def test_deep_checks_retry_wait_and_reset(monkeypatch):
    monkeypatch.setattr("engine.deepchecks.RETRY_DELAY", 0)
    deep, answers, calls = DeepChecks([{"platform": "A", "url": "https://a.test"}]), [], []

    async def request(session, check):
        calls.append(1)
        return {"status": answers.pop(0), "detail": "HTTP 503"}

    deep._request = request

    def run(*planned, **kw):
        answers[:] = planned
        calls.clear()
        asyncio.run(deep.run(None, **kw))
        return len(calls), deep.failing("A")

    assert run("FAILING", "OK") == (2, False)  # one failure isn't enough
    assert run("FAILING") == (0, False)  # not due yet
    deep.reset("A")
    assert run("FAILING", unreachable={"A"}) == (0, False)  # the normal check already knows
    assert run("FAILING", "FAILING") == (2, True)
    deep.reset("A")
    assert not deep.failing("A")


def test_failing_deep_check_makes_a_healthy_gateway_faulty():
    platform = {"name": "A", "url": "https://a.test"}
    engine = SentinelEngine(platforms=[platform])
    raw = {"http_status": 401, "headers": JSON, "body": b"{}", "truncated": False, "total_ms": 50, "timings": {}}
    assert engine.judge(platform, raw)["status"] == "OK"
    engine.deep.state["A"] = {"status": "KEY_REJECTED", "detail": "HTTP 401"}
    assert engine.judge(platform, raw)["status"] == "OK"  # our own mistake
    engine.deep.state["A"] = {"status": "FAILING", "detail": "HTTP 503"}
    result = engine.judge(platform, raw)
    assert (result["status"], result["reason"]) == ("SOFT_OUTAGE", "DEEP_CHECK_FAILED")
    assert diagnose(result, [], [])["evidence"][0]["text"] == "It answers, but a real request to it failed (HTTP 503)"
