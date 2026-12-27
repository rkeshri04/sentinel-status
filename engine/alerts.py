"""Decides which incidents deserve an alert, and delivers alerts to a webhook and Slack."""

import asyncio
import logging
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, time, timezone, tzinfo
from typing import Any, Dict, List, Mapping, Optional, Tuple

import aiohttp

log = logging.getLogger(__name__)

SEVERITY = {"OK": 0, "DEGRADED": 1, "SOFT_OUTAGE": 2, "DOWN": 3}
NEVER = "NEVER"
CONDITION = {"DEGRADED": "slow", "SOFT_OUTAGE": "faulty", "DOWN": "down"}
REASONS = {
    "TIMEOUT": "it timed out", "DNS_LAG": "DNS lookups are slow", "TCP_TLS_LAG": "connecting is slow",
    "BACKEND_TTFB_LAG": "responses are slow", "SLOW_DRIFT": "it's getting steadily slower",
    "SLOW_FOR_HOUR": "it's slow for this time of day", "BOT_CHALLENGE": "it serves a bot check instead of content",
    "CONTENT_TYPE_CHANGED": "it answers with the wrong kind of content",
    "CONTENT_SHRANK": "it answers with far less content than usual", "JSON_SHAPE_CHANGED": "it answers with incomplete data",
    "DEEP_CHECK_FAILED": "it answers, but a real request to it failed",
    "UNEXPECTED_STATUS": "it answers with an unusual status code", "TOO_MANY_REDIRECTS": "it redirects in a loop",
}


@dataclass(frozen=True)
class AlertRules:
    """When to alert. `platforms` overrides `min_status` for single platforms; NEVER silences one."""

    min_status: str = "SOFT_OUTAGE"
    after_checks: int = 2  # also gives the check from other continents time to finish
    quiet_hours: Optional[Tuple[time, time]] = None
    timezone: tzinfo = timezone.utc
    platforms: Mapping[str, str] = field(default_factory=dict)

    def is_quiet(self, now: datetime) -> bool:
        if not self.quiet_hours:
            return False
        start, end = self.quiet_hours
        clock = now.astimezone(self.timezone).time()
        return start <= clock < end if start <= end else clock >= start or clock < end

    def due(self, incident: Dict[str, Any], now: datetime) -> Optional[str]:
        """The event to send for this incident now: problem, worse, recovered, interrupted or None.

        `_alerted` holds the worst status already sent. Anything held back is simply due again next cycle.
        """
        alerted = incident.get("_alerted")
        if incident["ended"]:
            return ("interrupted" if incident.get("_interrupted") else "recovered") if alerted else None
        status, threshold = incident["status"], self.platforms.get(incident["name"], self.min_status)
        if incident["recovering"] or incident["checks"] < self.after_checks:
            return None
        if threshold == NEVER or SEVERITY[status] < SEVERITY[threshold]:
            return None
        if status != "DOWN" and self.is_quiet(now):
            return None
        if not alerted:
            return "problem"
        return "worse" if SEVERITY[status] > SEVERITY[alerted] else None


def duration(incident: Dict[str, Any]) -> str:
    seconds = (datetime.fromisoformat(incident["ended"]) - datetime.fromisoformat(incident["timestamp"])).total_seconds()
    for size, unit in ((86400, "day"), (3600, "hour"), (60, "minute")):
        if seconds >= size:
            count = round(seconds / size)
            return f"{count} {unit}{'' if count == 1 else 's'}"
    return "less than a minute"


def explain(diagnosis: Optional[Dict[str, Any]], name: str) -> str:
    """The likely cause and the evidence for it, or nothing when it's unclear."""
    if not diagnosis or diagnosis["side"] == "UNCLEAR":
        return ""
    cause = f"on {name}'s side" if diagnosis["side"] == "PLATFORM" else "on Sentinel's own network"
    evidence = ". ".join(e["text"] for e in diagnosis["evidence"] if e["points_to"] == diagnosis["side"])
    return f" Probably {cause} ({diagnosis['confidence'].lower()} confidence). {evidence}."


def describe(event: str, incident: Dict[str, Any]) -> str:
    """One alert in plain words."""
    name, condition, code = incident["name"], CONDITION[incident["status"]], incident["reason"]
    if event == "recovered":
        return f"{name} is healthy again after {duration(incident)}."
    if event == "interrupted":
        return f"Sentinel restarted while {name} was {condition}. You'll get a new alert if it's still failing."
    if match := re.fullmatch(r"HTTP_(\d+)", code):
        reason = f"server error (HTTP {match[1]})"
    elif match := re.fullmatch(r"CONN_ERROR \((.+)\)", code):
        reason = f"could not connect ({match[1]})"
    else:
        reason = REASONS.get(code, code)
    return f"{name} {'got worse and is now' if event == 'worse' else 'is'} {condition}: {reason}.{explain(incident.get('diagnosis'), name)}"


def make_alert(event: str, incident: Dict[str, Any]) -> Dict[str, Any]:
    return {"event": event, "message": describe(event, incident),
            "incident": {k: v for k, v in incident.items() if not k.startswith("_")}}


def slack_message(alerts: List[Dict[str, Any]]) -> Dict[str, str]:
    """One message per cycle, so a shared outage doesn't flood the channel."""
    text = "\n".join(a["message"] for a in alerts)
    return {"text": text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")}


class Notifier:
    """Delivers alerts in order, one channel at a time, so a recovery never overtakes its problem."""

    RETRY_DELAYS = (2, 10)

    def __init__(self, webhook_url: Optional[str] = None, slack_url: Optional[str] = None):
        self._urls = {name: url for name, url in (("webhook", webhook_url), ("slack", slack_url)) if url}
        for name, url in self._urls.items():
            if not url.startswith(("https://", "http://")):
                raise ValueError(f"The {name} alert address must start with https:// or http://")
        self._locks = {name: asyncio.Lock() for name in self._urls}
        self.undelivered = 0

    @classmethod
    def from_env(cls) -> "Notifier":
        return cls(os.getenv("SENTINEL_WEBHOOK_URL"), os.getenv("SENTINEL_SLACK_WEBHOOK_URL"))

    @property
    def channels(self) -> List[str]:
        return list(self._urls)

    async def send(self, session: aiohttp.ClientSession, alerts: List[Dict[str, Any]]) -> bool:
        """Deliver to every channel. Returns False if anything was lost."""
        return all(await asyncio.gather(*(self._deliver(session, name, alerts) for name in self._urls)))

    async def _deliver(self, session, name: str, alerts: List[Dict[str, Any]]) -> bool:
        payloads = [slack_message(alerts)] if name == "slack" else alerts
        async with self._locks[name]:
            return all([await self._post(session, name, payload) for payload in payloads])

    async def _post(self, session, name: str, payload: Dict[str, Any]) -> bool:
        problem = ""
        for delay in (*self.RETRY_DELAYS, None):
            try:
                async with session.post(self._urls[name], json=payload, headers={"User-Agent": "Sentinel/2.0"},
                                        allow_redirects=False, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                    if resp.status < 300:
                        return True
                    problem = f"HTTP {resp.status}"
                    if resp.status < 500 and resp.status != 429:
                        break  # a wrong address or payload won't fix itself
            except (aiohttp.ClientError, asyncio.TimeoutError, OSError) as exc:
                problem = type(exc).__name__  # the full message can contain the address, which is a secret
            if delay is not None:
                await asyncio.sleep(delay)
        self.undelivered += 1
        log.error("Could not deliver an alert to %s: %s", name, problem)
        return False
