"""Optional real requests, made with the user's own keys, for services whose gateway answers even when the product is broken."""

import asyncio
import json
import logging
import time
from typing import Any, Collection, Dict, List, Mapping, Optional

import aiohttp

log = logging.getLogger(__name__)

TIMEOUT = 30         # real work takes longer than a gateway check
RETRY_DELAY = 5
RECHECK_FAILING = 60  # notice a recovery sooner than the normal interval would
BODY_LIMIT = 1024 * 1024
MISTAKES = {"KEY_REJECTED": "the key was rejected", "MISCONFIGURED": "the request wasn't accepted"}


def classify(code: int, body: bytes, expect: Optional[str]) -> Dict[str, Any]:
    """Tell an outage from a mistake on our side. Only the former is a problem with the platform."""
    detail = f"HTTP {code}"
    if code >= 500:
        return {"status": "FAILING", "detail": detail}
    if code in (401, 403):
        return {"status": "KEY_REJECTED", "detail": detail}
    if code in (402, 429):  # out of quota or too many requests
        return {"status": "RATE_LIMITED", "detail": detail}
    if not 200 <= code < 300:
        return {"status": "MISCONFIGURED", "detail": detail}
    if expect:
        try:
            data = json.loads(body)
        except ValueError:
            data = None
        if not isinstance(data, dict) or expect not in data:
            return {"status": "FAILING", "detail": "an incomplete answer"}
    return {"status": "OK", "detail": detail}


class DeepChecks:
    def __init__(self, checks: Collection[dict] = (), interval: float = 300, env: Optional[Mapping[str, str]] = None):
        self.interval = interval
        self.checks: Dict[str, dict] = {}
        for check in checks:
            variable = check.get("key_env")
            key = (env or {}).get(variable, "").strip() if variable else ""
            if variable and not key:
                continue  # switched off until its key is set
            prefixes = check.get("key_prefixes")
            if prefixes and not key.startswith(tuple(prefixes)):
                raise ValueError(f"{variable} must be a test key, starting with {' or '.join(prefixes)}")
            headers = {name: value.replace("{key}", key) for name, value in (check.get("headers") or {}).items()}
            self.checks[check["platform"]] = {**check, "headers": headers}
        self.state: Dict[str, Dict[str, Any]] = {}
        self._due: Dict[str, float] = {}

    @property
    def platforms(self) -> List[str]:
        return list(self.checks)

    def failing(self, name: str) -> bool:
        return self.state.get(name, {}).get("status") == "FAILING"

    def reset(self, name: str) -> None:
        """Forget the last result once the platform can't be reached at all, and check again as soon as it can."""
        self.state.pop(name, None)
        self._due.pop(name, None)

    async def run(self, session: aiohttp.ClientSession, unreachable: Collection[str] = ()) -> None:
        """Run the checks that are due. Call this more often than `interval`."""
        now = time.monotonic()
        due = [name for name in self.checks if name not in unreachable and now >= self._due.get(name, 0)]
        await asyncio.gather(*(self._check(session, name) for name in due))

    async def _check(self, session: aiohttp.ClientSession, name: str) -> None:
        result = await self._request(session, self.checks[name])
        if result["status"] == "FAILING":
            await asyncio.sleep(RETRY_DELAY)
            result = await self._request(session, self.checks[name])
        changed = result["status"] != self.state.get(name, {}).get("status")
        if changed and result["status"] in MISTAKES:
            log.warning("The deeper check of %s isn't working: %s (%s)", name, MISTAKES[result["status"]], result["detail"])
        self.state[name] = result
        self._due[name] = time.monotonic() + (min(RECHECK_FAILING, self.interval) if result["status"] == "FAILING" else self.interval) - 1

    async def _request(self, session: aiohttp.ClientSession, check: dict) -> Dict[str, Any]:
        start = time.perf_counter()
        try:
            # A redirect could carry the key to another host, so none is followed.
            async with session.request(check.get("method", "GET"), check["url"], headers=check["headers"], json=check.get("json"),
                                       allow_redirects=False, timeout=aiohttp.ClientTimeout(total=TIMEOUT)) as resp:
                body = bytearray()
                async for chunk in resp.content.iter_chunked(16384):
                    body += chunk
                    if len(body) > BODY_LIMIT:
                        break
                found = classify(resp.status, bytes(body), check.get("expect"))
        except asyncio.TimeoutError:
            found = {"status": "FAILING", "detail": "a timeout"}
        except (aiohttp.ClientError, OSError) as exc:
            found = {"status": "FAILING", "detail": type(exc).__name__}
        return {**found, "total_ms": round((time.perf_counter() - start) * 1000, 1), "checked": int(time.time())}
