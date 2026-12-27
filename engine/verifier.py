"""Multi-region verification backed by Globalping."""

import asyncio
import os
import time
from typing import Any, Dict, Optional

import aiohttp
from yarl import URL

from .config import GLOBAL_LOCATIONS


class GlobalVerifierPlugin:
    """On-demand multi-region verification plugin backed by Globalping."""

    def __init__(self, cooldown_sec: int = 180, token: Optional[str] = None):
        self.cooldown_sec = cooldown_sec
        self.token = token or os.getenv("GLOBALPING_TOKEN", "")
        self._last_checked: Dict[str, float] = {}

    async def verify(self, session: aiohttp.ClientSession, name: str, url: str, bypass_cooldown: bool = False) -> Dict[str, Any]:
        now = time.time()
        last = self._last_checked.get(name, 0.0)
        if not bypass_cooldown and (now - last < self.cooldown_sec):
            return {"verdict": "SKIPPED_COOLDOWN", "cooldown_remaining_sec": int(self.cooldown_sec - (now - last))}

        self._last_checked[name] = now
        target = URL(url)
        headers = {"Content-Type": "application/json", "User-Agent": "Sentinel/2.0"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"

        payload = {
            "type": "http",
            "target": target.host,
            "locations": GLOBAL_LOCATIONS,
            # The path stays private: it can hold secrets, and measurements are public.
            "measurementOptions": {"request": {"method": "HEAD"}, "protocol": target.scheme.upper(), "port": target.port},
        }

        try:
            async with session.post(
                "https://api.globalping.io/v1/measurements",
                json=payload,
                headers=headers,
                timeout=aiohttp.ClientTimeout(total=10.0),
            ) as resp:
                if resp.status != 202:
                    return {"verdict": f"PLUGIN_HTTP_{resp.status}"}
                measurement_id = (await resp.json())["id"]

            data: Dict[str, Any] = {}
            for _ in range(8):
                await asyncio.sleep(1.0)
                async with session.get(
                    f"https://api.globalping.io/v1/measurements/{measurement_id}",
                    headers=headers,
                    timeout=aiohttp.ClientTimeout(total=10.0),
                ) as poll:
                    data = await poll.json()
                    if data.get("status") != "in-progress":
                        break

            failed, healthy = [], []
            for item in data.get("results", []):
                probe = item.get("probe", {})
                region = f"{probe.get('continent', '??')}/{probe.get('country', '??')}"
                res = item.get("result", {})
                code = res.get("statusCode", 0)
                total_ms = res.get("timings", {}).get("total")

                if res.get("status") != "finished" or code >= 500 or code == 0:
                    failed.append(region)
                else:
                    healthy.append({"region": region, "total_ms": total_ms})

            if len(failed) >= 4:
                verdict = "GLOBAL_OUTAGE_CONFIRMED"
            elif len(failed) >= 1:
                verdict = "REGIONAL_OUTAGE"
            else:
                verdict = "LOCAL_ISP_ONLY"

            return {"verdict": verdict, "failed_regions": failed, "healthy_regions": healthy}

        except Exception as exc:
            return {"verdict": f"PLUGIN_ERROR ({type(exc).__name__})"}
