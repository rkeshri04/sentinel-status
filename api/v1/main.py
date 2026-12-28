"""
Sentinel - FastAPI Server
Exposes live telemetry, incident history, and on-demand URL diagnostics.
"""

import asyncio
import os
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse
from pydantic import BaseModel, HttpUrl

from engine import BlockedAddress, SentinelEngine
from engine.alerts import Notifier
from engine.deepchecks import DeepChecks
from engine.settings import load_default, probe_enabled

ROOT = Path(__file__).resolve().parents[2]
WEB_DIR = ROOT / "web"

settings = load_default()
PROBE_ENABLED = probe_enabled(os.environ)
engine = SentinelEngine(
    platforms=settings.platforms,
    interval=settings.interval,
    timeout=settings.timeout,
    alert_rules=settings.alert_rules,
    global_verify=True,
    db_path=os.getenv("SENTINEL_DB", str(ROOT / "data" / "sentinel.db")),
    notifier=Notifier.from_env(),
    deep=DeepChecks(settings.deep_checks, settings.deep_interval, os.environ),
)


@asynccontextmanager
async def lifespan(app: FastAPI):
    task = asyncio.create_task(engine.start())
    try:
        yield
    finally:
        engine.stop()
        await task


app = FastAPI(
    title="Sentinel API",
    version="2.0.0",
    description="Asynchronous network diagnostics, anomaly detection, and multi-region verification.",
    lifespan=lifespan,
    docs_url=None,  # replaced by web/docs.html
    redoc_url=None,
)


class ProbeRequest(BaseModel):
    url: HttpUrl
    global_verify: bool = False


@app.get("/", include_in_schema=False)
async def dashboard():
    """Serve the public status page."""
    return FileResponse(WEB_DIR / "index.html")


@app.get("/docs", include_in_schema=False)
async def api_docs():
    """Serve the custom API reference."""
    return FileResponse(WEB_DIR / "docs.html")


@app.get("/icon.svg", include_in_schema=False)
async def icon():
    return FileResponse(WEB_DIR / "icon.svg")


@app.get("/health")
async def health():
    return {"status": "ok", "last_cycle": engine.latest_snapshot.get("timestamp"), "probe_enabled": PROBE_ENABLED,
            "alerts": {"channels": engine.notifier.channels, "undelivered": engine.notifier.undelivered}}


@app.get("/status")
async def get_status():
    """Return the latest full telemetry snapshot across all monitored platforms."""
    return engine.latest_snapshot


@app.get("/status/{platform_name}")
async def get_platform_status(platform_name: str):
    """Return telemetry for a specific platform (case-insensitive)."""
    platforms = engine.latest_snapshot.get("platforms", {})
    for name, data in platforms.items():
        if name.lower() == platform_name.lower():
            return data
    raise HTTPException(status_code=404, detail=f"Platform '{platform_name}' not found")


@app.get("/incidents")
async def get_incidents(limit: int = Query(default=25, ge=1, le=100)):
    """Return recent incidents, newest first. One outage is one entry."""
    found = [{k: v for k, v in i.items() if not k.startswith("_")} for i in list(engine.incidents)[:limit]]
    return {"count": len(found), "detection": engine.detection_stats(), "incidents": found}


@app.get("/history")
async def get_history(days: int = Query(default=30, ge=1, le=365)):
    """Return uptime and average response time per platform, in total and per UTC day."""
    return {"days": days, "platforms": engine.uptime_history(days)}


@app.get("/history/{platform_name}")
async def get_platform_history(platform_name: str, hours: int = Query(default=24, ge=1, le=168)):
    """Return every stored check of one platform (case-insensitive), oldest first."""
    for name in engine.hosts:
        if name.lower() == platform_name.lower():
            return engine.check_history(name, hours)
    raise HTTPException(status_code=404, detail=f"Platform '{platform_name}' not found")


@app.get("/signals")
async def get_signals(limit: int = Query(default=50, ge=1, le=200)):
    """Return early warnings: routing, DNS, certificate and CDN changes that aren't outages yet."""
    found = list(engine.signals)[:limit]
    return {"count": len(found), "signals": found}


@app.get("/graph")
async def get_graph():
    """Return declared and observed dependencies between providers and platforms."""
    return {"edges": engine.dependency_edges, "risks": engine.latest_snapshot["risks"]}


@app.get("/internet")
async def get_internet():
    """Return country-level outages and the state of the live BGP feed."""
    bgp = engine.bgp
    return {**engine.internet.state, "bgp": {"connected": bgp.connected, "routes_watched": len(bgp.watched), "updates_seen": bgp.messages}}


@app.post("/probe")
async def probe_custom_url(req: ProbeRequest):
    """Check any public URL once. Private and reserved addresses are refused."""
    if not PROBE_ENABLED:
        raise HTTPException(status_code=403, detail="On-demand checks are turned off on this server")
    url_str = str(req.url)
    try:
        result = await engine.probe_url(url_str, name="on_demand")
    except BlockedAddress:
        raise HTTPException(status_code=400, detail="Only public internet addresses can be checked") from None

    if req.global_verify and engine.verifier and engine._session:
        result["global_verify"] = await engine.verifier.verify(
            engine._session, name=url_str, url=url_str, bypass_cooldown=True
        )
    if result["status"] != "OK":
        result["diagnosis"] = engine.diagnose_once(result)
    return result