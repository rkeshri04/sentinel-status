"""Certificate expiry, issuer changes and HTTP/2 support, from a separate handshake."""

import asyncio
import ssl
import time
from typing import Any, Callable, Dict, List

import certifi

from .storage import Store


def ssl_context() -> ssl.SSLContext:
    """Use certifi's roots: python.org builds on macOS ship without a usable system store."""
    return ssl.create_default_context(cafile=certifi.where())


class TlsWatcher:
    WARN_DAYS = 14

    def __init__(self, store: Store, signal: Callable[..., None]):
        self.store, self.signal = store, signal
        self.state: Dict[str, Dict[str, Any]] = {}
        self._ctx = ssl_context()
        self._ctx.set_alpn_protocols(["h2", "http/1.1"])

    async def check(self, host: str) -> None:
        try:
            async with asyncio.timeout(8):
                _, writer = await asyncio.open_connection(host, 443, ssl=self._ctx, server_hostname=host)
        except (OSError, asyncio.TimeoutError):
            return  # reachability is the probe's job
        tls = writer.get_extra_info("ssl_object")
        cert, alpn, version = tls.getpeercert(), tls.selected_alpn_protocol() or "http/1.1", tls.version()
        writer.close()
        fields = {k: v for rdn in cert.get("issuer", ()) for k, v in rdn}
        self.record(host, fields.get("organizationName") or fields.get("commonName", "unknown"), alpn, version,
                    ssl.cert_time_to_seconds(cert["notAfter"]))

    def record(self, host: str, issuer: str, alpn: str, version: str, expires: float) -> None:
        days = int((expires - time.time()) // 86400)
        self.state[host] = {"expires_in_days": days, "issuer": issuer, "protocol": alpn, "tls_version": version}
        old = self.store.tls_seen(host, issuer, alpn)
        if days < self.WARN_DAYS:
            self.signal("CERT_EXPIRING", host, f"The certificate for {host} expires in {days} days", key=f"cert:{host}", quiet=86400)
        if old and old[0] != issuer:
            self.signal("CERT_ISSUER_CHANGED", host, f"The certificate issuer for {host} changed from {old[0]} to {issuer}")
        if old and old[1] == "h2" and alpn != "h2":
            self.signal("HTTP2_DROPPED", host, f"{host} no longer offers HTTP/2")

    async def run(self, hosts: List[str]) -> None:
        gate = asyncio.Semaphore(4)

        async def one(host):
            async with gate:
                await self.check(host)

        await asyncio.gather(*(one(h) for h in hosts))
