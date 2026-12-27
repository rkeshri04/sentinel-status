"""Resolvers: one remembers which IP each host used, one refuses private addresses."""

import ipaddress
from typing import Dict, Optional

from aiohttp.resolver import ThreadedResolver
from yarl import URL

NAT64 = ipaddress.ip_network("64:ff9b::/96")


class BlockedAddress(ValueError):
    """The target isn't a public internet address."""


def is_public(address: str) -> bool:
    ip = ipaddress.ip_address(address.split("%")[0])
    if ip.version == 6:
        # Unwrap IPv6 forms that carry an IPv4 address inside them.
        inner = ip.ipv4_mapped or ip.sixtofour or (ip.teredo[1] if ip.teredo else None)
        if ip in NAT64:
            inner = ipaddress.ip_address(int(ip) & 0xFFFFFFFF)
        if inner is not None:
            return is_public(str(inner))
    return ip.is_global and not ip.is_multicast


def is_internal(host: str, last_ip: Optional[str]) -> bool:
    """Whether a monitored host belongs to a private network, so its name must not be sent to outside services."""
    if "." not in host.strip(".") and ":" not in host or host.endswith((".local", ".internal", ".lan", ".home.arpa")):
        return True
    for address in (host, last_ip):
        try:
            if address and not is_public(address):
                return True
        except ValueError:
            pass  # a hostname, not an IP
    return False


def check_url(url: str) -> None:
    """Reject literal IPs and odd schemes. Hostnames are checked by GuardedResolver at connect time."""
    parsed = URL(url)
    if parsed.scheme not in ("http", "https") or not parsed.host:
        raise BlockedAddress(url)
    try:
        public = is_public(parsed.host)
    except ValueError:
        return  # a hostname, not an IP
    if not public:
        raise BlockedAddress(parsed.host)


class RecordingResolver(ThreadedResolver):
    """Remembers the address each host last resolved to."""

    def __init__(self) -> None:
        super().__init__()
        self.last: Dict[str, str] = {}

    async def resolve(self, host, port=0, family=0):
        found = await super().resolve(host, port, family)
        if found:
            self.last[host] = found[0]["host"]
        return found


class GuardedResolver(ThreadedResolver):
    """Blocks hosts with any private address. aiohttp connects to exactly what this returns,
    so a DNS answer can't change between the check and the connection."""

    async def resolve(self, host, port=0, family=0):
        found = await super().resolve(host, port, family)
        if not all(is_public(item["host"]) for item in found):
            raise BlockedAddress(host)
        return found
