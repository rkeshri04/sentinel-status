"""Works out who is serving each platform, from response headers, IP ownership and DNS."""

import asyncio
import ipaddress
import re
from typing import Any, Callable, Dict, List, Optional

import dns.asyncresolver
import dns.exception
import dns.resolver
import dns.reversename

from .config import NETWORK_OWNERS
from .netguard import is_public

RESOLVERS = {"Cloudflare": "1.1.1.1", "Google": "8.8.8.8", "Quad9": "9.9.9.9"}


def _resolver(*servers: str) -> dns.asyncresolver.Resolver:
    r = dns.asyncresolver.Resolver(configure=False)
    r.nameservers = list(servers)
    r.timeout, r.lifetime = 2.0, 4.0
    return r


def read_edge(headers) -> Dict[str, Optional[str]]:
    """Name the CDN and the airport code of the location that answered."""
    if ray := headers.get("cf-ray"):
        return {"cdn": "Cloudflare", "pop": ray.rsplit("-", 1)[-1].upper() if "-" in ray else None}
    if vid := headers.get("x-vercel-id"):
        m = re.match(r"([a-z]{3})\d", vid)
        return {"cdn": "Vercel", "pop": m[1].upper() if m else None}
    if pop := headers.get("x-amz-cf-pop"):
        return {"cdn": "CloudFront", "pop": pop[:3].upper()}
    if "cache-" in (served := headers.get("x-served-by", "")):
        return {"cdn": "Fastly", "pop": served.split(",")[-1].strip().rsplit("-", 1)[-1].upper()}
    server = headers.get("server", "")
    if server in ("gws", "sffe", "ESF") or "Google" in server or "scaffolding" in server or "google" in headers.get("via", ""):
        return {"cdn": "Google", "pop": None}
    return {"cdn": None, "pop": None}


def owner(org: Optional[str]) -> Optional[str]:
    """Map an ASN name such as CLOUDFLARENET to a provider name."""
    for needle, name in NETWORK_OWNERS.items():
        if org and needle in org.upper():
            return name
    return org


class AsnLookup:
    """IP to network owner, using Team Cymru's DNS service."""

    def __init__(self) -> None:
        self.cache: Dict[str, Optional[Dict[str, Any]]] = {}
        self._dns = _resolver("1.1.1.1", "8.8.8.8")

    async def _txt(self, name: str) -> str:
        answer = await self._dns.resolve(name, "TXT")
        return b"".join(answer[0].strings).decode()

    async def get(self, ip: str) -> Optional[Dict[str, Any]]:
        if ip not in self.cache:
            try:
                address = ipaddress.ip_address(ip)
                rev = str(dns.reversename.from_address(ip)).split(".in-addr" if address.version == 4 else ".ip6.arpa")[0]
                zone = "origin" if address.version == 4 else "origin6"
                asn, prefix = [x.strip() for x in (await self._txt(f"{rev}.{zone}.asn.cymru.com")).split("|")[:2]]
                asn = asn.split()[0]
                org = (await self._txt(f"AS{asn}.asn.cymru.com")).split("|")[-1].strip()
                org = re.sub(r",\s*[A-Z]{2}$", "", org).split(" - ")[0]
                if len(self.cache) > 5000:
                    self.cache.clear()
                self.cache[ip] = {"asn": int(asn), "org": org, "prefix": prefix, "owner": owner(org)}
            except (dns.exception.DNSException, ValueError, OSError):
                return None  # not cached, so it is retried
        return self.cache[ip]


class DnsWatcher:
    """Asks several resolvers and the authoritative server, then compares the answers."""

    def __init__(self, asn: AsnLookup, signal: Callable[..., None]):
        self.asn, self.signal = asn, signal
        self.state: Dict[str, Dict[str, Any]] = {}
        self._suspect: Dict[str, tuple] = {}
        self._public = {name: _resolver(ip) for name, ip in RESOLVERS.items()}

    async def _ask(self, resolver, host: str):
        try:
            answer = await resolver.resolve(host, "A", raise_on_no_answer=False)
            return sorted(r.address for r in answer.rrset) if answer.rrset else []
        except dns.resolver.NXDOMAIN:
            return "NXDOMAIN"
        except dns.exception.Timeout:
            return "TIMEOUT"
        except (dns.exception.DNSException, OSError):
            return "FAILED"

    async def _authoritative(self, host: str):
        public = self._public["Google"]
        try:
            zone = await dns.asyncresolver.zone_for_name(host, resolver=public)
            servers = [str(r.target) for r in await public.resolve(zone, "NS")][:2]
            ips = [(await public.resolve(s, "A"))[0].address for s in servers]
        except (dns.exception.DNSException, OSError):
            return "FAILED"
        return await self._ask(_resolver(*ips), host)

    async def check(self, host: str) -> Dict[str, Any]:
        names = [*self._public, "Authoritative"]
        found = await asyncio.gather(*(self._ask(r, host) for r in self._public.values()), self._authoritative(host))
        answers = dict(zip(names, found))
        networks: Dict[str, set] = {}
        for name, ips in answers.items():
            if isinstance(ips, list) and ips:
                infos = [await self.asn.get(ip) for ip in ips[:4]]
                networks[name] = {i["asn"] for i in infos if i}
        return {"answers": answers, **judge_dns(answers, networks)}

    async def run(self, hosts: List[str]) -> None:
        gate = asyncio.Semaphore(4)

        async def one(host):
            async with gate:
                return host, await self.check(host)

        results = dict(await asyncio.gather(*(one(h) for h in hosts)))
        # A resolver failing for most hosts is that resolver's outage, not a problem with the hosts.
        broken = {n for n in [*RESOLVERS, "Authoritative"]
                  if sum(isinstance(r["answers"][n], str) for r in results.values()) > len(results) / 2}
        if len(broken) < len(RESOLVERS):
            for name in broken & set(RESOLVERS):
                self.signal("RESOLVER_OUTAGE", None, f"{name}'s public DNS is failing for most hosts", key=f"resolver:{name}")
        for host, result in results.items():
            self.state[host] = result
            finding = (result["status"], result.get("resolver"))
            if result["status"] != "CONSISTENT" and result.get("resolver") not in broken and (
                    result["status"] == "POISONED" or self._suspect.get(host) == finding):
                text = {"POISONED": f"{result['resolver']} DNS returns a private address for {host}",
                        "DIVERGENT": f"{result['resolver']} DNS sends {host} to a different network than the others",
                        "RESOLVER_FAILURE": f"{result['resolver']} DNS can't resolve {host} but others can"}[result["status"]]
                self.signal(f"DNS_{result['status']}", host, text, key=f"dns:{host}:{finding}")
            self._suspect[host] = finding


def judge_dns(answers: Dict[str, Any], networks: Dict[str, set]) -> Dict[str, Any]:
    """CDNs legitimately return different IPs per resolver, so compare networks, not addresses."""
    for name, ips in answers.items():
        if isinstance(ips, list) and any(not is_public(ip) for ip in ips):
            return {"status": "POISONED", "resolver": name}
    working = [n for n, a in answers.items() if isinstance(a, list)]
    failing = [n for n, a in answers.items() if isinstance(a, str)]
    if len(failing) == 1 and len(working) >= 2:
        return {"status": "RESOLVER_FAILURE", "resolver": failing[0]}
    if len(networks) >= 3 and all(networks.values()):
        for name, nets in networks.items():
            others = [v for k, v in networks.items() if k != name]
            if not nets & set().union(*others) and set.intersection(*others):
                return {"status": "DIVERGENT", "resolver": name}
    return {"status": "CONSISTENT" if working else "UNKNOWN"}
