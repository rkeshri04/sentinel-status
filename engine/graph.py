"""Dependency graph: who relies on whom, and who is likely to fail next."""

from typing import Any, Dict, List, Optional, Set

from .config import PROVIDER_PROBES

CDN_OWNER = {"CloudFront": "AWS"}


def build_edges(platforms: List[dict], results: Dict[str, dict]) -> List[Dict[str, str]]:
    """Declared dependencies plus the CDN and network seen serving each platform right now."""
    edges: Dict[tuple, str] = {}
    for p in platforms:
        name = p["name"]
        for upstream in p.get("depends_on", []):
            edges[upstream, name] = "declared"
        r = results.get(name, {})
        cdn = (r.get("edge") or {}).get("cdn")
        for upstream in (CDN_OWNER.get(cdn, cdn), (r.get("network") or {}).get("owner")):
            if upstream and upstream != name:
                edges[upstream, name] = "observed"
    return [{"from": a, "to": b, "source": s} for (a, b), s in sorted(edges.items())]


def dependents(edges: List[Dict[str, str]], provider: str) -> Set[str]:
    """Everything downstream of a provider, at any depth."""
    found: Set[str] = set()
    queue: List[Optional[str]] = [provider]
    while queue:
        node = queue.pop()
        for e in edges:
            if e["from"] == node and e["to"] not in found and e["to"] != provider:
                found.add(e["to"])
                queue.append(e["to"])
    return found


def assess(edges: List[Dict[str, str]], failing: Set[str]) -> Dict[str, List[Dict[str, Any]]]:
    """Group failures by shared provider, and list who may be hit next."""
    correlations, risks, seen = [], [], set()
    for provider in sorted({e["from"] for e in edges}):
        everyone = dependents(edges, provider)
        hit = sorted(everyone & failing)
        own_probe = PROVIDER_PROBES.get(provider)
        provider_down = own_probe in failing
        if len(hit) >= 2 and tuple(hit) not in seen:
            seen.add(tuple(hit))
            correlations.append({"provider": provider, "affected": hit})
        # Two failures under a huge provider can be coincidence; ask for a real share first.
        if provider_down or (len(hit) >= 2 and len(hit) >= 0.25 * len(everyone)):
            at_risk = sorted(everyone - failing)
            if at_risk:
                risks.append({"provider": provider, "because": "PROVIDER_FAILING" if provider_down else "SHARED_FAILURES",
                              "affected": hit, "at_risk": at_risk})
    return {"correlations": correlations, "risks": risks}
