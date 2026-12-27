"""Is it them or us? Weighs the evidence for where a problem is. No I/O, so it can be tested offline."""

from typing import Any, Dict, List, Optional, Tuple

PLATFORM, LOCAL, UNCLEAR = "PLATFORM", "LOCAL", "UNCLEAR"
MIN_REGIONS = 3   # fewer answers than this from around the world prove nothing
MIN_OTHERS = 3    # platforms needed before "everything else works" means something

Evidence = Tuple[int, str]  # above zero points to the platform, below zero to our own network


def _from_failure(result: Dict[str, Any]) -> Optional[Evidence]:
    """What the failure itself says."""
    reason = result["reason"]
    if reason.startswith("HTTP_"):
        return 2, f"It answered with a server error (HTTP {reason[5:]}), so the connection to it works"
    if reason == "DEEP_CHECK_FAILED":
        return 2, f"It answers, but a real request to it failed ({result['deep']['detail']})"
    if "Certificate" in reason:
        return 2, "Its certificate isn't valid"
    if "DNSError" in reason and result.get("dns") == "CONSISTENT":
        return -3, "Public DNS servers can find it, but ours can't"
    if reason == "BOT_CHALLENGE":
        return -1, "It shows a bot check, which is often aimed at a single visitor"
    if reason == "DNS_LAG":
        return -1, "The delay is in our DNS lookup"
    if reason == "BACKEND_TTFB_LAG":
        return 1, "Connecting is quick, but its server takes long to respond"
    if result["status"] == "SOFT_OUTAGE" or reason == "TOO_MANY_REDIRECTS":
        return 2, "It answers, but the response looks wrong"
    return None


def _from_vendor(vendor: Optional[Dict[str, Any]]) -> Optional[Evidence]:
    return {"PROBLEM": (3, "Its official status page reports this problem"),
            "PROBLEM_ELSEWHERE": (1, "Its official status page reports a problem with another component"),
            "OPERATIONAL": (0, "Its official status page reports no problem, but those pages often lag behind"),
            }.get((vendor or {}).get("state", ""))


def _from_regions(check: Optional[Dict[str, Any]], unreachable: bool) -> Optional[Evidence]:
    failed, healthy = len((check or {}).get("failed_regions", [])), len((check or {}).get("healthy_regions", []))
    total = failed + healthy
    if total < MIN_REGIONS:
        return None
    if failed:
        return (3 if failed > total / 2 else 1), f"It also failed from {failed} of {total} regions around the world"
    if unreachable:
        return -3, f"It can be reached from all {total} regions tested, but not from here"
    return 0, f"Its servers can be reached from all {total} regions tested"  # says nothing about the response we got


def _from_others(others: List[Dict[str, Any]], unreachable: bool, slow: bool) -> Optional[Evidence]:
    if len(others) < MIN_OTHERS or not (unreachable or slow):
        return None
    troubled = sum(r["status"] != "OK" for r in others)
    if not troubled:
        return 1, f"All {len(others)} other platforms are fine from here"
    if troubled >= 3 and troubled >= 0.3 * len(others):
        return -2, f"{troubled} of {len(others)} other platforms have problems from here too"
    return None


def diagnose(result: Dict[str, Any], others: List[Dict[str, Any]], correlations: List[Dict[str, Any]], offline: bool = False) -> Dict[str, Any]:
    """Return {side, confidence, evidence} for one result that isn't OK."""
    slow = result["status"] == "DEGRADED"
    unreachable = result["reason"] == "TIMEOUT" or (result["reason"].startswith("CONN_ERROR") and "Certificate" not in result["reason"])
    if offline:
        found = [(-5, "Most platforms failed at the same moment, so our own connection is the likely cause")]
    else:
        shared = next((c for c in correlations if result["name"] in c["affected"]), None)
        found = [_from_failure(result), _from_vendor(result.get("vendor")), _from_regions(result.get("global_verify"), unreachable),
                 (2, f"{len(shared['affected'])} platforms that rely on {shared['provider']} are failing together") if shared
                 else _from_others(others, unreachable, slow)]
    evidence = sorted((e for e in found if e), key=lambda e: -abs(e[0]))
    score = sum(weight for weight, _ in evidence)
    return {"side": PLATFORM if score > 0 else LOCAL if score < 0 else UNCLEAR,
            "confidence": "HIGH" if abs(score) >= 4 else "MEDIUM" if abs(score) >= 2 else "LOW",
            "evidence": [{"points_to": PLATFORM if weight > 0 else LOCAL if weight < 0 else None, "text": text} for weight, text in evidence]}
