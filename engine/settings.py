"""Reads sentinel.toml: which platforms to watch, how often, and when to alert."""

import os
import re
import tomllib
from dataclasses import dataclass, field
from datetime import time
from pathlib import Path
from typing import Any, Dict, List, Mapping
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo

from .alerts import NEVER, AlertRules
from .config import DEEP_CHECKS, DEFAULT_PLATFORMS

LEVELS = {"slow": "DEGRADED", "faulty": "SOFT_OUTAGE", "down": "DOWN", "never": NEVER}
KINDS = {str: (str, "text in quotes"), int: (int, "a whole number"), float: ((int, float), "a number"), list: (list, "a list"), dict: (dict, "a table")}
MIN_INTERVAL = 30  # these are other people's APIs, so stay polite
MIN_DEEP_INTERVAL = 60


class SettingsError(ValueError):
    """The config file has a mistake. The message says where."""


@dataclass(frozen=True)
class Settings:
    platforms: List[dict] = field(default_factory=lambda: list(DEFAULT_PLATFORMS))
    interval: float = MIN_INTERVAL
    timeout: float = 5.0
    alert_rules: AlertRules = field(default_factory=AlertRules)
    deep_checks: List[dict] = field(default_factory=lambda: list(DEEP_CHECKS))
    deep_interval: float = 300


def _check_keys(table: Dict[str, Any], known: Dict[str, type], where: str) -> None:
    for key, value in table.items():
        if key not in known:
            raise SettingsError(f"{where}: unknown setting '{key}'. Known settings: {', '.join(known)}")
        kind, label = KINDS[known[key]]
        if not isinstance(value, kind) or isinstance(value, bool):
            raise SettingsError(f"{where}: '{key}' must be {label}")
        if key in ("watch", "depends_on") and not all(isinstance(v, str) for v in value):
            raise SettingsError(f"{where}: '{key}' must be a list of names")


def _level(value: str, where: str) -> str:
    if value not in LEVELS:
        raise SettingsError(f"{where}: '{value}' must be one of {', '.join(LEVELS)}")
    return LEVELS[value]


def _check_url(url: str, where: str) -> None:
    try:
        parts = urlsplit(url)
        valid = parts.scheme in ("http", "https") and parts.hostname and parts.port != 0
    except ValueError:
        valid = False
    if not valid:
        raise SettingsError(f"{where}: '{url}' isn't a full http:// or https:// address")
    if parts.username or parts.password:
        raise SettingsError(f"{where}: don't put a password in the address, because the status page shows it")


def _platforms(data: Dict[str, Any]) -> tuple[List[dict], Dict[str, str]]:
    built_in = {p["name"].lower(): p for p in DEFAULT_PLATFORMS}
    unknown = [name for name in data.get("watch", []) if name.lower() not in built_in]
    if unknown:
        raise SettingsError(f"watch: '{unknown[0]}' isn't built in. Choose from {', '.join(p['name'] for p in DEFAULT_PLATFORMS)}, "
                            "or add your own under [[platforms]]")
    wanted = {name.lower() for name in data.get("watch", built_in)}
    chosen = {key: p for key, p in built_in.items() if key in wanted}
    levels: Dict[str, str] = {}
    seen = set()
    for entry in data.get("platforms", []):
        if not isinstance(entry, dict) or not isinstance(entry.get("name"), str) or not entry["name"].strip():
            raise SettingsError("platforms: every [[platforms]] entry needs a name")
        name, key = entry["name"], entry["name"].lower()
        where = f"platforms, {name}"
        _check_keys(entry, {"name": str, "url": str, "group": str, "status_page": str, "components": str, "depends_on": list, "alert": str}, where)
        if key in seen:
            raise SettingsError(f"{where}: listed twice")
        seen.add(key)
        base = built_in.get(key) or {"name": name, "group": "My services", "url": None, "status_page": None, "components": None, "depends_on": []}
        merged = {**base, **{k: v for k, v in entry.items() if k not in ("name", "alert")}}
        if not merged["url"]:
            raise SettingsError(f"{where}: needs a url")
        _check_url(merged["url"], where)
        if merged["status_page"]:
            _check_url(merged["status_page"], where)
            merged["status_page"] = merged["status_page"].rstrip("/")
        try:
            re.compile(merged["components"] or "")
        except re.error as exc:
            raise SettingsError(f"{where}: 'components' isn't a valid pattern: {exc}") from None
        if "alert" in entry:
            levels[merged["name"]] = _level(entry["alert"], where)
        chosen[key] = merged
    if not chosen:
        raise SettingsError("nothing to watch. Add a name to 'watch' or a [[platforms]] entry")
    return list(chosen.values()), levels


def _deep_checks(entries: List[Any], platforms: List[dict]) -> List[dict]:
    watched = {p["name"].lower(): p["name"] for p in platforms}
    checks = {c["platform"]: c for c in DEEP_CHECKS if c["platform"].lower() in watched}
    seen = set()
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get("platform"), str):
            raise SettingsError("deep_checks: every [[deep_checks]] entry needs a platform")
        where = f"deep_checks, {entry['platform']}"
        _check_keys(entry, {"platform": str, "key_env": str, "method": str, "url": str, "headers": dict, "json": dict, "expect": str}, where)
        name = watched.get(entry["platform"].lower())
        if not name:
            raise SettingsError(f"{where}: this platform isn't being watched")
        if name in seen:
            raise SettingsError(f"{where}: listed twice")
        seen.add(name)
        check = {**checks.get(name, {}), **entry, "platform": name}
        if not check.get("url"):
            raise SettingsError(f"{where}: needs a url")
        _check_url(check["url"], where)
        headers = check.get("headers", {})
        if not all(isinstance(value, str) for value in headers.values()):
            raise SettingsError(f"{where}: every header must be text in quotes")
        if check.get("key_env") and not check["url"].startswith("https://"):
            raise SettingsError(f"{where}: a key may only be sent to an https:// address")
        if any("{key}" in value for value in headers.values()) and not check.get("key_env"):
            raise SettingsError(f"{where}: a header uses {{key}}, so 'key_env' must name the variable that holds it")
        checks[name] = check
    return list(checks.values())


def _alert_rules(table: Dict[str, Any], levels: Dict[str, str]) -> AlertRules:
    _check_keys(table, {"min_status": str, "after_checks": int, "quiet_hours": str, "timezone": str}, "alerts")
    rules: Dict[str, Any] = {"platforms": levels}
    if "min_status" in table:
        rules["min_status"] = _level(table["min_status"], "alerts")
    if "after_checks" in table:
        if table["after_checks"] < 1:
            raise SettingsError("alerts: 'after_checks' must be at least 1")
        rules["after_checks"] = table["after_checks"]
    if "quiet_hours" in table:
        try:
            start, end = (time.fromisoformat(part.strip()) for part in table["quiet_hours"].split("-"))
        except ValueError:
            raise SettingsError("alerts: 'quiet_hours' must look like \"22:00-07:00\"") from None
        rules["quiet_hours"] = start, end
    if "timezone" in table:
        try:
            rules["timezone"] = ZoneInfo(table["timezone"])
        except (KeyError, ValueError, OSError):  # ZoneInfoNotFoundError is a KeyError
            raise SettingsError(f"alerts: unknown timezone '{table['timezone']}'. Use a name like \"Europe/London\"") from None
    return AlertRules(**rules)


def parse(data: Dict[str, Any]) -> Settings:
    _check_keys(data, {"watch": list, "interval": float, "timeout": float, "deep_interval": float, "alerts": dict, "platforms": list, "deep_checks": list}, "top level")
    platforms, levels = _platforms(data)
    interval, timeout = data.get("interval", Settings.interval), data.get("timeout", Settings.timeout)
    if interval < MIN_INTERVAL:
        raise SettingsError(f"interval: must be at least {MIN_INTERVAL} seconds, to stay polite to the services being checked")
    if not 1 <= timeout <= 20:
        raise SettingsError("timeout: must be between 1 and 20 seconds")
    deep_interval = data.get("deep_interval", Settings.deep_interval)
    if deep_interval < MIN_DEEP_INTERVAL:
        raise SettingsError(f"deep_interval: must be at least {MIN_DEEP_INTERVAL} seconds, because these checks use your own quota")
    return Settings(platforms, interval, timeout, _alert_rules(data.get("alerts", {}), levels),
                    _deep_checks(data.get("deep_checks", []), platforms), deep_interval)


def load(path: Path, required: bool = False) -> Settings:
    """Read the config file. Without one, every built-in platform is watched."""
    if not path.is_file():
        if required or path.exists():
            raise SettingsError(f"{path} isn't a file")
        return Settings()
    try:
        return parse(tomllib.loads(path.read_text(encoding="utf-8")))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError, SettingsError) as exc:
        raise SettingsError(f"{path}: {exc}") from None


def probe_enabled(env: Mapping[str, str]) -> bool:
    """Whether visitors may use /probe. Unclear values turn it off, so a typo can't leave it open."""
    return env.get("SENTINEL_DISABLE_PROBE", "").strip().lower() in ("", "0", "false", "no", "off")


def load_default() -> Settings:
    """Read the file named by SENTINEL_CONFIG, or sentinel.toml in the project folder."""
    configured = os.getenv("SENTINEL_CONFIG")
    return load(Path(configured), required=True) if configured else load(Path(__file__).resolve().parents[1] / "sentinel.toml")
