"""Command line helper: check the config file, or send a sample alert."""

import argparse
import asyncio
import os
import sys

import aiohttp

from .alerts import Notifier
from .deepchecks import DeepChecks
from .settings import load_default
from .tls import ssl_context


async def send_test(notifier: Notifier) -> bool:
    alert = {"event": "test", "message": "This is a test alert from Sentinel. Alerts are working.", "incident": None}
    async with aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=ssl_context())) as session:
        return await notifier.send(session, [alert])


def check_config() -> None:
    try:
        settings, notifier = load_default(), Notifier.from_env()
        deep = DeepChecks(settings.deep_checks, settings.deep_interval, os.environ)
    except ValueError as exc:
        sys.exit(str(exc))
    print(f"Watching {len(settings.platforms)} platforms every {settings.interval:g} seconds: {', '.join(p['name'] for p in settings.platforms)}.")
    print(f"Alerts go to: {', '.join(notifier.channels) or 'nowhere, because no address is set'}.")
    print(f"Deeper checks: {', '.join(deep.platforms) or 'none, because no key is set'}.")


def test_alert() -> None:
    notifier = Notifier.from_env()
    if not notifier.channels:
        sys.exit("No alert channel is set up. Set SENTINEL_WEBHOOK_URL or SENTINEL_SLACK_WEBHOOK_URL first.")
    if not asyncio.run(send_test(notifier)):
        sys.exit("The test alert wasn't delivered everywhere.")
    print(f"Test alert delivered to {' and '.join(notifier.channels)}.")


def main() -> None:
    parser = argparse.ArgumentParser(prog="python -m engine")
    actions = parser.add_mutually_exclusive_group(required=True)
    actions.add_argument("--check-config", action="store_const", dest="action", const=check_config, help="check sentinel.toml and show what it does")
    actions.add_argument("--test-alert", action="store_const", dest="action", const=test_alert, help="send a sample alert to every configured channel")
    parser.parse_args().action()


if __name__ == "__main__":
    main()
