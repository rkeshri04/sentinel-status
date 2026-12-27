"""Command line helper: `python -m engine --test-alert` sends a sample alert to every configured channel."""

import argparse
import asyncio
import sys

import aiohttp

from .alerts import Notifier
from .tls import ssl_context


async def send_test(notifier: Notifier) -> bool:
    alert = {"event": "test", "message": "This is a test alert from Sentinel. Alerts are working.", "incident": None}
    async with aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=ssl_context())) as session:
        return await notifier.send(session, [alert])


def main() -> None:
    parser = argparse.ArgumentParser(prog="python -m engine")
    parser.add_argument("--test-alert", action="store_true", required=True, help="send a sample alert to every configured channel")
    parser.parse_args()
    notifier = Notifier.from_env()
    if not notifier.channels:
        sys.exit("No alert channel is set up. Set SENTINEL_WEBHOOK_URL or SENTINEL_SLACK_WEBHOOK_URL first.")
    if not asyncio.run(send_test(notifier)):
        sys.exit("The test alert wasn't delivered everywhere.")
    print(f"Test alert delivered to {' and '.join(notifier.channels)}.")


if __name__ == "__main__":
    main()
