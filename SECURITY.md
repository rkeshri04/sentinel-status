# Security policy

## Reporting a vulnerability

Please don't open a public issue. On this repository's **Security** tab, choose **Report a vulnerability** to send a private report.

Include what an attacker could do, the steps to reproduce it, and the version or commit you tested.

## Supported versions

Fixes go to the latest version on the `main` branch.

## What to look for

Reports about these areas are especially useful:

- Getting `POST /probe` to reach a private or reserved address
- Script injection on the status page or the API reference
- Crashing or stalling the monitor with a crafted response

## Known limits

Sentinel has no login, and `/probe` has no rate limit. Both are documented, so please don't report them. Before you expose Sentinel to the internet, set `SENTINEL_DISABLE_PROBE=1` or put it behind a reverse proxy with rate limiting.
