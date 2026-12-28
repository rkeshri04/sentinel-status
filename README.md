<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/logo-dark.svg">
    <img src="docs/images/logo-light.svg" width="96" alt="Sentinel logo">
  </picture>
</p>

<h1 align="center">Sentinel</h1>

<p align="center">Know when the services you build on are failing, even when their status page says they aren't.</p>

<p align="center">
  <a href="../../actions/workflows/tests.yml"><img src="../../actions/workflows/tests.yml/badge.svg" alt="Tests"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT license"></a>
  <img src="https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white" alt="Python 3.11 or newer">
  <img src="https://img.shields.io/badge/FastAPI-009688?logo=fastapi&logoColor=white" alt="Built with FastAPI">
  <img src="https://img.shields.io/badge/storage-SQLite-003B57?logo=sqlite&logoColor=white" alt="Stores data in SQLite">
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#features">Features</a> ·
  <a href="#api">API</a> ·
  <a href="#configuration">Configuration</a> ·
  <a href="#contributing">Contributing</a>
</p>

![Sentinel status page listing monitored platforms with their response times](docs/images/status.png)

Sentinel checks the live API and sign-in endpoints of 31 services, including GitHub, OpenAI, AWS, Stripe, npm and PyPI. It tells you what is down, what is slowing down, and what may fail next. It's self-hosted and works without API keys.

## Quick start

You need Python 3.11 or newer.

```sh
# from the project folder
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
uvicorn api.v1.main:app --port 8000
```

Open <http://localhost:8000>. The first results appear within a few seconds.

### With Docker

```sh
docker compose up --build --detach
```

History is kept in a Docker volume. The page is only reachable from the same machine until you change `ports` in [`compose.yaml`](compose.yaml).

## Features

- **Checks what matters.** Probes real API gateways instead of cached homepages, every 30 seconds.
- **Catches "200 OK, but broken".** Flags bot walls, shrunken pages, missing JSON fields and unusual status codes.
- **Makes real requests.** With your own key, checks that OpenAI, Anthropic, Stripe, GitHub or your own API does its job, not only that it answers.
- **Notices slow creep.** Combines spike detection, drift detection and hour-of-day baselines.
- **Compares with the vendor.** Reads official status pages by component and records who noticed first.
- **Keeps history.** Stores uptime and response times for over a year, and treats an unstable service as one incident.
- **Says whose problem it is.** Weighs the evidence to tell a failing service from trouble on your own network, and shows how sure it is.
- **Alerts you.** Sends problems and recoveries to Slack or any webhook, with one message for a shared outage.
- **Predicts the blast radius.** Works out which services share a CDN or cloud, and lists who is at risk when one fails.
- **Warns early.** Watches CDN locations, DNS resolvers, certificates and live BGP routes.
- **Confirms from outside.** Rechecks failures from six continents with [Globalping](https://globalping.io).
- **Checks any site.** Run a one-off check from the page or the API. Private network addresses are blocked.

## API

The full reference is at `/docs` on your server, where you can send every request from the page.

![Sentinel API reference with a request example and its response](docs/images/api.png)

| Endpoint | Returns |
|---|---|
| `GET /status` | Latest check of every platform |
| `GET /status/{platform_name}` | Latest check of one platform |
| `GET /incidents` | Recent problems and how early they were found |
| `GET /history` | Uptime and average response time per day |
| `GET /history/{platform_name}` | Every check of one platform, for up to 7 days |
| `GET /signals` | Early warnings: routing, DNS, certificate and CDN changes |
| `GET /graph` | Who depends on whom, and who is at risk |
| `GET /internet` | Country-wide outages and the live routing feed |
| `POST /probe` | A one-off check of any public URL |
| `GET /health` | Whether the server is running |

```sh
curl http://localhost:8000/status/GitHub
```

## Configuration

Sentinel watches every built-in platform by default. To choose your own, copy the example file and edit it:

```sh
cp sentinel.example.toml sentinel.toml
python -m engine --check-config
```

In [`sentinel.toml`](sentinel.example.toml) you can pick platforms, add your own services, and decide when to be alerted. Restart Sentinel to apply a change. Secrets go in environment variables instead:

| Environment variable | Purpose | Default |
|---|---|---|
| `SENTINEL_CONFIG` | Path of the config file | `sentinel.toml` |
| `SENTINEL_DB` | Where history is stored | `data/sentinel.db` |
| `SENTINEL_SLACK_WEBHOOK_URL` | Sends alerts to a Slack [incoming webhook](https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks/) | none |
| `SENTINEL_WEBHOOK_URL` | Sends each alert as JSON to any address | none |
| `SENTINEL_OPENAI_KEY`, `SENTINEL_ANTHROPIC_KEY`, `SENTINEL_STRIPE_TEST_KEY`, `SENTINEL_GITHUB_TOKEN` | Turn on [deeper checks](#deeper-checks) | none |
| `SENTINEL_DISABLE_PROBE` | Set to `1` to turn off `POST /probe` and hide its form | off |
| `GLOBALPING_TOKEN` | Raises the limit on worldwide checks | none |
| `CLOUDFLARE_RADAR_TOKEN` | Adds outages reported by Cloudflare Radar | none |

### Alerts

Set one or both addresses above, then send yourself a test:

```sh
python -m engine --test-alert
```

You get an alert when a service is faulty or down for two checks in a row, when it gets worse, and when it recovers. The `[alerts]` section of `sentinel.toml` changes the threshold, sets quiet hours, and lets each platform have its own rule.
Webhooks receive `event` (`problem`, `worse`, `recovered`, `interrupted` or `test`), a readable `message`, and the `incident` as returned by `GET /incidents`.

### Deeper checks

Most built-in checks have no key, so they prove that a service answers, not that it works. Set a key and Sentinel also makes a real request every 5 minutes:

| Key | Request |
|---|---|
| `SENTINEL_OPENAI_KEY` | A reply of up to 16 tokens |
| `SENTINEL_ANTHROPIC_KEY` | A reply of one token |
| `SENTINEL_STRIPE_TEST_KEY` | Reads the test balance. Live keys are refused |
| `SENTINEL_GITHUB_TOKEN` | Reads the token's own user. It needs no permissions |

The two AI checks are billed to your account, at well under a cent a day with the default models. Create separate keys with as few permissions and as low a spending limit as the service allows. To check your own API or use another model, add a `[[deep_checks]]` entry to `sentinel.toml`.

> [!IMPORTANT]
> Sentinel has no login, and `/probe` has no rate limit. Set `SENTINEL_DISABLE_PROBE=1` or put it behind a reverse proxy with rate limiting before you expose it to the internet.

## How it works

```mermaid
flowchart LR
  P[Probes] --> D[Detectors]
  W[DNS, TLS, BGP and<br>status page watchers] --> D
  D --> I[Incidents and<br>blast radius]
  I --> A[API]
  A --> S[Status page]
```

It's one Python process with a SQLite file. The web pages have no build step.

Time-of-day baselines start after about three days of data. Until then, Sentinel compares against recent checks.

## Contributing

Bug reports and pull requests are welcome. Run the tests before you send a change:

```sh
pip install pytest
python -m pytest
```

Found a security problem? See [SECURITY.md](SECURITY.md) instead of opening an issue.

## Thanks

Sentinel relies on free public data from [RIPE RIS](https://ris-live.ripe.net), [IODA](https://ioda.inetintel.cc.gatech.edu), [Team Cymru](https://www.team-cymru.com/ip-asn-mapping) and [Globalping](https://globalping.io). It isn't affiliated with any of the services it monitors.

## License

[MIT](LICENSE)
