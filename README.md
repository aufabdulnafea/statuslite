<div align="center">

<img src="docs/logo.svg" width="72" height="72" alt="">

# Upbeat

**Uptime monitoring, heartbeats and status pages in one small Go binary.**

HTTP, TCP and cron-job heartbeats · public and private dashboards · alerts to ntfy, Telegram, Discord, Slack, Gotify, Pushover or any webhook

[![CI](https://github.com/aufabdulnafea/upbeat/actions/workflows/ci.yml/badge.svg)](https://github.com/aufabdulnafea/upbeat/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Go](https://img.shields.io/github/go-mod/go-version/aufabdulnafea/upbeat)](go.mod)
[![Image](https://img.shields.io/badge/ghcr.io-upbeat-blue?logo=docker&logoColor=white)](https://github.com/aufabdulnafea/upbeat/pkgs/container/upbeat)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/dashboard-dark.png">
  <img src="docs/screenshots/dashboard.png" alt="Upbeat dashboard with infrastructure and job monitors, one of them down" width="900">
</picture>

</div>

## Why Upbeat?

- **Tiny and boring to run.** One static binary in a small distroless image. No database server (history goes into an embedded SQLite file), no Node at runtime, no CDN.
- **Set up in the browser.** The first account you create is the admin. Monitors, dashboards, alert channels and users are all managed in the web UI. No YAML needed.
- **Watches what cron can't.** HTTP, TCP, DNS, ping, TLS, UDP, SSH, WebSocket, Redis, PostgreSQL, MySQL, Docker and multi-step API checks, plus *push monitors* that go down when a backup or cron job stops reporting in.
- **Status pages included.** Make as many dashboards as you like. Each is public or private and shows all monitors or only some groups. Only admins see monitor targets and error details.
- **Secure by default.** Strict CSP with no inline scripts, bcrypt passwords, signed sessions, login rate limiting, CSRF protection, and a non-root, read-only container.
- **Drop-in for Gatus push scripts.** The push API uses the same URLs, so existing `curl` hooks keep working.

## Features

| | |
|---|---|
| **Checks** | **HTTP(S)**: method, headers, body, expected status (a code or a class like `2xx`), max response time, body must / must not contain, certificate expiry, proxy (http/socks5), mutual TLS, OAuth 2 client credentials, no-redirects, skip-verify. **Rules** like `json:data.items[0].status == ok`, `header:Content-Type contains json`, `response_time < 800ms` or `body matches ^OK`. **Multi-step**: a chain of requests that passes values on (log in, then call with the token). **TCP**, **DNS** (A/AAAA/CNAME/MX/NS/TXT, own resolver), **ping** (ICMP, no root needed), **TLS** (with STARTTLS for SMTP/IMAP/POP3/FTP), **UDP**, **SSH** banner, **WebSocket**, **Redis** `PING`, **PostgreSQL** and **MySQL** handshakes (no drivers), **Docker** container running/healthy, **group** monitors (up while N of a group are up), **push** heartbeats with `/start` and exit codes. Domain registration expiry (RDAP). IPv4/IPv6 choice. Upside-down mode. Faster retries while failing. Jittered start and a concurrency limit. |
| **Degraded** | Slow responses, expiring certificates or domains and failed `response_time`/`cert_days` rules can make a monitor *degraded* (amber) instead of down, with optional alerts. |
| **Alerts** | Email · ntfy · Telegram · Discord · Slack / Mattermost · Microsoft Teams · Google Chat · Matrix · PagerDuty · Opsgenie · Zulip · Rocket.Chat · Pushbullet · Home Assistant · Signal · Twilio SMS · Apprise (100+ more) · webhook with your own body template. Alert after *N* failures, recovered after *M* successes, reminders, per-monitor note (runbook link), optional "no recovered alert". Default channels for new monitors. Failed alerts are retried. Pausing, deleting or muting a down monitor closes its alert. |
| **Dashboards** | Public or private, by group and/or tag, logo, homepage link, custom domain, custom CSS and footer, embeddable (`?embed`), English/German/French/Spanish, live updates (server-sent events) with polling as fallback, 60-check or 90-day bars, recent incidents, email subscriptions, monthly SLA report (uptime, downtime, MTTR, MTBF; HTML and CSV). Each monitor has its own page (`/m/<group>_<name>`) with response-time charts (24 h to 90 days), uptime for 24 h to a year, p95, status changes and certificate/domain expiry. |
| **Incidents** | Incidents with a timeline (investigating → identified → monitoring → resolved), maintenance (one-off, or daily/weekly in any time zone) and announcement banners, under **Manage → Incidents** or the API. Shown on the affected dashboards, in an Atom feed and emailed to subscribers. Monitors send no alerts during maintenance. |
| **API** | REST API for monitors, alert channels, dashboards and notices (`/api/v1/monitors` …) with read, write or probe tokens. Status badges (status, uptime 1/7/30/90 days, response time, certificate). JSON status, Prometheus `/metrics`, config export/import. Admin changes are logged and searchable. |
| **Config as code** | `manage: true` makes the monitors, dashboards and channels in `config.yaml` the source of truth, reloaded on `SIGHUP`. |
| **Remote probes** | Run `upbeat -probe https://status.example.com` elsewhere to check monitors from other regions. A monitor is down when *N* regions fail. |
| **Users** | Admins manage everything; viewers see private dashboards. Single sign-on with any OpenID Connect provider (Google, Microsoft, Keycloak, Authentik…), with an admin group. Two-factor login with recovery codes. "Log out everywhere else". |
| **Email** | Any SMTP server, for password resets, security notices, alerts and status-page subscribers (double opt-in, one-click unsubscribe). |
| **UI** | Light and dark mode, mobile layout, keyboard friendly. Forms open in dialogs. Tags with filters, duplicate, bulk pause/resume/delete. |
| **Storage** | Configuration and alert state in one JSON file, written atomically. Every result in an embedded SQLite file (`history.db`): single results for 14 days, hourly totals for 400 days. |

## Screenshots

<table>
  <tr>
    <td width="50%"><img src="docs/screenshots/public.png" alt="Public status page: all systems operational"><br><sub><b>Public status page.</b> What visitors see, without error details.</sub></td>
    <td width="50%"><img src="docs/screenshots/edit-monitor.png" alt="Edit monitor dialog"><br><sub><b>Add or edit in a dialog.</b> A URL is all a new monitor needs.</sub></td>
  </tr>
  <tr>
    <td><img src="docs/screenshots/push-monitor.png" alt="Push monitor with a ready-to-copy curl command"><br><sub><b>Push monitors for cron jobs.</b> Copy the curl line into your job.</sub></td>
    <td><img src="docs/screenshots/notifications.png" alt="Notification channels list"><br><sub><b>Alert channels.</b> See which channels delivered or failed, and "Send test" in one click.</sub></td>
  </tr>
  <tr>
    <td><img src="docs/screenshots/index.png" alt="Dashboard overview"><br><sub><b>All dashboards at a glance.</b></sub></td>
    <td align="center"><img src="docs/screenshots/mobile.png" alt="Mobile dark mode" width="220"><br><sub><b>Mobile, dark mode.</b></sub></td>
  </tr>
</table>

## Quick start

You need a server with Docker, a domain whose DNS points at it, and ports 80 and 443 open. [Caddy](https://caddyserver.com) is included and gets the TLS certificate.

```sh
git clone https://github.com/aufabdulnafea/upbeat.git && cd upbeat
cp .env.example .env          # set DOMAIN; everything else is optional
docker compose up -d --build  # or set IMAGE=ghcr.io/aufabdulnafea/upbeat:latest and `docker compose pull`
```

Upbeat starts empty: no monitors, dashboards or alert channels. Open `https://DOMAIN` and create your account: the first one becomes the **admin**. Then click **Add monitor**.

<details>
<summary><b>Without Caddy</b> (behind your own proxy, or for a quick try)</summary>

```sh
docker run -d --name upbeat -p 8080:8080 \
  -v "$PWD/config:/config:ro" -v upbeat-data:/data \
  ghcr.io/aufabdulnafea/upbeat:latest
```

If no proxy is in front, set `trust_proxy: false` in `config/config.yaml`. Otherwise clients could fake their IP address to get around the login rate limit.
</details>

<details>
<summary><b>From source</b></summary>

```sh
go run . -config /dev/null   # Go 1.26+; defaults: :8080, ./state.json
```
</details>

## Monitoring cron jobs (push)

Create a monitor of type **Cron job (push)** and set how often the job runs, e.g. `25h` for a daily job. Then make the job report in:

```sh
curl -fsS -X POST -H "Authorization: Bearer $TOKEN" \
  "https://status.example.com/api/v1/endpoints/jobs_nightly-backup/external?success=true&duration=12s"
```

On failure, send `success=false&error=what-went-wrong`, or just the command's `exit_code=$?` (non-zero fails). Call `…/start` instead of `…/external` when the job begins: Upbeat then measures the run time itself, and with **Longest run** set it goes down when a run never finishes. `GET` works too, for tools that can't send POST. If no report arrives within the heartbeat, the monitor goes down. [`cron-push.sh`](cron-push.sh) wraps any command and does this for you. Give it the monitor's `<group>_<name>` key, and set that monitor's push token to `CRON_PUSH_TOKEN` from `.env`:

```cron
0 3 * * *  /opt/upbeat/cron-push.sh jobs_nightly-backup /usr/local/bin/backup.sh
```

## Configuration

`config/config.yaml` holds only server settings. Everything else lives in the web UI.

| Key | Default | |
|---|---|---|
| `listen` | `:8080` | Address to listen on. |
| `data_file` | `state.json` | Where all data is kept (`/data/state.json` in Docker). |
| `trust_proxy` | `false` | Read the client IP and scheme from `X-Forwarded-*`. Turn it on **only** behind a reverse proxy. |
| `session_secret` | generated | At least 32 characters. When empty, one is generated and stored in the data file. |
| `history_file` | `history.db` next to `data_file` | SQLite file for long history. |
| `history_days` | `14` | Days every single result is kept. Hourly totals are kept 400 days. |
| `concurrency` | `32` | Most checks running at the same time. |
| `docker_socket` | `/var/run/docker.sock` | For Docker container monitors. Mount it read-only into the container (see `compose.yaml`). |
| `manage` | `false` | Config as code: see below. |
| `notifiers` | | Alert channels, like `{name: ops, type: slack, url: …}`. `id` defaults to `name`; monitors pick them with `alert: {channels: [ops]}`. |
| `oidc` | | Single sign-on: `name`, `issuer`, `client_id`, `client_secret`, optional `allowed_domains`, `admin_group`, `groups_claim`, `no_register`, `redirect_url` (default `<site>/login/oidc/callback`). Needs the site address set under **Settings**. |

On the **first start only**, `telegram`, `users`, `dashboards`, `endpoints` and `external_endpoints` in the config are imported as seed data. The shipped [config](config/config.yaml) has examples of each, commented out, so a fresh install starts empty. `${VAR}` is replaced from the environment.

Users seeded this way are admins. Put each one's bcrypt hash in `password_hash`: `upbeat -hash-password` reads a password from stdin and prints the hash.

Command-line flags: `-config <path>` (default `config.yaml`), `-hash-password`, `-healthcheck <url>`, which exits 0 when the URL returns HTTP 200 (used by the container healthcheck), and `-probe <url>` (below).

**Config as code.** With `manage: true`, `endpoints`, `external_endpoints`, `dashboards` and `notifiers` in the config are applied on every start and on `SIGHUP` (`docker compose kill -s HUP app`). Monitors keep their history and alert state when their name stays the same. The UI and API can still pause monitors and post incidents, but not change what the file owns.

**Remote probes.** Make a token with **Probe** access and a region (like `eu-west`) under **Manage → API & backup**, then run the same binary or image anywhere:

```sh
UPBEAT_PROBE_TOKEN=upb_… upbeat -probe https://status.example.com
```

A monitor whose **Check from** lists `eu-west` (and `local` for the server itself) is checked there too, and is down when **Down when failing in** regions fail (default 1). A region that stops reporting counts as failing.

**REST API.** With a write token, `GET`/`POST /api/v1/monitors`, `GET`/`PUT`/`DELETE /api/v1/monitors/<id or group_name>`, `POST …/pause` and `…/resume`, `GET …/results?since=<RFC 3339>` and `…/changes`; the same for `/api/v1/notifiers`, `/api/v1/dashboards/<address>` and `/api/v1/notices` (plus `POST /api/v1/notices/<id>/updates` with `{"Status":"identified","Text":"…"}`). Bodies use the same field names as the backup file. Read tokens see no secrets.

**Custom domains.** Set a dashboard's domain (like `status.example.com`) and point the name at the server: the dashboard then shows at its root. With Caddy, `on_demand_tls` and `ask http://app:8080/api/v1/domain-check` gets certificates only for domains a dashboard uses; see the comments in the [Caddyfile](Caddyfile).

**Ping** uses unprivileged ICMP sockets, so the container needs no extra capability, but the kernel must allow its group: Docker sets `net.ipv4.ping_group_range` to allow everyone by default, and `compose.yaml` sets it explicitly.

**Backups:** copy `/data/state.json` (configuration, users, alert state) and, for long history, `/data/history.db` (copy it while stopped, or with `sqlite3 history.db ".backup copy.db"`). **Manage → API & backup** also downloads the configuration (monitors, dashboards, alert channels with their secrets, incidents) as JSON and imports it. Scripts can do the same with an API token:

```sh
curl -fsS -H "Authorization: Bearer $UPBEAT_TOKEN" https://status.example.com/api/v1/config > upbeat-config.json
curl -fsS -X PUT -H "Authorization: Bearer $UPBEAT_TOKEN" --data-binary @upbeat-config.json https://status.example.com/api/v1/config
```

Durations in this file are in nanoseconds (`60000000000` = 1m), and an import replaces everything in it. For Prometheus, set `authorization: {credentials: <token>}` on a scrape job for `/metrics`.

## Security

- Passwords are hashed with bcrypt (cost 12). Sessions are HMAC-signed, `HttpOnly`, `SameSite=Lax`, and `Secure` over HTTPS. Changing your password logs out your other sessions. To log out everyone, change `session_secret`.
- Login and registration are limited to 5 attempts per IP every 15 minutes. Unknown usernames take as long to reject as known ones.
- Cross-origin form posts are rejected. The CSP allows only same-origin scripts, and nothing loads from a CDN. Images may load over https, for dashboard logos.
- API tokens are stored as SHA-256 hashes and shown once. Write tokens can read and replace the whole configuration, including channel secrets; read tokens see no secrets; probe tokens can only fetch their region's monitors and report results.
- Status-page subscribers confirm their address before they get anything, every email has a one-click unsubscribe link, and outage emails never include error text. Subscribing is rate limited per IP.
- Custom dashboard CSS is served as a separate same-origin style sheet, and footers allow only links, bold and italic, so the CSP stays strict. Only dashboards with embedding turned on may be shown in frames.
- The container runs as non-root on a read-only filesystem with all capabilities dropped.
- Admins can point monitors and webhooks at any address, including internal ones. Give admin rights only to people you trust with that, or turn on **Settings → Block private addresses**, which refuses loopback, LAN, link-local and CGNAT addresses after DNS resolution. Only admins see monitor targets and error text. Viewers and anonymous visitors see only up or down and timings.

Found a vulnerability? See [SECURITY.md](SECURITY.md).

## Development

```sh
go test -race ./...
docker build --target test .   # the full CI gate: TypeScript check, gofmt, vet, staticcheck, govulncheck, tests
```

The UI is a single [`ui.html`](ui.html) template with vendored [htmx](https://htmx.org) and the [Alpine.js](https://alpinejs.dev) CSP build. The page script is written in TypeScript ([`web/app.ts`](web/app.ts)) and the compiled [`static/app.js`](static/app.js) is committed, so `go build` never needs Node. After editing the script, run `npm install && npm run build`. See [CONTRIBUTING.md](CONTRIBUTING.md).

### CI/CD

[`.github/workflows/ci.yml`](.github/workflows/ci.yml) does everything with Docker:

1. **test**: builds the Dockerfile's `test` stage on every push and pull request. It type-checks the TypeScript, fails if the committed `static/app.js` is stale, then runs gofmt, vet, staticcheck, govulncheck and the race-enabled tests.
2. **image**: builds linux/amd64 and arm64 and pushes `ghcr.io/aufabdulnafea/upbeat:{sha-…, latest, x.y.z}` with an SBOM and provenance. Pull requests build but don't push.
3. **deploy** (optional): on `main`, when the repository variable `DEPLOY_HOST` is set, it SSHes in and runs `docker compose pull && up -d --wait` with the new image.

To enable deploys, put this folder (with your `.env`) in `/opt/upbeat` on the server and run `docker login ghcr.io` there, or make the package public. Then add the variable `DEPLOY_HOST` (plus `DEPLOY_USER` and `DEPLOY_DIR` if they differ from the defaults) and the secrets `DEPLOY_SSH_KEY` and `DEPLOY_KNOWN_HOSTS` (from `ssh-keyscan <host>`). Add required reviewers to the `production` environment to approve each deploy.

4. **release**: on a version tag, builds `upbeat` for Linux, macOS, Windows (amd64 and arm64) and FreeBSD, writes `SHA256SUMS` and signed build provenance, and publishes a [GitHub Release](https://github.com/aufabdulnafea/upbeat/releases) with notes grouped by pull request label ([`.github/release.yml`](.github/release.yml)).

To release, tag `main` and push the tag:

```sh
git tag -a v1.2.0 -m "v1.2.0" && git push origin v1.2.0
```

That publishes `ghcr.io/aufabdulnafea/upbeat:1.2.0` and the release. A tag with a suffix, like `v1.3.0-rc.1`, becomes a pre-release. `upbeat -version` prints the version.

### Upgrading from statuslite

The project, image, binary and Compose project were renamed from `statuslite` to `upbeat`. Docker names volumes after the Compose project, so move your data **before** the first deploy of the new name. Otherwise the app starts empty and the first visitor can create the admin account.

```sh
cd /opt/statuslite && docker compose down
for v in data caddy-data caddy-config; do
  docker volume create "upbeat_$v"
  docker run --rm -v "statuslite_$v:/from:ro" -v "upbeat_$v:/to" alpine cp -a /from/. /to/
done
sudo mv /opt/statuslite /opt/upbeat && cd /opt/upbeat
sed -i 's|/statuslite:|/upbeat:|' .env   # if .env pins IMAGE
docker login ghcr.io                     # the new ghcr.io/…/upbeat package starts private
docker compose up -d --wait
```

Pull the new `compose.yaml` into the folder first if you don't deploy with git. Check the site, then remove the old volumes with `docker volume rm statuslite_data statuslite_caddy-data statuslite_caddy-config`. If you set `DEPLOY_DIR`, update it.

## License

[MIT](LICENSE)
