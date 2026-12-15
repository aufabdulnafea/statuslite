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

- **Tiny and boring to run.** One static binary in a ~12 MB distroless image. No database server, no Node at runtime, no CDN. Uses about 20 MB of RAM.
- **Set up in the browser.** The first account you create is the admin. Monitors, dashboards, alert channels and users are all managed in the web UI. No YAML needed.
- **Watches what cron can't.** Besides HTTP and TCP checks, *push monitors* go down when a backup or cron job stops reporting in.
- **Status pages included.** Make as many dashboards as you like. Each is public or private and shows all monitors or only some groups. Only admins see monitor targets and error details.
- **Secure by default.** Strict CSP with no inline scripts, bcrypt passwords, signed sessions, login rate limiting, CSRF protection, and a non-root, read-only container.
- **Drop-in for Gatus push scripts.** The push API uses the same URLs, so existing `curl` hooks keep working.

## Features

| | |
|---|---|
| **Checks** | HTTP(S): method, headers, request body, expected status (a code or a class like `2xx`), max response time, body must / must not contain, TLS certificate expiry warning, optional no-redirects and skip-verify. TCP: port open. DNS: name resolves. Push: heartbeat with a token (POST or GET). |
| **Alerts** | Email · ntfy · Telegram · Discord · Slack / Mattermost · Gotify · Pushover · JSON webhook. Alert after *N* failures, recovered after *M* successes, optional reminders while down. Each monitor goes to every channel or to the ones it picks. Failed alerts are retried twice. Pausing, deleting or muting a down monitor closes its alert. Each channel shows whether its last alert or test was delivered. |
| **Dashboards** | Public or private, filtered by group, optional logo and homepage link, auto-refresh (10 s to 5 min, or off), 60-check history bars, response-time sparklines, 30-day uptime (hover for today and 7 days). |
| **Incidents** | Report incidents and schedule maintenance under **Manage → Incidents**. They show on the dashboards of the affected groups and in an Atom feed (`/d/<address>/feed.xml`). Monitors send no alerts during maintenance. |
| **API** | Status badges (`/badge/<group>_<name>.svg`, for monitors on a public dashboard), JSON status (`/api/v1/status/<address>`), Prometheus `/metrics` and config export/import (`GET`/`PUT /api/v1/config`) with API tokens. Backup download and import in the UI. Admin changes are logged. |
| **Users** | Admins manage everything. Viewers can see private dashboards. Registration is closed after the first account unless an admin opens it under **Users**. Log in with username or email. Two-factor login with any authenticator app, with 8 one-time recovery codes (admins can also reset it). "Log out everywhere else" under **Account**. |
| **Email** | Add any SMTP server under **Manage → Settings** to send password-reset links, security notices (password, email or 2FA changed) and alerts to Email channels. |
| **UI** | Light and dark mode, mobile layout, keyboard friendly. Forms open in dialogs, so you never lose your place. |
| **Storage** | One JSON file with the last 100 results and 90 daily totals per monitor. Written atomically on every change, every minute and on shutdown. |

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

On failure, send `success=false&error=what-went-wrong`. `GET` works too, for tools that can't send POST. If no report arrives within the heartbeat, the monitor goes down. [`cron-push.sh`](cron-push.sh) wraps any command and does this for you. Give it the monitor's `<group>_<name>` key, and set that monitor's push token to `CRON_PUSH_TOKEN` from `.env`:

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

On the **first start only**, `telegram`, `users`, `dashboards`, `endpoints` and `external_endpoints` in the config are imported as seed data. The shipped [config](config/config.yaml) has examples of each, commented out, so a fresh install starts empty. `${VAR}` is replaced from the environment.

Users seeded this way are admins. Put each one's bcrypt hash in `password_hash`: `upbeat -hash-password` reads a password from stdin and prints the hash.

Command-line flags: `-config <path>` (default `config.yaml`), `-hash-password`, and `-healthcheck <url>`, which exits 0 when the URL returns HTTP 200 (used by the container healthcheck).

**Backups:** copy `/data/state.json`. It holds everything. **Manage → API & backup** also downloads the configuration (monitors, dashboards, alert channels with their secrets, incidents) as JSON and imports it. Scripts can do the same with an API token:

```sh
curl -fsS -H "Authorization: Bearer $UPBEAT_TOKEN" https://status.example.com/api/v1/config > upbeat-config.json
curl -fsS -X PUT -H "Authorization: Bearer $UPBEAT_TOKEN" --data-binary @upbeat-config.json https://status.example.com/api/v1/config
```

Durations in this file are in nanoseconds (`60000000000` = 1m), and an import replaces everything in it. For Prometheus, set `authorization: {credentials: <token>}` on a scrape job for `/metrics`.

## Security

- Passwords are hashed with bcrypt (cost 12). Sessions are HMAC-signed, `HttpOnly`, `SameSite=Lax`, and `Secure` over HTTPS. Changing your password logs out your other sessions. To log out everyone, change `session_secret`.
- Login and registration are limited to 5 attempts per IP every 15 minutes. Unknown usernames take as long to reject as known ones.
- Cross-origin form posts are rejected. The CSP allows only same-origin scripts, and nothing loads from a CDN. Images may load over https, for dashboard logos.
- API tokens are stored as SHA-256 hashes and shown once. A token can read and replace the whole configuration, including channel secrets.
- The container runs as non-root on a read-only filesystem with all capabilities dropped.
- Admins can point monitors and webhooks at any address, including internal ones. Give admin rights only to people you trust with that, or turn on **Settings → Block private addresses**, which refuses loopback, LAN, link-local and CGNAT addresses after DNS resolution. ICMP ping isn't offered, because the container drops the raw-socket capability it needs. Only admins see monitor targets and error text. Viewers and anonymous visitors see only up or down and timings.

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
