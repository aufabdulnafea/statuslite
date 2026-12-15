<div align="center">

<img src="docs/logo.svg" width="72" height="72" alt="">

# statuslite

**Self-hosted uptime monitoring and status pages in one small Go binary.**

HTTP, TCP and cron-job heartbeats · public and private dashboards · alerts to ntfy, Telegram, Discord, Slack, Gotify, Pushover or any webhook

[![CI](https://github.com/OWNER/statuslite/actions/workflows/ci.yml/badge.svg)](https://github.com/OWNER/statuslite/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Go](https://img.shields.io/github/go-mod/go-version/OWNER/statuslite)](go.mod)
[![Image](https://img.shields.io/badge/ghcr.io-statuslite-blue?logo=docker&logoColor=white)](https://github.com/OWNER/statuslite/pkgs/container/statuslite)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/dashboard-dark.png">
  <img src="docs/screenshots/dashboard.png" alt="statuslite dashboard with infrastructure and job monitors, one of them down" width="900">
</picture>

</div>

## Why statuslite?

- **Tiny and boring to run.** One static binary in a ~12 MB distroless image. No database server, no Node, no CDN. Uses about 20 MB of RAM.
- **Set up in the browser.** The first account you create is the admin. Monitors, dashboards, alert channels and users are all managed in the web UI. No YAML needed.
- **Watches what cron can't.** Besides HTTP and TCP checks, *push monitors* go down when a backup or cron job stops reporting in.
- **Status pages included.** Make as many dashboards as you like. Each is public or private and shows all monitors or only some groups. Only admins see monitor targets and error details.
- **Secure by default.** Strict CSP with no inline scripts, bcrypt passwords, signed sessions, login rate limiting, CSRF protection, and a non-root, read-only container.
- **Drop-in for Gatus push scripts.** The push API uses the same URLs, so existing `curl` hooks keep working.

## Features

| | |
|---|---|
| **Checks** | HTTP(S): expected status, max response time, body must contain. TCP: port open. Push: heartbeat with a token. |
| **Alerts** | ntfy · Telegram · Discord · Slack / Mattermost · Gotify · Pushover · JSON webhook. Alert after *N* failures, recovered after *M* successes. |
| **Dashboards** | Public or private, filtered by group, auto-refresh (10 s to 5 min, or off), 60-check history bars, response-time sparklines, uptime %. |
| **Users** | Admins manage everything. Viewers can see private dashboards. Registration is closed after the first account unless an admin opens it. |
| **UI** | Light and dark mode, mobile layout, keyboard friendly. Forms open in dialogs, so you never lose your place. |
| **Storage** | One JSON file with the last 100 results per monitor. Written atomically on every change, every minute and on shutdown. |

## Screenshots

<table>
  <tr>
    <td width="50%"><img src="docs/screenshots/public.png" alt="Public status page: all systems operational"><br><sub><b>Public status page.</b> What visitors see, without error details.</sub></td>
    <td width="50%"><img src="docs/screenshots/edit-monitor.png" alt="Edit monitor dialog"><br><sub><b>Add or edit in a dialog.</b> A URL is all a new monitor needs.</sub></td>
  </tr>
  <tr>
    <td><img src="docs/screenshots/push-monitor.png" alt="Push monitor with a ready-to-copy curl command"><br><sub><b>Push monitors for cron jobs.</b> Copy the curl line into your job.</sub></td>
    <td><img src="docs/screenshots/notifications.png" alt="Notification channels list"><br><sub><b>Alert channels.</b> "Send test" checks a channel in one click.</sub></td>
  </tr>
  <tr>
    <td><img src="docs/screenshots/index.png" alt="Dashboard overview"><br><sub><b>All dashboards at a glance.</b></sub></td>
    <td align="center"><img src="docs/screenshots/mobile.png" alt="Mobile dark mode" width="220"><br><sub><b>Mobile, dark mode.</b></sub></td>
  </tr>
</table>

## Quick start

You need a server with Docker, a domain whose DNS points at it, and ports 80 and 443 open. [Caddy](https://caddyserver.com) is included and gets the TLS certificate.

```sh
git clone https://github.com/OWNER/statuslite.git && cd statuslite
cp .env.example .env          # set DOMAIN; everything else is optional
docker compose up -d --build  # or set IMAGE=ghcr.io/OWNER/statuslite:latest and `docker compose pull`
```

Open `https://DOMAIN` and create your account: the first one becomes the **admin**. Then click **Add monitor**.

<details>
<summary><b>Without Caddy</b> (behind your own proxy, or for a quick try)</summary>

```sh
docker run -d --name statuslite -p 8080:8080 \
  -v "$PWD/config:/config:ro" -v statuslite-data:/data \
  ghcr.io/OWNER/statuslite:latest
```

If no proxy is in front, set `trust_proxy: false` in `config/config.yaml`. Otherwise clients could fake their IP address to get around the login rate limit.
</details>

<details>
<summary><b>From source</b></summary>

```sh
go run . -config config/config.yaml   # Go 1.26+
```
</details>

## Monitoring cron jobs (push)

Create a monitor of type **Cron job (push)** and set how often the job runs, e.g. `25h` for a daily job. Then make the job report in:

```sh
curl -fsS -X POST -H "Authorization: Bearer $TOKEN" \
  "https://status.example.com/api/v1/endpoints/jobs_nightly-backup/external?success=true&duration=12s"
```

On failure, send `success=false&error=what-went-wrong`. If no report arrives within the heartbeat, the monitor goes down. [`cron-push.sh`](cron-push.sh) wraps any command and does this for you:

```cron
0 3 * * *  /opt/statuslite/cron-push.sh /usr/local/bin/backup.sh
```

## Configuration

`config/config.yaml` holds only server settings. Everything else lives in the web UI.

| Key | Default | |
|---|---|---|
| `listen` | `:8080` | Address to listen on. |
| `data_file` | `state.json` | Where all data is kept (`/data/state.json` in Docker). |
| `trust_proxy` | `false` | Read the client IP and scheme from `X-Forwarded-*`. Turn it on **only** behind a reverse proxy. |
| `session_secret` | generated | At least 32 characters. When empty, one is generated and stored in the data file. |

On the **first start only**, `telegram`, `users`, `dashboards`, `endpoints` and `external_endpoints` in the config are imported as seed data. See the commented [example config](config/config.yaml). `${VAR}` is replaced from the environment.

Users seeded this way are admins. Put each one's bcrypt hash in `password_hash`: `statuslite -hash-password` reads a password from stdin and prints the hash.

Command-line flags: `-config <path>` (default `config.yaml`), `-hash-password`, and `-healthcheck <url>`, which exits 0 when the URL returns HTTP 200 (used by the container healthcheck).

**Backups:** copy `/data/state.json`. It holds everything.

## Security

- Passwords are hashed with bcrypt (cost 12). Sessions are HMAC-signed, `HttpOnly`, `SameSite=Lax`, and `Secure` over HTTPS. Changing your password logs out your other sessions. To log out everyone, change `session_secret`.
- Login and registration are limited to 5 attempts per IP every 15 minutes. Unknown usernames take as long to reject as known ones.
- Cross-origin form posts are rejected. The CSP allows only same-origin scripts, and nothing loads from a CDN.
- The container runs as non-root on a read-only filesystem with all capabilities dropped.
- Admins can point monitors and webhooks at any address, including internal ones. Give admin rights only to people you trust with that. Only admins see monitor targets and error text. Viewers and anonymous visitors see only up or down and timings.

Found a vulnerability? See [SECURITY.md](SECURITY.md).

## Development

```sh
go test -race ./...
docker build --target test .   # the full CI gate: gofmt, vet, staticcheck, govulncheck, tests
```

The UI is a single [`ui.html`](ui.html) template with vendored [htmx](https://htmx.org) and the [Alpine.js](https://alpinejs.dev) CSP build. No build step. See [CONTRIBUTING.md](CONTRIBUTING.md).

### CI/CD

[`.github/workflows/ci.yml`](.github/workflows/ci.yml) does everything with Docker:

1. **test**: builds the Dockerfile's `test` stage on every push and pull request.
2. **image**: builds linux/amd64 and arm64 and pushes `ghcr.io/OWNER/statuslite:{sha-…, latest, x.y.z}` with an SBOM and provenance. Pull requests build but don't push.
3. **deploy** (optional): on `main`, when the repository variable `DEPLOY_HOST` is set, it SSHes in and runs `docker compose pull && up -d --wait` with the new image.

To enable deploys, put this folder (with your `.env`) in `/opt/statuslite` on the server and run `docker login ghcr.io` there, or make the package public. Then add the variable `DEPLOY_HOST` (plus `DEPLOY_USER` and `DEPLOY_DIR` if they differ from the defaults) and the secrets `DEPLOY_SSH_KEY` and `DEPLOY_KNOWN_HOSTS` (from `ssh-keyscan <host>`). Add required reviewers to the `production` environment to approve each deploy.

Releases: push a tag like `v1.2.0` to publish `ghcr.io/OWNER/statuslite:1.2.0`.

## License

[MIT](LICENSE)
