# Security policy

## Reporting a vulnerability

Please **don't open a public issue**. Report it privately through GitHub instead: **Security → Report a vulnerability** on this repository.

Include what you found, how to reproduce it, and what an attacker could do with it. You should get an answer within a few days. Once a fix is released, the issue is published as a GitHub security advisory, with credit to you if you want it.

## Supported versions

Only the latest release gets security fixes. Run `docker compose pull && docker compose up -d` to update.

## Scope

In scope: authentication, sessions, access control (private dashboards, admin pages, error details and targets shown to non-admins), XSS/CSRF, the push API, and the container setup.

Not in scope: admins reaching internal addresses through monitors or webhooks. That is by design, since admins are trusted. Also not in scope: problems that need `trust_proxy: true` while the app is reachable without a proxy.
