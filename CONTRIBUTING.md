# Contributing

Thanks for helping! Bug reports, fixes and small focused features are welcome.

## Before you start

- **Bugs**: open an issue with steps to reproduce. Small fixes can go straight to a pull request.
- **Features**: open an issue first. Upbeat tries to stay small, so the question is often whether a feature belongs here at all. Asking first saves you wasted work.
- **Security issues**: don't open a public issue. See [SECURITY.md](SECURITY.md).

## Development

You need Go 1.26+ (or only Docker). Node is needed only if you change `web/app.ts`.

```sh
go run . -config /dev/null             # http://localhost:8080, data in ./state.json
go test -race ./...
npm install && npm run build          # only after editing web/app.ts: regenerates static/app.js
docker build --target test .          # what CI runs: TypeScript check, gofmt, vet, staticcheck, govulncheck, tests
```

Where things live:

| File | What |
|---|---|
| `main.go` | flags, startup, shutdown |
| `config.go` | config file, monitor validation |
| `monitor.go` | scheduler, checks, alert state, data file |
| `notify.go` | alert channels |
| `web.go` | routes, auth, sessions, push API |
| `admin.go` | admin forms |
| `ui.html` | every page, as one `html/template` file |
| `web/app.ts` | the page script, in TypeScript: run `npm install && npm run build` after editing, and commit the generated `static/app.js` |
| `static/` | vendored htmx and Alpine (CSP build), plus the compiled `app.js` |

## Guidelines

- Keep dependencies to a minimum: currently `x/crypto` and `yaml.v3` in Go, and only `typescript` as a dev dependency in npm. A new one needs a good reason.
- No inline scripts and no CDNs: the Content Security Policy must stay strict.
- Add a test for every bug fix and every new behaviour. Run `gofmt`.
- Error messages are shown to users, so write them as plain sentences.
- One topic per pull request. Describe what changed and why, and add a screenshot for UI changes.

By contributing, you agree that your work is licensed under the [MIT License](LICENSE).
