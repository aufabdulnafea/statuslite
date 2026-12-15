# syntax=docker/dockerfile:1
# static/app.js is compiled from web/app.ts and committed, so `go build` needs no Node.
# This stage type-checks the TypeScript and fails if the committed app.js is stale.
FROM node:24-alpine AS ts
WORKDIR /src
COPY package.json package-lock.json tsconfig.json ./
RUN npm ci
COPY web ./web
COPY static/app.js /committed.js
RUN npx tsc && { cmp -s static/app.js /committed.js || { echo "static/app.js is stale: run npm run build"; exit 1; }; }

FROM golang:1.27-alpine AS src
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY *.go ui.html email.html staticcheck.conf ./
COPY static ./static

# CI gate: `docker build --target test .` fails on unformatted code, vet/lint findings, failing tests or known vulns.
FROM src AS test
COPY --from=ts /committed.js /tmp/ts-checked.js
RUN apk add --no-cache build-base # -race needs cgo
RUN test -z "$(gofmt -l .)" || { gofmt -l .; exit 1; }
RUN go vet ./... \
 && go run honnef.co/go/tools/cmd/staticcheck@v0.8.2 ./... \
 && go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./... \
 && CGO_ENABLED=1 go test -race -count=1 ./...

FROM src AS build
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/upbeat . && mkdir -p /out/data

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/upbeat /upbeat
COPY --from=build --chown=65532:65532 /out/data /data
USER nonroot
EXPOSE 8080
ENTRYPOINT ["/upbeat"]
CMD ["-config", "/config/config.yaml"]
