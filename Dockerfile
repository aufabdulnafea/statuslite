# syntax=docker/dockerfile:1
FROM golang:1.26-alpine AS src
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY *.go ui.html staticcheck.conf ./
COPY static ./static

# CI gate: `docker build --target test .` fails on unformatted code, vet/lint findings, failing tests or known vulns.
FROM src AS test
RUN apk add --no-cache build-base # -race needs cgo
RUN test -z "$(gofmt -l .)" || { gofmt -l .; exit 1; }
RUN go vet ./... \
 && go run honnef.co/go/tools/cmd/staticcheck@v0.8.2 ./... \
 && go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./... \
 && CGO_ENABLED=1 go test -race -count=1 ./...

FROM src AS build
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/statuslite . && mkdir -p /out/data

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/statuslite /statuslite
COPY --from=build --chown=65532:65532 /out/data /data
USER nonroot
EXPOSE 8080
ENTRYPOINT ["/statuslite"]
CMD ["-config", "/config/config.yaml"]
