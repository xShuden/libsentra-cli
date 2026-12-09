# syntax=docker/dockerfile:1

FROM cgr.dev/chainguard/go:latest@sha256:a3e213fe2a31dd748899b6b97063287908be26057d3d13a7a0c82b8f432e765e AS builder

ARG VERSION=dev
ARG COMMIT=none
ARG DATE=unknown

WORKDIR /src
COPY go.mod ./
COPY cmd/ ./cmd/
COPY internal/ ./internal/

RUN CGO_ENABLED=0 go build -trimpath \
    -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.date=${DATE}" \
    -o /out/libsentra ./cmd/libsentra

FROM cgr.dev/chainguard/static:latest@sha256:599c3cd7597b84aa149c4282beecc8c6d4e1cb5c95dc8d982e70cd0a2a9147a2

COPY --from=builder /out/libsentra /libsentra

USER 65532:65532
ENTRYPOINT ["/libsentra"]
