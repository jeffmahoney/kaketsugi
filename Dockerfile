# Multi-stage Dockerfile for Kaketsugi Go binaries.
# Produces a minimal distroless container with a single static binary.
#
# Build args:
#   BINARY - the cmd/ subdirectory to build (e.g., "kkt", "api", "monitor")
#
# Usage:
#   docker build --build-arg BINARY=api -t kkt-api .
#   docker build --build-arg BINARY=kkt -t kkt-cli .
#   docker build --build-arg BINARY=monitor -t kkt-monitor .

FROM golang:1.23-alpine AS builder

ARG BINARY
ARG VERSION=dev

RUN test -n "$BINARY" || (echo "BINARY build arg is required" && exit 1)

WORKDIR /build

# Cache dependency downloads.
COPY go.mod go.sum* ./
RUN go mod download 2>/dev/null || true

# Copy source.
COPY . .

# Build static binary.
RUN CGO_ENABLED=0 GOOS=linux go build \
    -ldflags="-s -w -X main.version=${VERSION}" \
    -o /out/binary \
    ./cmd/${BINARY}

# --- Runtime ---
FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=builder /out/binary /usr/local/bin/kkt-service

USER nonroot:nonroot

ENTRYPOINT ["/usr/local/bin/kkt-service"]
