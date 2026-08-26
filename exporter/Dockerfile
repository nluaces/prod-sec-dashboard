# Multi-stage build
# Stage 1: build the Go binary
FROM docker.io/library/golang:1.27.0-alpine AS builder

WORKDIR /build

COPY go.mod go.sum ./
RUN go mod download

COPY *.go ./
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o skupper-cve-exporter .

# Stage 2: minimal runtime — scratch with a static non-root user
FROM scratch

# Copy a minimal /etc/passwd so the binary can run as a non-root UID
COPY --from=builder /etc/passwd /etc/passwd

WORKDIR /app

COPY --from=builder /build/skupper-cve-exporter /app/skupper-cve-exporter

# TLS CA certificates (needed for outbound HTTPS to quay.io / catalog.redhat.com)
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt

USER nobody

EXPOSE 9090

ENTRYPOINT ["/app/skupper-cve-exporter"]
