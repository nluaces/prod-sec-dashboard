# Skupper Product Security Dashboard

Monitors CVEs affecting published versions of **Skupper** — both upstream (quay.io) and downstream (catalog.redhat.com) — and surfaces them in a Grafana dashboard backed by Prometheus.

```
Quay.io API  ──┐
                ├──> CVE Exporter (Go) ──> Prometheus ──> Grafana
RH Catalog   ──┘
```

## Prerequisites

- [Docker](https://docs.docker.com/get-docker/) with Compose v2 (`docker compose`)
- `make`
- Internet access to `quay.io` and `catalog.redhat.com`

## Quick start

```bash
# 1. Copy and configure environment variables
cp .env.example .env

# 2. (Optional) add API tokens to .env for higher rate limits — see Configuration below

# 3. Start all services
make up

# 4. Trigger the first scan
make scan
```

The scan runs in the background. Check progress in the exporter logs:

```bash
make logs
```

## Accessing the dashboard

| Service    | URL                          | Default credentials  |
|------------|------------------------------|----------------------|
| Grafana    | http://127.0.0.1:3000        | `admin` / `changeme` |
| Prometheus | http://127.0.0.1:9091        | —                    |
| Exporter   | http://127.0.0.1:9090/metrics | —                   |

Open Grafana → **Dashboards → Skupper → Skupper CVE Dashboard**.

> Change the Grafana admin password after first login via **Profile → Change password**.

## Triggering a scan

Scans run **on demand only** — nothing happens automatically. Trigger one with:

```bash
curl -X POST http://127.0.0.1:9090/scan
# returns 202 Accepted immediately; scan runs in the background
# returns 409 Conflict if a scan is already in progress
```

After the scan completes, Prometheus will pick up the new metrics on its next scrape (every 30 minutes by default), and Grafana will reflect them immediately via live queries.

To force Prometheus to scrape right away, go to **Prometheus → Status → Targets** and click **Refresh**.

## Configuration

All configuration is done through environment variables in `.env` (copied from `.env.example`).

| Variable               | Default             | Description                                              |
|------------------------|---------------------|----------------------------------------------------------|
| `QUAY_IMAGES`          | see `.env.example`  | Comma-separated list of image names under `quay.io/skupper` |
| `REDHAT_IMAGES`        | see `.env.example`  | Comma-separated list of image names under the RH catalog |
| `QUAY_API_TOKEN`       | *(empty)*           | Quay.io API token — optional, increases rate limits      |
| `REDHAT_CATALOG_API_TOKEN` | *(empty)*       | Red Hat Catalog token — optional, increases rate limits  |
| `LISTEN_ADDR`          | `127.0.0.1:9090`    | Exporter listen address — do not use `0.0.0.0`           |
| `GRAFANA_ADMIN_USER`   | `admin`             | Grafana admin username                                   |
| `GRAFANA_ADMIN_PASSWORD` | `changeme`        | Grafana admin password — **change this**                 |

### Tracked images

By default the following images are monitored under `quay.io/skupper`:

| Image             | Latest tag |
|-------------------|------------|
| `skupper-router`  | `3.5.2`    |
| `controller`      | `2.2.2`    |
| `kube-adaptor`    | `2.2.2`    |
| `network-observer`| `2.2.2`    |
| `cli`             | `2.2.2`    |
| `system-controller` | `2.2.2`  |

## Prometheus metrics

| Metric | Labels | Description |
|--------|--------|-------------|
| `skupper_cve_total` | `registry`, `image`, `tag`, `severity` | CVE count per severity level |
| `skupper_cve_info` | `registry`, `image`, `tag`, `cve_id`, `severity`, `package` | One series per CVE (value = 1) |
| `skupper_image_last_scan_timestamp_seconds` | `registry`, `image`, `tag` | Unix timestamp of the last successful scan |

Example PromQL queries:

```promql
# All critical CVEs across all images
skupper_cve_total{severity="Critical"}

# CVEs for a specific image
skupper_cve_total{image="controller"}

# When was each image last scanned
skupper_image_last_scan_timestamp_seconds
```

## Makefile targets

| Target       | Description                                          |
|--------------|------------------------------------------------------|
| `make up`    | Build and start all services in the background       |
| `make down`  | Stop all services                                    |
| `make build` | Rebuild the exporter image only                      |
| `make scan`  | Trigger an on-demand CVE scan                        |
| `make logs`  | Follow exporter container logs                       |
| `make deps`  | Upgrade all Go dependencies to latest + `go mod tidy`|

## Project structure

```
prod-sec-dashboard/
├── exporter/
│   ├── main.go               # HTTP server, /scan endpoint, metric registration
│   ├── quay.go               # Quay.io API client
│   ├── redhat_catalog.go     # Red Hat Catalog API client
│   ├── go.mod / go.sum       # Go module + lock file (Go 1.25, client_golang v1.24.1)
│   └── Dockerfile            # Multi-stage: golang:1.27-alpine builder → scratch runtime
├── prometheus/
│   └── prometheus.yml        # Scrape config (targets exporter:9090)
├── grafana/
│   ├── provisioning/
│   │   ├── datasources/      # Auto-provisions Prometheus datasource
│   │   └── dashboards/       # Auto-provisions dashboard from JSON
│   └── dashboards/
│       └── skupper-cves.json # Dashboard definition
├── docker-compose.yml
├── Makefile
├── .env.example              # Template — copy to .env, never commit .env
└── .gitignore
```

## Stopping the stack

```bash
make down
```

## Security notes

- `.env` is listed in `.gitignore` — never commit it
- All services bind to `127.0.0.1` only — not exposed on the network
- The exporter container runs as `nobody` (non-root) on a `scratch` image
- All outbound API calls use HTTPS
- No secrets are logged
