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

# 3. Start all services (the exporter runs its first scan automatically)
make up
```

The exporter scans at start-up and then once every 24 hours. Scans run in the background. Check progress in the exporter logs:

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

## HTML / PDF report

[`report/app.py`](report/app.py) serves the same information as the Grafana dashboard as an HTML page with a **Download PDF** button. All data is queried from Prometheus when the page is requested.

```bash
make report   # creates report/.venv on first run; override Prometheus with PROMETHEUS_URL=...
```

| URL | Description |
|-----|-------------|
| http://127.0.0.1:8080/report | HTML report (add `?tag=2.2.2&tag=2.2.1` to filter by tag, like the dashboard's Tag variable) |
| http://127.0.0.1:8080/report.pdf | The same report as a PDF download |

Rendering a PDF of every tag is slow (tens of thousands of CVE rows); use `?tag=` to keep it small. WeasyPrint needs the pango system library (see the [WeasyPrint install docs](https://doc.courtbouillon.org/weasyprint/stable/first_steps.html)).

| Variable | Default | Description |
|----------|---------|-------------|
| `PROMETHEUS_URL` | `http://prometheus:9090` | Prometheus base URL |
| `LISTEN_ADDR` | `127.0.0.1:8080` | Report listen address |

## Scan schedule

The exporter scans once at start-up and then once every 24 hours. The metrics endpoint is available immediately; metrics appear once the first scan finishes.

To trigger an extra scan manually:

```bash
curl -X POST http://127.0.0.1:9090/scan
# returns 202 Accepted immediately; scan runs in the background
# returns 409 Conflict if a scan is already in progress
```

A scheduled scan that comes due while a manual scan is running waits for it to finish, then runs.

After a scan completes, Prometheus will pick up the new metrics on its next scrape (every minute by default), and Grafana will reflect them immediately via live queries.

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
| `skupper_cve_info` | `registry`, `image`, `tag`, `cve_id`, `severity`, `package`, `tag_sort`, `severity_rank` | One series per CVE (value = 1). `tag_sort` and `severity_rank` are helper labels the dashboard uses to order tables (highest tag first, then Critical > High > Unknown > Medium > Low) |
| `skupper_image_last_scan_timestamp_seconds` | `registry`, `image`, `tag` | Unix timestamp of the last successful scan |
| `skupper_image_latest` | `registry`, `image`, `tag` | Marks the highest release tag of each image in each registry (value = 1); the dashboard overview uses the quay.io ones |
| `skupper_image_health_grade` | `registry`, `image`, `tag` | Red Hat Container Health Index grade of a catalog image: A=1 … F=6, 0 if unknown (downstream only) |
| `skupper_image_health_downgrade_timestamp_seconds` | `registry`, `image`, `tag` | Unix timestamp at which the Container Health Index grade of a catalog image next drops to a lower grade (downstream only; absent for grade F, which cannot get worse) |

The **Downgrade in** column of the downstream tables (dashboard and report) is `(that timestamp - now)` in days, so it shows how long is left before Red Hat lowers the tag's grade. `0 days` means the downgrade is due at the next Red Hat catalog refresh; `—` means the grade cannot get worse. Grades are described in the [Container Health Index](https://access.redhat.com/articles/2803031).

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
| `make scan`  | Trigger an extra CVE scan outside the daily schedule |
| `make logs`  | Follow exporter container logs                       |
| `make deps`  | Upgrade all Go dependencies to latest + `go mod tidy`|
| `make report`| Run the HTML/PDF report server on port 8080          |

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
