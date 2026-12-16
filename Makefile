.PHONY: help up down build scan logs deps report

EXPORTER_URL ?= http://127.0.0.1:9090
PROMETHEUS_URL ?= http://127.0.0.1:9091

help: ## Show this help
	@awk 'BEGIN {FS = ":.*##"} /^[a-zA-Z_-]+:.*##/ {printf "  \033[36m%-16s\033[0m %s\n", $$1, $$2}' $(MAKEFILE_LIST)

up: ## Start all services (build if needed)
	docker compose up --build -d

down: ## Stop all services
	docker compose down

build: ## Rebuild the exporter image only
	docker compose build exporter

scan: ## Trigger an extra CVE scan outside the daily schedule
	@echo "Triggering scan..."
	@curl -sf -X POST $(EXPORTER_URL)/scan \
		&& echo "Scan started (202 Accepted)" \
		|| echo "Failed — is the exporter running? Try: make up"

logs: ## Follow exporter logs
	docker compose logs -f exporter

deps: ## Upgrade all Go dependencies to their latest versions and tidy
	cd exporter && go get -u ./... && go mod tidy

report: ## Build and start the HTML/PDF report container on http://127.0.0.1:8080/report
	docker compose up --build -d report
