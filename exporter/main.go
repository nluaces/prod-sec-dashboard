package main

import (
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// ---------------------------------------------------------------------------
// Prometheus metric vectors — package-level so collectors can reference them.
// ---------------------------------------------------------------------------

var (
	cveTotalVec = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "skupper_cve_total",
			Help: "Number of CVEs affecting a Skupper image at each severity level.",
		},
		[]string{"registry", "image", "tag", "severity"},
	)

	cveInfoVec = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "skupper_cve_info",
			Help: "Individual CVE details for a Skupper image (value is always 1). tag_sort and severity_rank are helper labels used only to order dashboard tables.",
		},
		[]string{"registry", "image", "tag", "cve_id", "severity", "package", "tag_sort", "severity_rank"},
	)

	imageLatestVec = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "skupper_image_latest",
			Help: "Marks the highest scanned release tag of each image in each registry (value is always 1).",
		},
		[]string{"registry", "image", "tag"},
	)

	imageHealthVec = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "skupper_image_health_grade",
			Help: "Red Hat Container Health Index grade of a catalog image: A=1, B=2, C=3, D=4, E=5, F=6; 0 if unknown.",
		},
		[]string{"registry", "image", "tag"},
	)

	imageDowngradeVec = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "skupper_image_health_downgrade_timestamp_seconds",
			Help: "Unix timestamp at which the Red Hat Container Health Index grade of a catalog image next drops to a lower grade (downstream only; absent when the grade cannot get worse).",
		},
		[]string{"registry", "image", "tag"},
	)

	imageLastScanVec = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "skupper_image_last_scan_timestamp_seconds",
			Help: "Unix timestamp of the last successful CVE scan for a Skupper image.",
		},
		[]string{"registry", "image", "tag"},
	)
)

func init() {
	prometheus.MustRegister(cveTotalVec, cveInfoVec, imageDowngradeVec, imageLastScanVec, imageLatestVec, imageHealthVec)
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// normalizeSeverity maps raw severity strings to a canonical set.
func normalizeSeverity(s string) string {
	switch strings.ToLower(s) {
	case "critical":
		return "Critical"
	case "high", "important": // Red Hat advisories call High "Important"
		return "High"
	case "medium", "moderate":
		return "Medium"
	case "low":
		return "Low"
	default:
		return "Unknown"
	}
}

func totalCVEs(counts map[string]float64) float64 {
	var t float64
	for _, v := range counts {
		t += v
	}
	return t
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

// scanInterval is how often collection runs after the initial start-up scan.
const scanInterval = 24 * time.Hour

func main() {
	// Structured JSON logging.
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))

	listenAddr := os.Getenv("LISTEN_ADDR")
	if listenAddr == "" {
		listenAddr = "127.0.0.1:9090"
	}

	quayImages := splitEnv("QUAY_IMAGES")
	rhImages := splitEnv("REDHAT_IMAGES")

	quay := newQuayClient()
	rhCatalog := newRHCatalogClient()

	// scanMu ensures only one scan runs at a time if /scan is called concurrently.
	var scanMu sync.Mutex

	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.Handler())
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	// POST /scan  — triggers a fresh collection on demand; returns 202 while running.
	mux.HandleFunc("/scan", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !scanMu.TryLock() {
			http.Error(w, "scan already in progress", http.StatusConflict)
			return
		}
		w.WriteHeader(http.StatusAccepted)
		// Flush before launching the goroutine so the client receives the 202
		// before the scan (which can take minutes) begins.
		http.NewResponseController(w).Flush()
		go func() {
			defer scanMu.Unlock()
			runCollection(quay, rhCatalog, quayImages, rhImages)
		}()
	})

	// Scan once at start-up, then once every 24 hours. Runs in the background so
	// the HTTP server (and /metrics) is available immediately.
	go func() {
		scheduledScan := func() {
			scanMu.Lock()
			defer scanMu.Unlock()
			runCollection(quay, rhCatalog, quayImages, rhImages)
		}
		scheduledScan()
		ticker := time.NewTicker(scanInterval)
		defer ticker.Stop()
		for range ticker.C {
			scheduledScan()
		}
	}()

	slog.Info("exporter starting", "addr", listenAddr, "mode", "scheduled", "interval", scanInterval.String())
	server := &http.Server{
		Addr:        listenAddr,
		Handler:     mux,
		ReadTimeout: 10 * time.Second,
		// WriteTimeout intentionally unset: the /scan handler writes 202 and flushes
		// immediately, but the TCP connection must not be torn down mid-flush.
		// This server binds only to 127.0.0.1 so there is no external exposure risk.
		IdleTimeout: 60 * time.Second,
	}
	if err := server.ListenAndServe(); err != nil {
		slog.Error("server error", "error", err.Error())
		os.Exit(1)
	}
}

func runCollection(quay *quayClient, rh *rhCatalogClient, quayImages, rhImages []string) {
	slog.Info("starting collection cycle")
	series.begin()
	collectQuayMetrics(quay, quayImages)
	collectRHCatalogMetrics(rh, rhImages)
	series.sweep()
	slog.Info("collection cycle complete")
}

func splitEnv(key string) []string {
	val := os.Getenv(key)
	if val == "" {
		return nil
	}
	return strings.Split(val, ",")
}
