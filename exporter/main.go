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
			Help: "Individual CVE details for a Skupper image (value is always 1).",
		},
		[]string{"registry", "image", "tag", "cve_id", "severity", "package"},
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
	prometheus.MustRegister(cveTotalVec, cveInfoVec, imageLastScanVec)
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// normalizeSeverity maps raw severity strings to a canonical set.
func normalizeSeverity(s string) string {
	switch strings.ToLower(s) {
	case "critical":
		return "Critical"
	case "high":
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

	slog.Info("exporter starting", "addr", listenAddr, "mode", "on-demand")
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
	collectQuayMetrics(quay, quayImages)
	collectRHCatalogMetrics(rh, rhImages)
	slog.Info("collection cycle complete")
}

func splitEnv(key string) []string {
	val := os.Getenv(key)
	if val == "" {
		return nil
	}
	return strings.Split(val, ",")
}
