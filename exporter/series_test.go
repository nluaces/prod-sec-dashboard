package main

import (
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestSweep(t *testing.T) {
	vec := prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "t"}, []string{"registry", "image", "tag", "cve"})
	tr := &seriesTracker{live: map[seriesKey]seriesEntry{}}

	// Scan 1: tags 1.0.0 (CVE-A, CVE-B) and 2.0.0 (CVE-C).
	tr.begin()
	tr.listedTags("r", "i", []string{"1.0.0", "2.0.0"})
	tr.gauge(vec, "r", "i", "1.0.0", "CVE-A").Set(1)
	tr.gauge(vec, "r", "i", "1.0.0", "CVE-B").Set(1)
	tr.gauge(vec, "r", "i", "2.0.0", "CVE-C").Set(1)
	tr.sweep()
	if got := testutil.CollectAndCount(vec); got != 3 {
		t.Fatalf("after scan 1: got %d series, want 3", got)
	}

	// Scan 2: CVE-B fixed; 2.0.0 collection failed (keep); nothing else removed.
	tr.begin()
	tr.listedTags("r", "i", []string{"1.0.0", "2.0.0"})
	tr.gauge(vec, "r", "i", "1.0.0", "CVE-A").Set(1)
	tr.fail("r", "i", "2.0.0")
	tr.sweep()
	if got := testutil.CollectAndCount(vec); got != 2 {
		t.Fatalf("after scan 2: got %d series, want 2 (CVE-A, CVE-C)", got)
	}

	// Scan 3: tag listing failed for the image (not recorded) -> keep everything.
	tr.begin()
	tr.sweep()
	if got := testutil.CollectAndCount(vec); got != 2 {
		t.Fatalf("after scan 3: got %d series, want 2", got)
	}

	// Scan 4: 2.0.0 removed from the registry -> its series go away.
	tr.begin()
	tr.listedTags("r", "i", []string{"1.0.0"})
	tr.gauge(vec, "r", "i", "1.0.0", "CVE-A").Set(1)
	tr.sweep()
	if got := testutil.CollectAndCount(vec); got != 1 {
		t.Fatalf("after scan 4: got %d series, want 1", got)
	}
}
