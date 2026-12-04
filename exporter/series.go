package main

import (
	"strings"

	"github.com/prometheus/client_golang/prometheus"
)

// seriesTracker records which metric series each scan writes so that series
// no longer reported by the registries (fixed CVEs, removed tags) can be
// deleted once the scan finishes.
//
// Sweeping at the end of a scan (rather than resetting at the start) keeps
// /metrics populated while a scan is running, and series are kept when an
// API call fails, so a transient error never wipes good data.
//
// Not safe for concurrent use: scans are serialized by scanMu in main().
type seriesTracker struct {
	live    map[seriesKey]seriesEntry // every series currently exported
	touched map[seriesKey]struct{}    // series written during the current scan
	failed  map[tagKey]struct{}       // tags that could not be fully collected
	listed  map[imageKey]map[string]struct{}
}

type imageKey struct{ registry, image string }

type tagKey struct{ registry, image, tag string }

type seriesKey struct {
	vec    *prometheus.GaugeVec
	labels string
}

type seriesEntry struct {
	tag    tagKey
	labels []string
}

var series = &seriesTracker{live: map[seriesKey]seriesEntry{}}

// begin resets the per-scan state.
func (t *seriesTracker) begin() {
	t.touched = map[seriesKey]struct{}{}
	t.failed = map[tagKey]struct{}{}
	t.listed = map[imageKey]map[string]struct{}{}
}

// gauge returns the gauge for the given labels and records it as written in
// this scan. The first three labels of every vector are registry, image, tag.
func (t *seriesTracker) gauge(vec *prometheus.GaugeVec, labels ...string) prometheus.Gauge {
	k := seriesKey{vec: vec, labels: strings.Join(labels, "\x00")}
	t.touched[k] = struct{}{}
	if _, ok := t.live[k]; !ok {
		t.live[k] = seriesEntry{
			tag:    tagKey{registry: labels[0], image: labels[1], tag: labels[2]},
			labels: labels,
		}
	}
	return vec.WithLabelValues(labels...)
}

// listedTags records the tags successfully listed for an image. Series of
// tags missing from this list are removed by sweep.
func (t *seriesTracker) listedTags(registry, image string, tags []string) {
	set := make(map[string]struct{}, len(tags))
	for _, tag := range tags {
		set[tag] = struct{}{}
	}
	t.listed[imageKey{registry, image}] = set
}

// fail marks a tag as not fully collected so its existing series are kept.
func (t *seriesTracker) fail(registry, image, tag string) {
	t.failed[tagKey{registry, image, tag}] = struct{}{}
}

// sweep deletes series that were not written in this scan. Images whose tag
// listing failed, and tags marked failed, are left untouched.
func (t *seriesTracker) sweep() {
	for k, e := range t.live {
		tags, ok := t.listed[imageKey{e.tag.registry, e.tag.image}]
		if !ok {
			continue
		}
		if _, listed := tags[e.tag.tag]; listed {
			if _, failed := t.failed[e.tag]; failed {
				continue
			}
			if _, touched := t.touched[k]; touched {
				continue
			}
		}
		k.vec.DeleteLabelValues(e.labels...)
		delete(t.live, k)
	}
}
