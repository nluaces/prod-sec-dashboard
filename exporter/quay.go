package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"
)

// semverTag matches only plain x.y.z release tags — no suffixes, no dev/rc/arch variants.
var semverTag = regexp.MustCompile(`^\d+\.\d+\.\d+$`)

const quayBaseURL = "https://quay.io/api/v1"
const quayOrg = "skupper"

// quayClient holds the HTTP client and optional auth token.
type quayClient struct {
	http  *http.Client
	token string
}

func newQuayClient() *quayClient {
	return &quayClient{
		http:  &http.Client{Timeout: 30 * time.Second},
		token: os.Getenv("QUAY_API_TOKEN"),
	}
}

// quayTagsResponse is the partial structure returned by the Quay tags API.
type quayTagsResponse struct {
	Tags []quayTag `json:"tags"`
}

type quayTag struct {
	Name                   string          `json:"name"`
	ManifestDigest         string          `json:"manifest_digest"`
	IsManifestList         bool            `json:"is_manifest_list"`
	ChildManifestsPresence map[string]bool `json:"child_manifests_presence"`
}

// childDigests returns the digests to scan for a tag:
// - for manifest lists: all present child digests (per-arch layers)
// - for plain manifests: the manifest digest itself
func (t quayTag) childDigests() []string {
	if t.IsManifestList && len(t.ChildManifestsPresence) > 0 {
		out := make([]string, 0, len(t.ChildManifestsPresence))
		for digest, present := range t.ChildManifestsPresence {
			if present {
				out = append(out, digest)
			}
		}
		return out
	}
	if t.ManifestDigest != "" {
		return []string{t.ManifestDigest}
	}
	return nil
}

// quayVulnResponse is the partial structure returned by the Quay security API.
type quayVulnResponse struct {
	Status string `json:"status"`
	Data   struct {
		Layer struct {
			Features []struct {
				Name            string `json:"Name"`
				Version         string `json:"Version"`
				Vulnerabilities []struct {
					Name     string `json:"Name"`
					Severity string `json:"Severity"`
				} `json:"Vulnerabilities"`
			} `json:"Features"`
		} `json:"Layer"`
	} `json:"data"`
}

func (c *quayClient) get(url string) ([]byte, error) {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("quay: unexpected status %d for %s", resp.StatusCode, url)
	}
	return io.ReadAll(resp.Body)
}

// listTags returns all tags for the given repository under quay.io/skupper,
// including manifest digest and child manifests for multi-arch images.
func (c *quayClient) listTags(repo string) ([]quayTag, error) {
	url := fmt.Sprintf("%s/repository/%s/%s/tag/?limit=100&onlyActiveTags=true", quayBaseURL, quayOrg, repo)
	body, err := c.get(url)
	if err != nil {
		return nil, err
	}
	var result quayTagsResponse
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, err
	}
	return result.Tags, nil
}

// scanResults returns vulnerability data for a given manifest digest.
// Returns (nil, nil) when the scan is queued or not supported — caller skips silently.
func (c *quayClient) scanResults(repo, digest string) (*quayVulnResponse, error) {
	url := fmt.Sprintf("%s/repository/%s/%s/manifest/%s/security?vulnerabilities=true",
		quayBaseURL, quayOrg, repo, digest)
	body, err := c.get(url)
	if err != nil {
		return nil, err
	}
	var result quayVulnResponse
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, err
	}
	// "queued" means Quay hasn't finished scanning yet; "unsupported" means the
	// image type can't be scanned. Both are transient/expected — skip silently.
	if result.Status == "queued" || result.Status == "unsupported" {
		return nil, nil
	}
	return &result, nil
}

// collectQuayMetrics scrapes all configured Quay images and updates Prometheus gauges.
// Only tags matching plain semver (x.y.z) are scanned — dev, rc, arch-specific, and
// floating tags (latest, main, v2-dev) are skipped.
func collectQuayMetrics(client *quayClient, images []string) {
	for _, image := range images {
		image = strings.TrimSpace(image)
		if image == "" {
			continue
		}
		tags, err := client.listTags(image)
		if err != nil {
			slog.Error("quay: failed to list tags", "image", image, "error", err.Error())
			continue
		}
		var releaseTags []string
		for _, tag := range tags {
			if !semverTag.MatchString(tag.Name) {
				slog.Debug("quay: skipping non-release tag", "image", image, "tag", tag.Name)
				continue
			}
			releaseTags = append(releaseTags, tag.Name)
		}
		series.listedTags("quay.io", image, releaseTags)
		if latest, ok := highestTag(releaseTags); ok {
			series.gauge(imageLatestVec, "quay.io", image, latest).Set(1)
		}
		for _, tag := range tags {
			if semverTag.MatchString(tag.Name) {
				collectQuayTag(client, image, tag)
			}
		}
	}
}

func collectQuayTag(client *quayClient, image string, tag quayTag) {
	digests := tag.childDigests()
	if len(digests) == 0 {
		slog.Warn("quay: no scannable digest", "image", image, "tag", tag.Name)
		series.fail("quay.io", image, tag.Name)
		return
	}

	counts := map[string]float64{"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Unknown": 0}
	scanned := 0

	for _, digest := range digests {
		vuln, err := client.scanResults(image, digest)
		if err != nil {
			slog.Error("quay: failed to scan", "image", image, "tag", tag.Name, "digest", digest, "error", err.Error())
			continue
		}
		if vuln == nil {
			slog.Debug("quay: scan not ready", "image", image, "tag", tag.Name, "digest", digest)
			continue
		}
		scanned++
		for _, feature := range vuln.Data.Layer.Features {
			for _, v := range feature.Vulnerabilities {
				sev := normalizeSeverity(v.Severity)
				counts[sev]++
				series.gauge(cveInfoVec, "quay.io", image, tag.Name, v.Name, sev, feature.Name, tagSortKey(tag.Name), severityRank(sev)).Set(1)
			}
		}
	}

	// Keep the previous series if any digest failed or is still queued.
	if scanned < len(digests) {
		series.fail("quay.io", image, tag.Name)
	}
	if scanned == 0 {
		return
	}

	for sev, count := range counts {
		series.gauge(cveTotalVec, "quay.io", image, tag.Name, sev).Set(count)
	}
	series.gauge(imageLastScanVec, "quay.io", image, tag.Name).SetToCurrentTime()
	slog.Info("quay: scan complete", "image", image, "tag", tag.Name, "digests_scanned", scanned, "total_cves", totalCVEs(counts))
}
