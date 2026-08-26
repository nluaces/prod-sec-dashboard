package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"
)

const rhCatalogBaseURL = "https://catalog.redhat.com/api/containers/v1"
const rhOrg = "skupper"

// rhCatalogClient holds the HTTP client and optional auth token.
type rhCatalogClient struct {
	http  *http.Client
	token string
}

func newRHCatalogClient() *rhCatalogClient {
	return &rhCatalogClient{
		http:  &http.Client{Timeout: 30 * time.Second},
		token: os.Getenv("REDHAT_CATALOG_API_TOKEN"),
	}
}

// rhImageListResponse is the partial structure returned by the catalog images API.
type rhImageListResponse struct {
	Data []struct {
		DockerImageDigest string `json:"docker_image_digest"`
		ParsedData        struct {
			Tags []struct {
				Name string `json:"name"`
			} `json:"tags"`
		} `json:"parsed_data"`
	} `json:"data"`
}

// rhVulnResponse is the partial structure for image vulnerability data.
type rhVulnResponse struct {
	Data []struct {
		CVEID       string `json:"cve_id"`
		Severity    string `json:"severity"`
		PackageName string `json:"package_name"`
	} `json:"data"`
}

func (c *rhCatalogClient) get(url string) ([]byte, error) {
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
		return nil, fmt.Errorf("rh-catalog: unexpected status %d for %s", resp.StatusCode, url)
	}
	return io.ReadAll(resp.Body)
}

// listImages returns image digests and tags for the given repository name.
func (c *rhCatalogClient) listImages(repo string) (*rhImageListResponse, error) {
	url := fmt.Sprintf("%s/images?filter=repositories.repository==%s/%s&page_size=100",
		rhCatalogBaseURL, rhOrg, repo)
	body, err := c.get(url)
	if err != nil {
		return nil, err
	}
	var result rhImageListResponse
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, err
	}
	return &result, nil
}

// vulnerabilities returns CVE data for a given image digest.
func (c *rhCatalogClient) vulnerabilities(digest string) (*rhVulnResponse, error) {
	url := fmt.Sprintf("%s/images/%s/vulnerabilities?page_size=500", rhCatalogBaseURL, digest)
	body, err := c.get(url)
	if err != nil {
		return nil, err
	}
	var result rhVulnResponse
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, err
	}
	return &result, nil
}

// collectRHCatalogMetrics scrapes all configured Red Hat catalog images.
func collectRHCatalogMetrics(client *rhCatalogClient, images []string) {
	for _, image := range images {
		image = strings.TrimSpace(image)
		if image == "" {
			continue
		}
		imgList, err := client.listImages(image)
		if err != nil {
			slog.Error("rh-catalog: failed to list images", "image", image, "error", err.Error())
			continue
		}
		for _, img := range imgList.Data {
			tag := "unknown"
			if len(img.ParsedData.Tags) > 0 {
				tag = img.ParsedData.Tags[0].Name
			}
			collectRHCatalogImage(client, image, tag, img.DockerImageDigest)
		}
	}
}

func collectRHCatalogImage(client *rhCatalogClient, image, tag, digest string) {
	vulns, err := client.vulnerabilities(digest)
	if err != nil {
		slog.Error("rh-catalog: failed to get vulnerabilities",
			"image", image, "tag", tag, "error", err.Error())
		return
	}
	counts := map[string]float64{"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Unknown": 0}
	for _, v := range vulns.Data {
		sev := normalizeSeverity(v.Severity)
		counts[sev]++
		cveInfoVec.WithLabelValues("catalog.redhat.com", image, tag, v.CVEID, sev, v.PackageName).Set(1)
	}
	for sev, count := range counts {
		cveTotalVec.WithLabelValues("catalog.redhat.com", image, tag, sev).Set(count)
	}
	imageLastScanVec.WithLabelValues("catalog.redhat.com", image, tag).SetToCurrentTime()
	slog.Info("rh-catalog: scan complete", "image", image, "tag", tag, "total_cves", totalCVEs(counts))
}
