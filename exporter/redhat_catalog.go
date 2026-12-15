package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const rhCatalogBaseURL = "https://catalog.redhat.com/api/containers/v1"

// rhArch is the architecture scanned. The catalog publishes one image per
// architecture with the same tags; amd64 is representative and keeps the
// number of API calls low.
const rhArch = "amd64"

const rhPageSize = 100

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
		ID             string        `json:"_id"`
		FreshnessGrade []rhFreshness `json:"freshness_grades"`
		Repositories   []struct {
			Repository string `json:"repository"`
			Tags       []struct {
				Name string `json:"name"`
			} `json:"tags"`
		} `json:"repositories"`
	} `json:"data"`
}

// rhFreshness is one period of the Container Health Index: the image has
// Grade from StartDate until EndDate (open-ended when EndDate is empty).
type rhFreshness struct {
	Grade     string `json:"grade"`
	StartDate string `json:"start_date"`
	EndDate   string `json:"end_date"`
}

// rhImage is one scannable catalog image: a plain x.y.z release tag, the
// catalog image ID that carries it, and its health-index periods.
type rhImage struct {
	Tag    string
	ID     string
	Grades []rhFreshness
}

// nextDowngradeTime returns the Unix time at which the grade in effect at now
// ends and the image drops to a lower grade. ok is false when no grade applies
// or the current grade is open-ended (F cannot get worse).
func nextDowngradeTime(grades []rhFreshness, now time.Time) (ts float64, ok bool) {
	for _, g := range grades {
		start, err := time.Parse(time.RFC3339, g.StartDate)
		if err != nil || now.Before(start) || g.EndDate == "" {
			continue
		}
		end, err := time.Parse(time.RFC3339, g.EndDate)
		if err != nil || !now.Before(end) {
			continue
		}
		return float64(end.Unix()), true
	}
	return 0, false
}

// healthGradeValue returns the Container Health Index grade in effect at now
// as a number: A=1, B=2, ... F=6; 0 when no grade applies.
func healthGradeValue(grades []rhFreshness, now time.Time) float64 {
	for _, g := range grades {
		start, err := time.Parse(time.RFC3339, g.StartDate)
		if err != nil || now.Before(start) {
			continue
		}
		if g.EndDate != "" {
			end, err := time.Parse(time.RFC3339, g.EndDate)
			if err != nil || !now.Before(end) {
				continue
			}
		}
		if len(g.Grade) == 1 && g.Grade[0] >= 'A' && g.Grade[0] <= 'F' {
			return float64(g.Grade[0]-'A') + 1
		}
	}
	return 0
}

// rhVulnResponse is the partial structure for image vulnerability data.
type rhVulnResponse struct {
	Data []struct {
		CVEID            string `json:"cve_id"`
		Severity         string `json:"severity"`
		AffectedPackages []struct {
			Name string `json:"name"`
		} `json:"affected_packages"`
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

// listImages returns the plain x.y.z release images (amd64) of a catalog
// repository such as "service-interconnect/skupper-router-rhel9".
func (c *rhCatalogClient) listImages(repo string) ([]rhImage, error) {
	var out []rhImage
	seen := map[string]struct{}{}
	for page := 0; ; page++ {
		q := url.Values{}
		q.Set("filter", fmt.Sprintf("repositories.repository==%s;architecture==%s", repo, rhArch))
		q.Set("include", "data._id,data.freshness_grades,data.repositories.repository,data.repositories.tags.name")
		q.Set("page_size", fmt.Sprint(rhPageSize))
		q.Set("page", fmt.Sprint(page))
		body, err := c.get(rhCatalogBaseURL + "/images?" + q.Encode())
		if err != nil {
			return nil, err
		}
		var result rhImageListResponse
		if err := json.Unmarshal(body, &result); err != nil {
			return nil, err
		}
		for _, img := range result.Data {
			for _, r := range img.Repositories {
				if r.Repository != repo {
					continue
				}
				for _, t := range r.Tags {
					if _, dup := seen[t.Name]; dup || !semverTag.MatchString(t.Name) {
						continue
					}
					seen[t.Name] = struct{}{}
					out = append(out, rhImage{Tag: t.Name, ID: img.ID, Grades: img.FreshnessGrade})
				}
			}
		}
		if len(result.Data) < rhPageSize {
			return out, nil
		}
	}
}

// vulnerabilities returns CVE data for a given catalog image ID.
func (c *rhCatalogClient) vulnerabilities(id string) (*rhVulnResponse, error) {
	const pageSize = 500
	all := &rhVulnResponse{}
	for page := 0; ; page++ {
		u := fmt.Sprintf("%s/images/id/%s/vulnerabilities?page_size=%d&page=%d",
			rhCatalogBaseURL, url.PathEscape(id), pageSize, page)
		body, err := c.get(u)
		if err != nil {
			return nil, err
		}
		var result rhVulnResponse
		if err := json.Unmarshal(body, &result); err != nil {
			return nil, err
		}
		all.Data = append(all.Data, result.Data...)
		if len(result.Data) < pageSize {
			return all, nil
		}
	}
}

// collectRHCatalogMetrics scrapes all configured Red Hat catalog images.
// Image names are full catalog repositories, e.g. "service-interconnect/skupper-router-rhel9".
func collectRHCatalogMetrics(client *rhCatalogClient, images []string) {
	for _, image := range images {
		image = strings.TrimSpace(image)
		if image == "" {
			continue
		}
		imgs, err := client.listImages(image)
		if err != nil {
			slog.Error("rh-catalog: failed to list images", "image", image, "error", err.Error())
			continue
		}
		listed := make([]string, len(imgs))
		for i, img := range imgs {
			listed[i] = img.Tag
		}
		series.listedTags("catalog.redhat.com", image, listed)
		if latest, ok := highestTag(listed); ok {
			series.gauge(imageLatestVec, "catalog.redhat.com", image, latest).Set(1)
		}
		now := time.Now()
		for _, img := range imgs {
			series.gauge(imageHealthVec, "catalog.redhat.com", image, img.Tag).Set(healthGradeValue(img.Grades, now))
			if ts, ok := nextDowngradeTime(img.Grades, now); ok {
				series.gauge(imageDowngradeVec, "catalog.redhat.com", image, img.Tag).Set(ts)
			}
			collectRHCatalogImage(client, image, img.Tag, img.ID)
		}
	}
}

func collectRHCatalogImage(client *rhCatalogClient, image, tag, id string) {
	vulns, err := client.vulnerabilities(id)
	if err != nil {
		slog.Error("rh-catalog: failed to get vulnerabilities",
			"image", image, "tag", tag, "error", err.Error())
		series.fail("catalog.redhat.com", image, tag)
		return
	}
	counts := map[string]float64{"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Unknown": 0}
	// One entry per (CVE, package): the catalog lists a CVE once per advisory
	// and architecture, so the same pair can appear several times.
	seen := map[string]struct{}{}
	for _, v := range vulns.Data {
		sev := normalizeSeverity(v.Severity)
		pkgs := map[string]struct{}{}
		for _, p := range v.AffectedPackages {
			pkgs[p.Name] = struct{}{}
		}
		if len(pkgs) == 0 {
			pkgs["unknown"] = struct{}{}
		}
		for pkg := range pkgs {
			key := v.CVEID + "\x00" + pkg
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			counts[sev]++
			series.gauge(cveInfoVec, "catalog.redhat.com", image, tag, v.CVEID, sev, pkg, tagSortKey(tag), severityRank(sev)).Set(1)
		}
	}
	for sev, count := range counts {
		series.gauge(cveTotalVec, "catalog.redhat.com", image, tag, sev).Set(count)
	}
	series.gauge(imageLastScanVec, "catalog.redhat.com", image, tag).SetToCurrentTime()
	slog.Info("rh-catalog: scan complete", "image", image, "tag", tag, "total_cves", totalCVEs(counts))
}
