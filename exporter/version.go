package main

import (
	"fmt"
	"regexp"
	"strconv"
)

// semverParts splits a plain x.y.z tag into numbers.
// ok is false when the tag is not x.y.z.
func semverParts(tag string) (parts [3]int, ok bool) {
	if !semverTag.MatchString(tag) {
		return parts, false
	}
	start, idx := 0, 0
	for i := 0; i <= len(tag); i++ {
		if i == len(tag) || tag[i] == '.' {
			n, err := strconv.Atoi(tag[start:i])
			if err != nil {
				return parts, false
			}
			parts[idx] = n
			idx++
			start = i + 1
		}
	}
	return parts, true
}

// highestTag returns the highest x.y.z tag (numeric comparison, so 2.10.0 >
// 2.9.0). ok is false when there is no x.y.z tag.
func highestTag(tags []string) (best string, ok bool) {
	var bestParts [3]int
	for _, t := range tags {
		p, valid := semverParts(t)
		if !valid {
			continue
		}
		if !ok || p[0] > bestParts[0] ||
			(p[0] == bestParts[0] && (p[1] > bestParts[1] ||
				(p[1] == bestParts[1] && p[2] > bestParts[2]))) {
			best, bestParts, ok = t, p, true
		}
	}
	return best, ok
}

var leadingSemver = regexp.MustCompile(`^v?(\d+)\.(\d+)\.(\d+)`)

// tagSortKey returns a zero-padded key (e.g. "002.010.000") for the leading
// x.y.z of a tag, so tags sort correctly as plain strings (2.10.0 > 2.9.0).
// Tags without a leading x.y.z get "000.000.000".
func tagSortKey(tag string) string {
	m := leadingSemver.FindStringSubmatch(tag)
	if m == nil {
		return "000.000.000"
	}
	n := func(s string) int { v, _ := strconv.Atoi(s); return v }
	return fmt.Sprintf("%03d.%03d.%03d", n(m[1]), n(m[2]), n(m[3]))
}

// severityRank orders canonical severities for display:
// Critical > High > Unknown > Medium > Low.
func severityRank(sev string) string {
	switch sev {
	case "Critical":
		return "0"
	case "High":
		return "1"
	case "Medium":
		return "3"
	case "Low":
		return "4"
	default: // Unknown
		return "2"
	}
}
