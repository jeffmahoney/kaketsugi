package smash

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// TestFixtures returns a set of sample issues for testing.
func TestFixtures() []Issue {
	now := time.Now().UTC()
	hourAgo := now.Add(-1 * time.Hour)
	dayAgo := now.Add(-24 * time.Hour)

	return []Issue{
		{
			ID:       1001,
			Name:     "SUSE-SU-2026:0001",
			Severity: "important",
			State:    "new",
			Category: "security",
			Summary:  "kernel: use-after-free in netfilter",
			References: []Reference{
				{
					Name:   "CVE-2026-0001",
					URL:    "https://www.cve.org/CVERecord?id=CVE-2026-0001",
					Source: "NVD",
				},
			},
			CVSS: []CVSSEntry{
				{
					ID:           1,
					Score:        7.8,
					Vector:       "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
					RatingAgency: "SUSE",
					Version:      "3.1",
				},
			},
			AffectedPackages: []AffectedPackage{
				{ID: 1, Package: fs("kernel-source"), Product: fs("SLE-15-SP6")},
				{ID: 2, Package: fs("kernel-source"), Product: fs("SLE-15-SP5")},
			},
			CreationDate: &dayAgo,
			ModifiedDate: &hourAgo,
		},
		{
			ID:       1002,
			Name:     "SUSE-SU-2026:0002",
			Severity: "moderate",
			State:    "analysis",
			Category: "security",
			Summary:  "glibc: buffer overflow in iconv",
			References: []Reference{
				{
					Name:   "CVE-2026-0002",
					URL:    "https://www.cve.org/CVERecord?id=CVE-2026-0002",
					Source: "NVD",
				},
			},
			CVSS: []CVSSEntry{
				{
					ID:           2,
					Score:        5.5,
					Vector:       "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H",
					RatingAgency: "SUSE",
					Version:      "3.1",
				},
			},
			AffectedPackages: []AffectedPackage{
				{ID: 3, Package: fs("glibc"), Product: fs("SLE-15-SP6")},
			},
			CreationDate: &dayAgo,
			ModifiedDate: &now,
		},
		{
			ID:       1003,
			Name:     "SUSE-SU-2026:0003",
			Severity: "important",
			State:    "resolved",
			Category: "security",
			Summary:  "openssl: timing side-channel in RSA",
			References: []Reference{
				{
					Name:   "CVE-2026-0003",
					URL:    "https://www.cve.org/CVERecord?id=CVE-2026-0003",
					Source: "NVD",
				},
			},
			CreationDate: &dayAgo,
			ModifiedDate: &now,
		},
	}
}

// StartTestServer starts an httptest server that serves SMASH API
// fixture data. Returns the server and a connected Client.
func StartTestServer(t *testing.T) (*httptest.Server, *Client) {
	t.Helper()
	fixtures := TestFixtures()

	mux := http.NewServeMux()

	mux.HandleFunc("GET /api/issues/", func(w http.ResponseWriter, r *http.Request) {
		// Filter by category if provided.
		category := r.URL.Query().Get("category")
		var filtered []Issue
		for _, issue := range fixtures {
			if category != "" && issue.Category != category {
				continue
			}
			filtered = append(filtered, issue)
		}

		resp := PaginatedResponse[Issue]{
			Count:   len(filtered),
			Results: filtered,
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})

	mux.HandleFunc("GET /api/issues/{id}/", func(w http.ResponseWriter, r *http.Request) {
		idStr := r.PathValue("id")
		for _, issue := range fixtures {
			if fmt.Sprintf("%d", issue.ID) == idStr {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(issue)
				return
			}
		}
		http.NotFound(w, r)
	})

	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	client := NewClient(Config{
		BaseURL: srv.URL,
		Token:   "test-token",
	})

	return srv, client
}

func fs(s string) *FlexString { return &FlexString{Value: s} }
