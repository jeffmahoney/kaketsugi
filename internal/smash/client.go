// Package smash provides a Go client for the SMASH REST API.
// It covers the subset of the API needed by the Kaketsugi monitor stage:
// listing and polling security issues by modification date.
package smash

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// Client is a SMASH API client.
type Client struct {
	baseURL    string
	httpClient *http.Client
	token      string
}

// Config holds SMASH client configuration.
type Config struct {
	// BaseURL is the SMASH API root (e.g., "https://smash.suse.internal").
	BaseURL string

	// Token is the API authentication token.
	Token string

	// HTTPClient is an optional custom HTTP client. If nil, a default
	// client with a 30-second timeout is used.
	HTTPClient *http.Client
}

// NewClient creates a new SMASH API client.
func NewClient(cfg Config) *Client {
	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	return &Client{
		baseURL:    cfg.BaseURL,
		httpClient: httpClient,
		token:      cfg.Token,
	}
}

// --- API response types ---

// PaginatedResponse wraps a paginated SMASH API response.
type PaginatedResponse[T any] struct {
	Count    int     `json:"count"`
	Next     *string `json:"next"`
	Previous *string `json:"previous"`
	Results  []T     `json:"results"`
}

// Issue represents a V1Issue from the SMASH API.
type Issue struct {
	ID               int               `json:"id"`
	Name             string            `json:"name"`
	Severity         string            `json:"severity"`
	State            string            `json:"state"`
	Category         string            `json:"category"`
	UIURL            string            `json:"ui_url"`
	User             *string           `json:"user"`
	Summary          string            `json:"summary"`
	Description      string            `json:"description"`
	CreationDate     *time.Time        `json:"creation_date"`
	ModifiedDate     *time.Time        `json:"modified_date"`
	References       []Reference       `json:"references"`
	CVSS             []CVSSEntry       `json:"cvss"`
	AffectedPackages []AffectedPackage `json:"affected_packages"`
	URL              string            `json:"url"`
}

// Reference is a CVE or bug reference attached to an issue.
type Reference struct {
	Name   string `json:"name"`
	URL    string `json:"url"`
	Source string `json:"source"`
}

// CVSSEntry is a CVSS score record.
type CVSSEntry struct {
	ID           int         `json:"id"`
	Score        float64     `json:"score"`
	Vector       string      `json:"vector"`
	Reference    *string     `json:"reference"`
	RatingAgency string      `json:"rating_agency"`
	Version      json.Number `json:"version"`
	Source       *string     `json:"source"`
	ReferenceURL *string     `json:"reference_url"`
}

// AffectedPackage describes a package/product affected by an issue.
// Fields use FlexString because the SMASH API may return these as
// either plain strings or nested objects with a "name" field,
// depending on the serializer configuration.
type AffectedPackage struct {
	ID         int         `json:"id"`
	Package    *FlexString `json:"package"`
	Codestream *FlexString `json:"codestream"`
	Product    *FlexString `json:"product"`
	Relation   *FlexString `json:"relation"`
}

// FlexString handles JSON values that may be either a string or an
// object with a "name" field. Both unmarshal to a plain string.
type FlexString struct {
	Value string
}

func (f *FlexString) String() string {
	if f == nil {
		return ""
	}
	return f.Value
}

func (f *FlexString) UnmarshalJSON(data []byte) error {
	// Try string first.
	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		f.Value = s
		return nil
	}

	// Try object with "name" field.
	var obj struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(data, &obj); err == nil {
		f.Value = obj.Name
		return nil
	}

	// Try null.
	if string(data) == "null" {
		f.Value = ""
		return nil
	}

	return fmt.Errorf(
		"FlexString: cannot unmarshal %s", string(data),
	)
}

func (f FlexString) MarshalJSON() ([]byte, error) {
	return json.Marshal(f.Value)
}

// --- Query parameters ---

// IssueQuery holds query parameters for listing issues.
type IssueQuery struct {
	Category            string
	Severity            string
	State               string
	MinModificationDate *time.Time
	MinCreationDate     *time.Time
	Reference           string
	Package             string
	Ordering            string
	Page                int
	PageSize            int
}

func (q IssueQuery) params() url.Values {
	v := url.Values{}
	if q.Category != "" {
		v.Set("category", q.Category)
	}
	if q.Severity != "" {
		v.Set("severity", q.Severity)
	}
	if q.State != "" {
		v.Set("state", q.State)
	}
	if q.MinModificationDate != nil {
		v.Set("min_modification_date",
			q.MinModificationDate.Format(time.RFC3339))
	}
	if q.MinCreationDate != nil {
		v.Set("min_creation_date",
			q.MinCreationDate.Format(time.RFC3339))
	}
	if q.Reference != "" {
		v.Set("reference", q.Reference)
	}
	if q.Package != "" {
		v.Set("package", q.Package)
	}
	if q.Ordering != "" {
		v.Set("ordering", q.Ordering)
	}
	if q.Page > 0 {
		v.Set("page", strconv.Itoa(q.Page))
	}
	if q.PageSize > 0 {
		v.Set("page_size", strconv.Itoa(q.PageSize))
	}
	return v
}

// --- Client methods ---

// ListIssues retrieves a paginated list of issues matching the query.
func (c *Client) ListIssues(ctx context.Context, q IssueQuery) (*PaginatedResponse[Issue], error) {
	endpoint := fmt.Sprintf("%s/api/issues/", c.baseURL)
	if params := q.params().Encode(); params != "" {
		endpoint += "?" + params
	}
	return doGet[PaginatedResponse[Issue]](ctx, c, endpoint)
}

// GetIssue retrieves a single issue by ID.
func (c *Client) GetIssue(ctx context.Context, id int) (*Issue, error) {
	endpoint := fmt.Sprintf("%s/api/issues/%d/", c.baseURL, id)
	return doGet[Issue](ctx, c, endpoint)
}

// ListAllIssues retrieves all issues matching the query, handling
// pagination automatically. Use with caution on large result sets.
func (c *Client) ListAllIssues(ctx context.Context, q IssueQuery) ([]Issue, error) {
	var all []Issue
	q.Page = 1
	if q.PageSize == 0 {
		q.PageSize = 100
	}

	for {
		resp, err := c.ListIssues(ctx, q)
		if err != nil {
			return all, err
		}
		all = append(all, resp.Results...)

		if resp.Next == nil {
			break
		}
		q.Page++
	}
	return all, nil
}

// GetAffectedSoftware retrieves the affected software for an issue.
func (c *Client) GetAffectedSoftware(ctx context.Context, issueID int) (*PaginatedResponse[AffectedPackage], error) {
	endpoint := fmt.Sprintf(
		"%s/api/issue/%d/affected-software/",
		c.baseURL, issueID,
	)
	return doGet[PaginatedResponse[AffectedPackage]](ctx, c, endpoint)
}

// --- HTTP helpers ---

func doGet[T any](ctx context.Context, c *Client, url string) (*T, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Token "+c.token)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request %s: %w", url, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf(
			"SMASH API %s returned %d: %s",
			url, resp.StatusCode, string(body),
		)
	}

	var result T
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return &result, nil
}
