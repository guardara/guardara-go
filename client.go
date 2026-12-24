// Package guardara reads your organization's findings, issues, attack paths, SBOMs and compliance
// standing from Guardara AI. The API is read-only, so nothing this package does changes your data.
//
//	client, err := guardara.New() // reads GUARDARA_API_TOKEN
//	if err != nil {
//		return err
//	}
//	critical := guardara.IssuesFilter{Severity: guardara.SeverityCritical}
//	for issue, err := range client.Issues(critical).All(ctx) {
//		if err != nil {
//			return err
//		}
//		fmt.Println(issue.Title, issue.TopFinding)
//	}
//
// Every endpoint, filter and field is described at https://api.guardara.ai.
package guardara

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Version is this package's version, as sent in User-Agent.
const Version = "0.1.0"

const (
	defaultURL  = "https://www.guardara.ai"
	largestPage = 500
	longestWait = time.Minute
)

// Client reads from the API. It is safe for concurrent use.
type Client struct {
	base       string
	token      string
	userAgent  string
	maxRetries int
	http       http.Client
	wait       func(context.Context, time.Duration) error
}

// Option changes a setting of a new Client.
type Option func(*Client)

// WithToken sets the API token, from Settings → API in Guardara AI. Without it, New reads the
// GUARDARA_API_TOKEN environment variable.
func WithToken(token string) Option { return func(c *Client) { c.token = token } }

// WithURL sets Guardara AI's address. Without it, New reads GUARDARA_URL, and then uses
// https://www.guardara.ai.
func WithURL(address string) Option { return func(c *Client) { c.base = address } }

// WithHTTPClient makes requests with a copy of your client, for its transport and timeout. It
// does not follow redirects, so that the token goes to Guardara AI alone. The default client
// waits 30 seconds for an answer.
func WithHTTPClient(client *http.Client) Option { return func(c *Client) { c.http = *client } }

// WithMaxRetries sets how often a request is tried again after a rate limit, a server error or a
// lost connection. The default is 4.
func WithMaxRetries(n int) Option { return func(c *Client) { c.maxRetries = n } }

// WithUserAgent names your program in User-Agent, before this package.
func WithUserAgent(name string) Option {
	return func(c *Client) { c.userAgent = name + " " + c.userAgent }
}

// New returns a client.
func New(options ...Option) (*Client, error) {
	c := &Client{
		token:      os.Getenv("GUARDARA_API_TOKEN"),
		userAgent:  "guardara-go/" + Version,
		maxRetries: 4,
		http:       http.Client{Timeout: 30 * time.Second},
		wait:       wait,
	}
	for _, option := range options {
		option(c)
	}
	c.http.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	c.token = strings.TrimSpace(c.token)
	if c.token == "" {
		return nil, errors.New("guardara: no API token: use WithToken, or set GUARDARA_API_TOKEN")
	}
	if !visible.MatchString(c.token) {
		return nil, errors.New("guardara: the API token has a space or another character no token has")
	}
	address := cmp.Or(c.base, os.Getenv("GUARDARA_URL"), defaultURL)
	parsed, err := url.Parse(address)
	if err != nil || parsed.Host == "" || parsed.Scheme != "https" && (parsed.Scheme != "http" || !loopback(parsed.Hostname())) {
		return nil, fmt.Errorf("guardara: the URL must start with https://, not %q", address)
	}
	c.base = strings.TrimSuffix(strings.TrimRight(address, "/"), "/api/v1") + "/api/v1"
	return c, nil
}

var visible = regexp.MustCompile(`^[\x21-\x7e]+$`)

func loopback(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

// String describes the client without its token.
func (c Client) String() string { return "guardara.Client(" + c.base + ")" }

// GoString is String, so that %#v does not print the token either.
func (c Client) GoString() string { return c.String() }

// Ptr returns a pointer to v, for the filters where zero is a value of its own.
func Ptr[T any](v T) *T { return &v }

// Token tells which organization the token belongs to, and what it can read.
func (c *Client) Token(ctx context.Context) (*Token, error) {
	return get[*Token](ctx, c, "", nil)
}

// Findings lists what Guardara Sensor found: open, suppressed and resolved, unless the filter
// has a status.
func (c *Client) Findings(filter FindingsFilter) Pages[Finding] {
	return pages[Finding](c, "/findings", query{
		"status":        string(filter.Status),
		"severity":      string(filter.Severity),
		"domain":        filter.Domain,
		"source_id":     number(filter.SourceID),
		"min_risk":      optional(filter.MinRisk),
		"updated_since": moment(filter.UpdatedSince),
	})
}

// CloudChecks lists the results of the checks on connected cloud accounts, passes included.
func (c *Client) CloudChecks(filter CloudChecksFilter) Pages[CloudCheck] {
	return pages[CloudCheck](c, "/cloud-checks", query{
		"status":        filter.Status,
		"provider":      filter.Provider,
		"severity":      string(filter.Severity),
		"updated_since": moment(filter.UpdatedSince),
	})
}

// Issues lists findings grouped by the thing to fix: open ones, unless the filter asks for
// resolved.
func (c *Client) Issues(filter IssuesFilter) Pages[Issue] {
	return pages[Issue](c, "/issues", query{
		"status":        filter.Status,
		"severity":      string(filter.Severity),
		"overdue":       optional(filter.Overdue),
		"updated_since": moment(filter.UpdatedSince),
	})
}

// AttackPaths returns up to 200 attack paths, most severe first.
func (c *Client) AttackPaths(ctx context.Context, filter AttackPathsFilter) ([]AttackPath, error) {
	return list[AttackPath](ctx, c, "/attack-paths", query{
		"status":    string(filter.Status),
		"source_id": number(filter.SourceID),
	})
}

// Fixes returns up to 25 changes that break the most attack paths, best first, and how many
// there are.
func (c *Client) Fixes(ctx context.Context, filter FixesFilter) (*Fixes, error) {
	return get[*Fixes](ctx, c, "/attack-paths/fixes", query{"source_id": number(filter.SourceID)})
}

// SBOMs lists the SBOMs your pipelines sent.
func (c *Client) SBOMs(filter SBOMsFilter) Pages[SBOM] {
	return pages[SBOM](c, "/sboms", query{"name": filter.Name, "image_digest": filter.ImageDigest})
}

// SBOM returns one SBOM with its packages.
func (c *Client) SBOM(ctx context.Context, id int64) (*SBOMDetail, error) {
	return get[*SBOMDetail](ctx, c, "/sboms/"+strconv.FormatInt(id, 10), nil)
}

// SBOMDocument returns one SBOM as a CycloneDX 1.6 ("cyclonedx") or SPDX 2.3 ("spdx") document.
func (c *Client) SBOMDocument(ctx context.Context, id int64, format string) (json.RawMessage, error) {
	return get[json.RawMessage](ctx, c, "/sboms/"+strconv.FormatInt(id, 10), query{"format": format})
}

// Compliance returns where your organization stands on each framework.
func (c *Client) Compliance(ctx context.Context, filter ComplianceFilter) ([]FrameworkStanding, error) {
	return list[FrameworkStanding](ctx, c, "/compliance", query{"framework": filter.Framework})
}

// APIError is an error the API answered with. Get it from another error with errors.As.
type APIError struct {
	// Status is the HTTP status: 400, 401, 403, 404, 429, 500 or 503.
	Status int
	// Message is what the API said went wrong.
	Message string
	// RetryAfter is how long the API asked to wait, after a 429.
	RetryAfter time.Duration
}

func (e *APIError) Error() string {
	return fmt.Sprintf("guardara: %s (HTTP %d)", e.Message, e.Status)
}

// query holds a request's parameters. An empty one is not sent.
type query map[string]string

func number(n int64) string {
	if n == 0 {
		return ""
	}
	return strconv.FormatInt(n, 10)
}

func optional[T int | bool](v *T) string {
	if v == nil {
		return ""
	}
	return fmt.Sprint(*v)
}

func moment(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

func list[T any](ctx context.Context, c *Client, path string, params query) ([]T, error) {
	answer, err := get[Page[T]](ctx, c, path, params)
	return answer.Data, err
}

// get asks for a path, again if the answer is one that may change, and decodes the answer.
func get[T any](ctx context.Context, c *Client, path string, params query) (T, error) {
	values := url.Values{}
	for name, value := range params {
		if value != "" {
			values.Set(name, value)
		}
	}
	address := c.base + path
	if len(values) > 0 {
		address += "?" + values.Encode()
	}
	for attempt := 0; ; attempt++ {
		var answer T
		err := c.once(ctx, address, &answer)
		if err == nil {
			return answer, nil
		}
		var none T
		if ctx.Err() != nil {
			return none, ctx.Err()
		}
		var failure *APIError
		answered := errors.As(err, &failure)
		if attempt >= c.maxRetries || answered && !retried(failure.Status) {
			return none, err
		}
		pause := time.Duration(float64(500*time.Millisecond<<min(attempt, 7)) * (0.75 + rand.Float64()/2))
		if answered && failure.RetryAfter > 0 {
			pause = failure.RetryAfter
		}
		if err := c.wait(ctx, min(pause, longestWait)); err != nil {
			return none, err
		}
	}
}

func retried(status int) bool {
	switch status {
	case http.StatusTooManyRequests, http.StatusInternalServerError, http.StatusBadGateway,
		http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	}
	return false
}

func (c *Client) once(ctx context.Context, address string, answer any) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+c.token)
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", c.userAgent)
	response, err := c.http.Do(request)
	if err != nil {
		return fmt.Errorf("guardara: could not reach the API: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return apiError(response)
	}
	if err := json.NewDecoder(response.Body).Decode(answer); err != nil {
		return fmt.Errorf("guardara: could not read the API's answer: %w", err)
	}
	return nil
}

func apiError(response *http.Response) *APIError {
	failure := &APIError{Status: response.StatusCode, Message: http.StatusText(response.StatusCode)}
	if response.StatusCode >= 300 && response.StatusCode < 400 {
		failure.Message = "redirected to " + response.Header.Get("Location") + ": check the URL"
		return failure
	}
	var body struct {
		Error string `json:"error"`
	}
	// Something other than the API, such as a proxy, can answer without JSON.
	if json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&body) == nil && body.Error != "" {
		failure.Message = body.Error
	}
	if seconds, err := strconv.Atoi(response.Header.Get("Retry-After")); err == nil && seconds > 0 {
		failure.RetryAfter = time.Duration(seconds) * time.Second
	}
	return failure
}

func wait(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
