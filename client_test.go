package guardara

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// stub stands in for the API: it answers each request with the next scripted response.
type stub struct {
	*httptest.Server
	mu        sync.Mutex
	requests  []*http.Request
	responses []response
}

type response struct {
	status int
	body   string
	header map[string]string
}

func newStub(t *testing.T, responses ...response) *stub {
	t.Helper()
	s := &stub{responses: responses}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.requests = append(s.requests, r)
		if len(s.responses) == 0 {
			t.Errorf("no response left for %s", r.URL)
			return
		}
		next := s.responses[0]
		s.responses = s.responses[1:]
		if next.status < 0 {
			panic(http.ErrAbortHandler) // drop the connection
		}
		for name, value := range next.header {
			w.Header().Set(name, value)
		}
		if next.status > 0 {
			w.WriteHeader(next.status)
		}
		fmt.Fprint(w, next.body)
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *stub) paths() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, r := range s.requests {
		out = append(out, r.URL.RequestURI())
	}
	return out
}

// client returns a client of the stub that records its pauses instead of taking them.
func (s *stub) client(t *testing.T, options ...Option) (*Client, *[]time.Duration) {
	t.Helper()
	c, err := New(append([]Option{WithToken("gapi_test"), WithURL(s.URL)}, options...)...)
	if err != nil {
		t.Fatal(err)
	}
	var waits []time.Duration
	c.wait = func(ctx context.Context, d time.Duration) error {
		waits = append(waits, d)
		return ctx.Err()
	}
	return c, &waits
}

func equal[T comparable](t *testing.T, got, want []T) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
}

func TestSendsTheTokenAndNamesItself(t *testing.T) {
	s := newStub(t, response{body: `{"organization_id":1,"token_id":2,"scopes":["findings:read"]}`})
	c, _ := s.client(t, WithUserAgent("my-tool/1.0"))
	token, err := c.Token(t.Context())
	if err != nil || token.OrganizationID != 1 || token.Scopes[0] != "findings:read" {
		t.Fatalf("got %+v, %v", token, err)
	}
	equal(t, s.paths(), []string{"/api/v1"})
	if got := s.requests[0].Header.Get("Authorization"); got != "Bearer gapi_test" {
		t.Errorf("Authorization: %q", got)
	}
	if got := s.requests[0].UserAgent(); got != "my-tool/1.0 guardara-go/"+Version {
		t.Errorf("User-Agent: %q", got)
	}
}

func TestReadsTheEnvironment(t *testing.T) {
	s := newStub(t, response{body: `{}`})
	t.Setenv("GUARDARA_API_TOKEN", " gapi_env\n")
	t.Setenv("GUARDARA_URL", s.URL+"/")
	c, err := New()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Token(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := s.requests[0].Header.Get("Authorization"); got != "Bearer gapi_env" {
		t.Errorf("Authorization: %q", got)
	}
}

func TestChecksItsSettings(t *testing.T) {
	t.Setenv("GUARDARA_API_TOKEN", "")
	t.Setenv("GUARDARA_URL", "")
	for want, options := range map[string][]Option{
		"GUARDARA_API_TOKEN":     nil,
		"character no token has": {WithToken("gapi_a\r\nX-Other: 1")},
		"start with https://":    {WithToken("gapi_a"), WithURL("http://www.guardara.ai")},
		`not "www.guardara.ai"`:  {WithToken("gapi_a"), WithURL("www.guardara.ai")},
	} {
		if _, err := New(options...); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("got %v, want %q", err, want)
		}
	}
	for _, address := range []string{"https://example.com", "https://example.com/", "https://example.com/api/v1/"} {
		c, err := New(WithToken("gapi_a"), WithURL(address))
		if err != nil || c.base != "https://example.com/api/v1" {
			t.Errorf("%s: %v, %v", address, c, err)
		}
	}
	if c, err := New(WithToken("gapi_a")); err != nil || c.base != "https://www.guardara.ai/api/v1" {
		t.Errorf("default: %v, %v", c, err)
	}
}

// Someone who has a token for each organization must not get another one's data for a missing token.
func TestAnEmptyTokenIsNotReplacedByTheEnvironment(t *testing.T) {
	t.Setenv("GUARDARA_API_TOKEN", "gapi_other")
	for _, token := range []string{"", " \n"} {
		if _, err := New(WithToken(token)); err == nil || !strings.Contains(err.Error(), "no API token") {
			t.Errorf("%q: got %v", token, err)
		}
	}
}

func TestKeepsTheTokenOutOfWhatItPrints(t *testing.T) {
	c, err := New(WithToken("gapi_secret"), WithURL("https://example.com"))
	if err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		for _, v := range []any{c, *c} {
			if printed := fmt.Sprintf(format, v); strings.Contains(printed, "secret") {
				t.Errorf("%s prints %s", format, printed)
			}
		}
	}
}

func TestLoopsOverEveryPage(t *testing.T) {
	s := newStub(t,
		response{body: `{"data":[{"id":1},{"id":2}],"next_cursor":"2"}`},
		response{body: `{"data":[{"id":3}],"next_cursor":null}`},
		response{body: `{"data":[{"id":1}],"next_cursor":null}`},
	)
	c, _ := s.client(t)
	list := c.Findings(FindingsFilter{Status: FindingStatusOpen, MinRisk: Ptr(0)}).PageSize(2)
	read := func() (ids []int64) {
		for finding, err := range list.All(t.Context()) {
			if err != nil {
				t.Fatal(err)
			}
			ids = append(ids, finding.ID)
		}
		return ids
	}
	equal(t, s.paths(), nil)
	equal(t, read(), []int64{1, 2, 3})
	equal(t, s.paths(), []string{
		"/api/v1/findings?limit=2&min_risk=0&status=open",
		"/api/v1/findings?after=2&limit=2&min_risk=0&status=open",
	})
	equal(t, read(), []int64{1}) // a second loop starts again from the first page
	equal(t, s.paths()[2:], s.paths()[:1])
}

func TestCarriesOnFromASavedCursor(t *testing.T) {
	s := newStub(t, response{body: `{"data":[{"id":8}],"next_cursor":"8"}`}, response{body: `{"data":[],"next_cursor":null}`})
	c, _ := s.client(t)
	var cursors []string
	for page, err := range c.CloudChecks(CloudChecksFilter{}).After("7").PageSize(1).Pages(t.Context()) {
		if err != nil {
			t.Fatal(err)
		}
		if page.NextCursor != nil {
			cursors = append(cursors, *page.NextCursor)
		}
	}
	equal(t, cursors, []string{"8"})
	equal(t, s.paths(), []string{"/api/v1/cloud-checks?after=7&limit=1", "/api/v1/cloud-checks?after=8&limit=1"})
}

func TestTakesOnlyWhatItNeeds(t *testing.T) {
	s := newStub(t,
		response{body: `{"data":[{"id":1},{"id":2},{"id":3}],"next_cursor":"3"}`},
		response{body: `{"data":[{"id":1},{"id":2}],"next_cursor":"2"}`},
		response{body: `{"data":[{"id":3},{"id":4}],"next_cursor":"4"}`},
	)
	c, _ := s.client(t)
	for _, size := range []int{500, 2} {
		got, err := c.Issues(IssuesFilter{}).PageSize(size).Take(t.Context(), 3)
		if err != nil || len(got) != 3 || got[2].ID != 3 {
			t.Fatalf("got %d issues, %v", len(got), err)
		}
	}
	equal(t, s.paths(), []string{"/api/v1/issues?limit=3", "/api/v1/issues?limit=2", "/api/v1/issues?after=2&limit=2"})
	if got, err := c.Issues(IssuesFilter{}).Take(t.Context(), 0); got != nil || err != nil {
		t.Errorf("got %v, %v", got, err)
	}
}

func TestChecksThePageSize(t *testing.T) {
	c, _ := newStub(t).client(t)
	for _, size := range []int{-1, 0, 501, math.MaxInt} {
		if _, err := c.SBOMs(SBOMsFilter{}).PageSize(size).Take(t.Context(), math.MaxInt); err == nil {
			t.Errorf("page size %d was accepted", size)
		}
	}
}

func TestWritesFiltersTheWayTheAPIReadsThem(t *testing.T) {
	none := response{body: `{"data":[],"next_cursor":null}`}
	s := newStub(t, none, none, none)
	c, _ := s.client(t)
	noon := time.Date(2026, 12, 1, 12, 0, 0, 0, time.FixedZone("", 2*60*60))
	_, a := c.Issues(IssuesFilter{Overdue: Ptr(true), UpdatedSince: noon}).Take(t.Context(), 1)
	_, b := c.Issues(IssuesFilter{Overdue: Ptr(false)}).Take(t.Context(), 1)
	_, d := c.SBOMs(SBOMsFilter{Name: "registry.example.com/app:1.4"}).Take(t.Context(), 1)
	if err := errors.Join(a, b, d); err != nil {
		t.Fatal(err)
	}
	equal(t, s.paths(), []string{
		"/api/v1/issues?limit=1&overdue=true&updated_since=2026-12-01T10%3A00%3A00Z",
		"/api/v1/issues?limit=1&overdue=false",
		"/api/v1/sboms?limit=1&name=registry.example.com%2Fapp%3A1.4",
	})
}

func TestReadsWhatIsNotPaged(t *testing.T) {
	s := newStub(t,
		response{body: `{"data":[{"key":"a","severity":"critical","links":[{"open":{"high":2}}]}]}`},
		response{body: `{"total":9,"data":[{"key":"b"}]}`},
		response{body: `{"data":[{"framework":"cis:aws","posture":null}]}`},
		response{body: `{"id":5,"os":null,"packages":[{"name":"openssl"}]}`},
		response{body: `{"bomFormat":"CycloneDX"}`},
	)
	c, _ := s.client(t)
	paths, err := c.AttackPaths(t.Context(), AttackPathsFilter{Status: FindingStatusOpen, SourceID: 4})
	if err != nil || paths[0].Severity != SeverityCritical || paths[0].Links[0].Open[SeverityHigh] != 2 {
		t.Errorf("attack paths: %+v, %v", paths, err)
	}
	if fixes, err := c.Fixes(t.Context(), FixesFilter{}); err != nil || fixes.Total != 9 || fixes.Data[0].Key != "b" {
		t.Errorf("fixes: %+v, %v", fixes, err)
	}
	standing, err := c.Compliance(t.Context(), ComplianceFilter{Framework: "cis:aws"})
	if err != nil || standing[0].Posture != nil {
		t.Errorf("compliance: %+v, %v", standing, err)
	}
	if sbom, err := c.SBOM(t.Context(), 5); err != nil || sbom.ID != 5 || sbom.OS != nil || sbom.Packages[0].Name != "openssl" {
		t.Errorf("SBOM: %+v, %v", sbom, err)
	}
	if document, err := c.SBOMDocument(t.Context(), 5, "cyclonedx"); err != nil || string(document) != `{"bomFormat":"CycloneDX"}` {
		t.Errorf("document: %s, %v", document, err)
	}
	equal(t, s.paths(), []string{
		"/api/v1/attack-paths?source_id=4&status=open",
		"/api/v1/attack-paths/fixes",
		"/api/v1/compliance?framework=cis%3Aaws",
		"/api/v1/sboms/5",
		"/api/v1/sboms/5?format=cyclonedx",
	})
}

func TestSaysWhatTheAPISaid(t *testing.T) {
	s := newStub(t, response{status: 403, body: `{"error":"this token does not have the sboms:read scope"}`}, response{status: 404, body: `<html>`})
	c, waits := s.client(t)
	_, err := c.SBOM(t.Context(), 1)
	var failure *APIError
	if !errors.As(err, &failure) || failure.Status != 403 || err.Error() != "guardara: this token does not have the sboms:read scope (HTTP 403)" {
		t.Errorf("got %v", err)
	}
	if _, err := c.Token(t.Context()); err == nil || err.Error() != "guardara: Not Found (HTTP 404)" {
		t.Errorf("got %v", err)
	}
	if len(*waits) != 0 {
		t.Error("an error that will not change was tried again")
	}
}

func TestTriesAgain(t *testing.T) {
	s := newStub(t,
		response{status: 429, body: `{"error":"slow down"}`, header: map[string]string{"Retry-After": "21"}},
		response{status: 503, body: `{"error":"the database is unavailable"}`},
		response{status: -1},
		response{body: `{"token_id":7}`},
	)
	// Go retries a request itself when a reused connection drops, so use a new one each time.
	c, waits := s.client(t, WithHTTPClient(&http.Client{Transport: &http.Transport{DisableKeepAlives: true}}))
	token, err := c.Token(t.Context())
	if err != nil || token.TokenID != 7 {
		t.Fatalf("got %+v, %v", token, err)
	}
	if w := *waits; len(w) != 3 || w[0] != 21*time.Second || w[1] < 700*time.Millisecond || w[1] > 1300*time.Millisecond || w[2] <= w[1] {
		t.Errorf("waited %v", *waits)
	}
}

func TestGivesUpAfterTheLastTry(t *testing.T) {
	down := response{status: 503, body: `{"error":"the database is unavailable"}`}
	s := newStub(t, down, down, down)
	c, waits := s.client(t, WithMaxRetries(2))
	if _, err := c.Token(t.Context()); err == nil || !strings.Contains(err.Error(), "database is unavailable") {
		t.Errorf("got %v", err)
	}
	if len(*waits) != 2 {
		t.Errorf("waited %d times", len(*waits))
	}
}

func TestWaitsAMinuteAtMost(t *testing.T) {
	s := newStub(t, slices.Repeat([]response{{status: 503, body: `{}`}}, 71)...)
	c, waits := s.client(t, WithMaxRetries(70))
	if _, err := c.Token(t.Context()); err == nil {
		t.Error("the error was lost")
	}
	for _, w := range (*waits)[7:] {
		if w < 45*time.Second || w > time.Minute {
			t.Fatalf("waited %v", *waits)
		}
	}
}

func TestStopsWhenTheContextEnds(t *testing.T) {
	s := newStub(t, response{status: 503, body: `{}`})
	c, _ := s.client(t)
	c.wait = wait
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if _, err := c.Token(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("got %v", err)
	}
}

func TestAnErrorEndsTheLoop(t *testing.T) {
	s := newStub(t, response{body: `{"data":[{"id":1}],"next_cursor":"1"}`}, response{status: 401, body: `{"error":"revoked"}`})
	c, _ := s.client(t)
	var ids []int64
	var last error
	for finding, err := range c.Findings(FindingsFilter{}).All(t.Context()) {
		if last = err; err == nil {
			ids = append(ids, finding.ID)
		}
	}
	if equal(t, ids, []int64{1}); last == nil {
		t.Error("the error was lost")
	}
}

func TestNeverFollowsARedirectWithTheToken(t *testing.T) {
	other := newStub(t)
	s := newStub(t, response{status: 302, header: map[string]string{"Location": other.URL}}, response{status: 302, header: map[string]string{"Location": other.URL}})
	for _, options := range [][]Option{nil, {WithHTTPClient(http.DefaultClient)}} {
		c, _ := s.client(t, options...)
		if _, err := c.Token(t.Context()); err == nil || !strings.Contains(err.Error(), "redirected to") {
			t.Errorf("got %v", err)
		}
	}
	if len(other.requests) != 0 {
		t.Error("the token went to another host")
	}
	if http.DefaultClient.CheckRedirect != nil {
		t.Error("the caller's client was changed")
	}
}
