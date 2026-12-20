package vps4you

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type mockDNSServer struct {
	mu      sync.Mutex
	domains []Domain
	records map[int64][]DNSRecord
	nextID  int64
	token   string

	// Optional hooks for fault injection.
	getDomainsHits atomic.Int32
	rateLimitOnce  atomic.Bool
	badGatewayOnce atomic.Bool
	trailingDot    bool
	quoteTXT       bool
	server         *httptest.Server
}

func newMockDNSServer(t *testing.T, token string, domains []Domain) *mockDNSServer {
	t.Helper()
	m := &mockDNSServer{
		domains:     domains,
		records:     make(map[int64][]DNSRecord),
		nextID:      100,
		token:       token,
		trailingDot: true,
	}
	m.server = httptest.NewServer(http.HandlerFunc(m.handle))
	t.Cleanup(m.server.Close)
	return m
}

func (m *mockDNSServer) handle(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer "+m.token {
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error":      map[string]string{"code": "unauthorized", "message": "Invalid token"},
			"request_id": "req-unauth",
		})
		return
	}

	path := strings.TrimPrefix(r.URL.Path, "/api/v2/")
	switch {
	case r.Method == http.MethodGet && path == "domains":
		m.getDomainsHits.Add(1)
		if m.rateLimitOnce.CompareAndSwap(true, false) {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error":      map[string]string{"code": "rate_limited", "message": "Too many requests"},
				"request_id": "req-429",
			})
			return
		}
		if m.badGatewayOnce.CompareAndSwap(true, false) {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte("upstream down"))
			return
		}
		m.servePaginatedDomains(w, r)

	case strings.HasPrefix(path, "domains/") && strings.HasSuffix(path, "/dns") && r.Method == http.MethodGet:
		idStr := strings.TrimSuffix(strings.TrimPrefix(path, "domains/"), "/dns")
		domID, _ := strconv.ParseInt(idStr, 10, 64)
		m.servePaginatedRecords(w, r, domID)

	case strings.HasPrefix(path, "domains/") && strings.HasSuffix(path, "/dns") && r.Method == http.MethodPost:
		idStr := strings.TrimSuffix(strings.TrimPrefix(path, "domains/"), "/dns")
		domID, _ := strconv.ParseInt(idStr, 10, 64)
		var req createDNSRecordRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		m.mu.Lock()
		m.nextID++
		id := m.nextID
		name := req.Name
		if m.trailingDot && !strings.HasSuffix(name, ".") {
			name += "."
		}
		data := req.Data
		if m.quoteTXT && req.Type == "TXT" {
			data = `"` + data + `"`
		}
		rec := DNSRecord{
			ID:   id,
			Name: name,
			Type: req.Type,
			TTL:  ClampTTL(req.TTL),
			Data: data,
		}
		m.records[domID] = append(m.records[domID], rec)
		m.mu.Unlock()

		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(dnsRecordResponse{Data: rec})

	case strings.HasPrefix(path, "domains/") && strings.Contains(path, "/dns/") && r.Method == http.MethodDelete:
		rest := strings.TrimPrefix(path, "domains/")
		parts := strings.Split(rest, "/dns/")
		if len(parts) != 2 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		domID, _ := strconv.ParseInt(parts[0], 10, 64)
		recID, _ := strconv.ParseInt(parts[1], 10, 64)
		m.mu.Lock()
		list := m.records[domID]
		found := false
		out := make([]DNSRecord, 0, len(list))
		for _, rec := range list {
			if rec.ID == recID {
				found = true
				continue
			}
			out = append(out, rec)
		}
		m.records[domID] = out
		m.mu.Unlock()
		if !found {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error":      map[string]string{"code": "dns_record_not_found", "message": "Not found"},
				"request_id": "req-404",
			})
			return
		}
		w.WriteHeader(http.StatusNoContent)

	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (m *mockDNSServer) servePaginatedDomains(w http.ResponseWriter, r *http.Request) {
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	if page < 1 {
		page = 1
	}
	perPage := 2 // Force multi-page traversal in tests.
	m.mu.Lock()
	total := len(m.domains)
	totalPages := (total + perPage - 1) / perPage
	start := (page - 1) * perPage
	end := start + perPage
	if start > total {
		start = total
	}
	if end > total {
		end = total
	}
	slice := append([]Domain(nil), m.domains[start:end]...)
	m.mu.Unlock()

	_ = json.NewEncoder(w).Encode(domainsListResponse{
		Data: slice,
		Meta: paginationMeta{Page: page, PerPage: perPage, Total: total, TotalPages: totalPages},
	})
}

func (m *mockDNSServer) servePaginatedRecords(w http.ResponseWriter, r *http.Request, domID int64) {
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	if page < 1 {
		page = 1
	}
	perPage := 1 // Force multi-page traversal.
	m.mu.Lock()
	all := m.records[domID]
	total := len(all)
	totalPages := (total + perPage - 1) / perPage
	if totalPages == 0 {
		totalPages = 1
	}
	start := (page - 1) * perPage
	end := start + perPage
	if start > total {
		start = total
	}
	if end > total {
		end = total
	}
	slice := append([]DNSRecord(nil), all[start:end]...)
	m.mu.Unlock()

	_ = json.NewEncoder(w).Encode(dnsListResponse{
		Data: slice,
		Meta: paginationMeta{Page: page, PerPage: perPage, Total: total, TotalPages: totalPages},
	})
}

func TestChallengeKeyAuthAndFQDN(t *testing.T) {
	keyAuth := "token123.thumbprint456"
	sum := sha256.Sum256([]byte(keyAuth))
	want := base64.RawURLEncoding.EncodeToString(sum[:])
	if got := ChallengeKeyAuth(keyAuth); got != want {
		t.Fatalf("ChallengeKeyAuth() = %q, want %q", got, want)
	}

	cases := map[string]string{
		"example.hu":                      "_acme-challenge.example.hu.",
		"EXAMPLE.HU.":                     "_acme-challenge.example.hu.",
		"*.example.hu":                    "_acme-challenge.example.hu.",
		"*.sub.example.hu.":               "_acme-challenge.sub.example.hu.",
		"_acme-challenge.sub.example.hu.": "_acme-challenge.sub.example.hu.",
		"_acme-challenge.xn--rvz-bma.hu":  "_acme-challenge.xn--rvz-bma.hu.",
		"árvíz.hu":                        "_acme-challenge.xn--rvz-dla6d.hu.",
		"*.árvíz.hu":                      "_acme-challenge.xn--rvz-dla6d.hu.",
		"münchen.de":                      "_acme-challenge.xn--mnchen-3ya.de.",
	}
	for in, expected := range cases {
		if got := ChallengeFQDN(in); got != expected {
			t.Errorf("ChallengeFQDN(%q) = %q, want %q", in, got, expected)
		}
	}
}

func TestConfigValidationAndHTTPS(t *testing.T) {
	cfg := &Config{APIToken: "v4y_live_secret", APIURL: "http://example.com/api/v2"}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected non-HTTPS remote URL to be rejected")
	}

	cfgLocal := &Config{APIToken: "v4y_live_secret", APIURL: "http://127.0.0.1:12345/api/v2", TTL: 10}
	if err := cfgLocal.Validate(); err != nil {
		t.Fatalf("expected loopback HTTP URL to be allowed, got: %v", err)
	}
	if cfgLocal.TTL != MinTTL {
		t.Fatalf("expected TTL clamped to %d, got %d", MinTTL, cfgLocal.TTL)
	}

	cfgHigh := &Config{APIToken: "v4y_live_secret", APIURL: "https://vps4you.hu/api/v2", TTL: 999999}
	if err := cfgHigh.Validate(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfgHigh.TTL != MaxTTL {
		t.Fatalf("expected TTL clamped to %d, got %d", MaxTTL, cfgHigh.TTL)
	}

	cfgCtrl := &Config{APIToken: "v4y_live_\x00secret", APIURL: "https://vps4you.hu/api/v2"}
	if err := cfgCtrl.Validate(); err == nil {
		t.Fatal("expected control character in API token to be rejected")
	}

	cfgURLCtrl := &Config{APIToken: "v4y_live_secret", APIURL: "https://vps4you.hu/api/v2\n"}
	if err := cfgURLCtrl.Validate(); err == nil {
		t.Fatal("expected control character in API URL to be rejected")
	}
}

func TestConcurrentApexAndWildcardSafety(t *testing.T) {
	mock := newMockDNSServer(t, "v4y_live_testtoken", []Domain{
		{ID: 1, Domain: "unrelated.hu", StatusCode: 3},
		{ID: 2, Domain: "example.hu", StatusCode: 4},
		{ID: 3, Domain: "example.hu", StatusCode: 3},
		{ID: 4, Domain: "sub.example.hu", StatusCode: 3},
	})

	p, err := NewDNSProviderConfig(&Config{
		APIToken:           "v4y_live_testtoken",
		APIURL:             mock.server.URL + "/api/v2",
		TTL:                120,
		PropagationTimeout: 30 * time.Second,
		PollingInterval:    2 * time.Second,
		HTTPTimeout:        5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewDNSProviderConfig: %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(2)
		go func(n int) {
			defer wg.Done()
			if err := p.Present("example.hu", "tok", fmt.Sprintf("apex-%d", n)); err != nil {
				t.Errorf("Present apex %d: %v", n, err)
			}
		}(i)
		go func(n int) {
			defer wg.Done()
			if err := p.Present("*.example.hu", "tok", fmt.Sprintf("wild-%d", n)); err != nil {
				t.Errorf("Present wild %d: %v", n, err)
			}
		}(i)
	}
	wg.Wait()

	mock.mu.Lock()
	if got := len(mock.records[3]); got != 12 {
		t.Fatalf("expected 12 TXT records in active zone 3, got %d", got)
	}
	mock.mu.Unlock()

	// Clean up apex #0 only — all other 11 records must remain intact.
	if err := p.CleanUp("example.hu", "tok", "apex-0"); err != nil {
		t.Fatalf("CleanUp apex-0: %v", err)
	}
	mock.mu.Lock()
	if got := len(mock.records[3]); got != 11 {
		t.Fatalf("expected 11 TXT records remaining, got %d", got)
	}
	mock.mu.Unlock()

	// Clean up the rest concurrently.
	for i := 0; i < 6; i++ {
		if i > 0 {
			wg.Add(1)
			go func(n int) {
				defer wg.Done()
				if err := p.CleanUp("example.hu", "tok", fmt.Sprintf("apex-%d", n)); err != nil {
					t.Errorf("CleanUp apex %d: %v", n, err)
				}
			}(i)
		}
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			if err := p.CleanUp("*.example.hu", "tok", fmt.Sprintf("wild-%d", n)); err != nil {
				t.Errorf("CleanUp wild %d: %v", n, err)
			}
		}(i)
	}
	wg.Wait()

	mock.mu.Lock()
	remaining := len(mock.records[3])
	mock.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("expected 0 records remaining after full cleanup, got %d", remaining)
	}
}

func TestLongestSuffixAndStatelessFallbackCleanup(t *testing.T) {
	mock := newMockDNSServer(t, "v4y_live_testtoken", []Domain{
		{ID: 10, Domain: "example.hu", StatusCode: 3},
		{ID: 11, Domain: "app.example.hu", StatusCode: 3},
	})
	mock.quoteTXT = true
	mock.records[11] = []DNSRecord{
		{ID: 1, Name: "_acme-challenge.app.example.hu", Type: "TXT", TTL: 120, Data: `"keep-me"`},
		{ID: 2, Name: "_acme-challenge", Type: "TXT", TTL: 120, Data: `"delete-me"`},
	}

	p, err := NewDNSProviderConfig(&Config{
		APIToken: "v4y_live_testtoken",
		APIURL:   mock.server.URL + "/api/v2",
	})
	if err != nil {
		t.Fatalf("NewDNSProviderConfig: %v", err)
	}

	// No in-memory state: triggers GET fallback lookup with multi-page record listing.
	if err := p.CleanUpRecord("_acme-challenge.app.example.hu.", "delete-me"); err != nil {
		t.Fatalf("CleanUpRecord fallback: %v", err)
	}

	mock.mu.Lock()
	defer mock.mu.Unlock()
	if len(mock.records[11]) != 1 || mock.records[11][0].ID != 1 {
		t.Fatalf("unexpected remaining records: %+v", mock.records[11])
	}
}

func TestRetryAndErrorRedaction(t *testing.T) {
	secret := "v4y_live_supersecret123"
	mock := newMockDNSServer(t, secret, []Domain{
		{ID: 1, Domain: "example.hu", StatusCode: 3},
	})
	mock.rateLimitOnce.Store(true)
	mock.badGatewayOnce.Store(true)

	client, err := NewClient(mock.server.URL+"/api/v2", secret, 5*time.Second, true, nil)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	client.sleep = func(ctx context.Context, d time.Duration) error { return nil }

	domains, err := client.ListDomains(context.Background())
	if err != nil {
		t.Fatalf("ListDomains after retries: %v", err)
	}
	if len(domains) != 1 || mock.getDomainsHits.Load() < 3 {
		t.Fatalf("expected retries on 429 and 502, got hits=%d len=%d", mock.getDomainsHits.Load(), len(domains))
	}

	// Error redaction check.
	msg := sanitizeErrorString("failed sending bearer "+secret, secret)
	if strings.Contains(msg, secret) {
		t.Fatalf("secret leaked in sanitized error: %q", msg)
	}
}

func TestCrossOriginRedirectBlocked(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Errorf("Authorization header leaked to cross-origin target!")
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer other.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/steal", http.StatusFound)
	}))
	defer redirector.Close()

	client, err := NewClient(redirector.URL+"/api/v2", "v4y_live_secret", 5*time.Second, true, nil)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if _, err := client.ListDomains(context.Background()); err == nil {
		t.Fatal("expected cross-origin redirect to be blocked")
	}
}

func TestInactiveSubdomainDoesNotShadowActiveParentAndIDNMatches(t *testing.T) {
	mock := newMockDNSServer(t, "v4y_live_testtoken", []Domain{
		{ID: 1, Domain: "example.hu", StatusCode: 3},
		{ID: 2, Domain: "suspended.example.hu", StatusCode: 4},
		{ID: 3, Domain: "árvíz.hu", StatusCode: 3},
	})
	client, err := NewClient(mock.server.URL+"/api/v2", "v4y_live_testtoken", 5*time.Second, true, nil)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	zone, err := client.FindZone(context.Background(), "_acme-challenge.suspended.example.hu.")
	if err != nil {
		t.Fatalf("FindZone: %v", err)
	}
	if zone.ID != 1 {
		t.Fatalf("expected active parent zone 1, got %+v", zone)
	}

	idnZone, err := client.FindZone(context.Background(), "_acme-challenge.xn--rvz-dla6d.hu.")
	if err != nil {
		t.Fatalf("FindZone IDN: %v", err)
	}
	if idnZone.ID != 3 || idnZone.Domain != "xn--rvz-dla6d.hu" {
		t.Fatalf("unexpected IDN zone: %+v", idnZone)
	}
}

func TestRedactionAcrossTruncationBoundary(t *testing.T) {
	secret := "v4y_live_boundary_secret_123456"
	raw := []byte(strings.Repeat("x", 245) + secret + " tail")
	err := parseAPIError(500, raw, secret)
	if strings.Contains(err.Error(), "v4y_live_boundary") {
		t.Fatalf("partial secret leaked across truncation boundary: %s", err.Error())
	}
	bearerErr := parseAPIError(500, []byte("proxy echoed Bearer other_token_xyz"), secret)
	if strings.Contains(bearerErr.Error(), "other_token_xyz") {
		t.Fatalf("bearer value leaked in error: %s", bearerErr.Error())
	}
}
