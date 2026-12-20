package vps4you

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	maxResponseBytes = 2 << 20 // 2 MiB
	maxErrorMsgBytes = 512
	maxRetries       = 3
	maxRetryDelay    = 15 * time.Second
	baseRetryDelay   = 500 * time.Millisecond
	pageSize         = 100
	maxPages         = 1000
	userAgent        = "vps4you-lego-provider/1.0"
)

var bearerPattern = regexp.MustCompile(`(?i)\bbearer\s+\S+`)

// Domain represents a domain returned by GET /api/v2/domains.
type Domain struct {
	ID         int64  `json:"id"`
	Domain     string `json:"domain"`
	TLD        string `json:"tld"`
	StatusCode int    `json:"status_code"`
	Status     string `json:"status"`
}

// DNSRecord represents a record returned by /api/v2/domains/{id}/dns.
type DNSRecord struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
	Type string `json:"type"`
	Prio *int   `json:"prio,omitempty"`
	TTL  int    `json:"ttl"`
	Data string `json:"data"`
}

type paginationMeta struct {
	Page       int `json:"page"`
	PerPage    int `json:"per_page"`
	Total      int `json:"total"`
	TotalPages int `json:"total_pages"`
}

type domainsListResponse struct {
	Data []Domain       `json:"data"`
	Meta paginationMeta `json:"meta"`
}

type dnsListResponse struct {
	Data []DNSRecord    `json:"data"`
	Meta paginationMeta `json:"meta"`
}

type dnsRecordResponse struct {
	Data DNSRecord `json:"data"`
}

type createDNSRecordRequest struct {
	Name string `json:"name"`
	Type string `json:"type"`
	Data string `json:"data"`
	TTL  int    `json:"ttl"`
}

type apiErrorBody struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
	RequestID string `json:"request_id"`
}

// APIError represents an error returned by the VPS4You API v2.
type APIError struct {
	StatusCode int
	Code       string
	Message    string
	RequestID  string
}

func (e *APIError) Error() string {
	if e.Code != "" {
		if e.RequestID != "" {
			return fmt.Sprintf("vps4you api error (status=%d code=%s request_id=%s): %s", e.StatusCode, e.Code, e.RequestID, e.Message)
		}
		return fmt.Sprintf("vps4you api error (status=%d code=%s): %s", e.StatusCode, e.Code, e.Message)
	}
	return fmt.Sprintf("vps4you api error (status=%d): %s", e.StatusCode, e.Message)
}

// Client is a minimal stdlib HTTP client for VPS4You API v2 DNS endpoints.
type Client struct {
	baseURL    *url.URL
	token      string
	httpClient *http.Client
	sleep      func(ctx context.Context, d time.Duration) error
}

// NewClient constructs a validated API v2 client.
func NewClient(apiURL, apiToken string, httpTimeout time.Duration, allowInsecure bool, customHTTP *http.Client) (*Client, error) {
	cfg := &Config{
		APIURL:            apiURL,
		APIToken:          apiToken,
		HTTPTimeout:       httpTimeout,
		AllowInsecureHTTP: allowInsecure,
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	parsed, err := url.Parse(cfg.APIURL)
	if err != nil {
		return nil, err
	}

	var hc *http.Client
	if customHTTP != nil {
		copied := *customHTTP
		if copied.Timeout == 0 {
			copied.Timeout = cfg.HTTPTimeout
		}
		prevRedirect := copied.CheckRedirect
		copied.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			if err := checkSameOriginRedirect(parsed, req, via); err != nil {
				return err
			}
			if prevRedirect != nil {
				return prevRedirect(req, via)
			}
			return nil
		}
		hc = &copied
	} else {
		hc = &http.Client{
			Timeout: cfg.HTTPTimeout,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return checkSameOriginRedirect(parsed, req, via)
			},
		}
	}

	return &Client{
		baseURL:    parsed,
		token:      cfg.APIToken,
		httpClient: hc,
		sleep:      sleepWithContext,
	}, nil
}

var errRedirectBlocked = errors.New("vps4you: redirect blocked")

func checkSameOriginRedirect(base *url.URL, req *http.Request, via []*http.Request) error {
	if len(via) >= 5 {
		return fmt.Errorf("%w: stopped after 5 redirects", errRedirectBlocked)
	}
	if !sameOrigin(base, req.URL) {
		return fmt.Errorf("%w: refusing cross-origin redirect to %s://%s", errRedirectBlocked, req.URL.Scheme, req.URL.Host)
	}
	return nil
}

func sameOrigin(a, b *url.URL) bool {
	return strings.EqualFold(a.Scheme, b.Scheme) &&
		strings.EqualFold(a.Hostname(), b.Hostname()) &&
		effectivePort(a) == effectivePort(b)
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if strings.EqualFold(u.Scheme, "https") {
		return "443"
	}
	if strings.EqualFold(u.Scheme, "http") {
		return "80"
	}
	return ""
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (c *Client) endpoint(path string, query url.Values) string {
	u := *c.baseURL
	u.Path = strings.TrimRight(c.baseURL.Path, "/") + "/" + strings.TrimLeft(path, "/")
	if len(query) > 0 {
		u.RawQuery = query.Encode()
	} else {
		u.RawQuery = ""
	}
	return u.String()
}

func (c *Client) doJSON(ctx context.Context, method, path string, query url.Values, body any, out any) (int, error) {
	var payload []byte
	var err error
	if body != nil {
		payload, err = json.Marshal(body)
		if err != nil {
			return 0, fmt.Errorf("vps4you: marshal request: %w", err)
		}
	}

	targetURL := c.endpoint(path, query)
	idempotent := method == http.MethodGet || method == http.MethodDelete || method == http.MethodHead

	for attempt := 0; ; attempt++ {
		var reqBody io.Reader
		if payload != nil {
			reqBody = bytes.NewReader(payload)
		}
		req, err := http.NewRequestWithContext(ctx, method, targetURL, reqBody)
		if err != nil {
			return 0, fmt.Errorf("vps4you: build request: %w", err)
		}
		req.Header.Set("Authorization", "Bearer "+c.token)
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", userAgent)
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}

		resp, err := c.httpClient.Do(req)
		if err != nil {
			if attempt < maxRetries && idempotent && ctx.Err() == nil && !errors.Is(err, errRedirectBlocked) && !isPermanentTLSError(err) {
				if serr := c.sleep(ctx, backoffDelay(attempt)); serr != nil {
					return 0, serr
				}
				continue
			}
			return 0, fmt.Errorf("vps4you: request %s failed: %s", method, sanitizeErrorString(err.Error(), c.token))
		}

		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
		_ = resp.Body.Close()
		if readErr != nil {
			if attempt < maxRetries && idempotent && ctx.Err() == nil {
				if serr := c.sleep(ctx, backoffDelay(attempt)); serr != nil {
					return resp.StatusCode, serr
				}
				continue
			}
			return resp.StatusCode, fmt.Errorf("vps4you: read response: %s", sanitizeErrorString(readErr.Error(), c.token))
		}
		if len(raw) > maxResponseBytes {
			return resp.StatusCode, fmt.Errorf("vps4you: response exceeded %d bytes", maxResponseBytes)
		}

		// Retry 429 on all methods (API v2 enforces rate limiting before executing mutations).
		// Retry 502/503/504 only on idempotent methods to avoid duplicate record creation.
		if attempt < maxRetries && shouldRetry(resp.StatusCode, idempotent) {
			delay := parseRetryAfter(resp.Header.Get("Retry-After"), attempt)
			if serr := c.sleep(ctx, delay); serr != nil {
				return resp.StatusCode, serr
			}
			continue
		}

		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return resp.StatusCode, parseAPIError(resp.StatusCode, raw, c.token)
		}

		if out != nil && len(bytes.TrimSpace(raw)) > 0 {
			if err := json.Unmarshal(raw, out); err != nil {
				return resp.StatusCode, fmt.Errorf("vps4you: decode response: %s", sanitizeErrorString(err.Error(), c.token))
			}
		}
		return resp.StatusCode, nil
	}
}

func shouldRetry(status int, idempotent bool) bool {
	if status == http.StatusTooManyRequests {
		return true
	}
	if idempotent && (status == http.StatusBadGateway || status == http.StatusServiceUnavailable || status == http.StatusGatewayTimeout) {
		return true
	}
	return false
}

func backoffDelay(attempt int) time.Duration {
	d := baseRetryDelay << attempt
	if d > maxRetryDelay {
		return maxRetryDelay
	}
	return d
}

func parseRetryAfter(header string, attempt int) time.Duration {
	header = strings.TrimSpace(header)
	if header != "" {
		if secs, err := strconv.Atoi(header); err == nil {
			if secs <= 0 {
				return 0
			}
			d := time.Duration(secs) * time.Second
			if d > maxRetryDelay {
				return maxRetryDelay
			}
			return d
		}
		if t, err := http.ParseTime(header); err == nil {
			d := time.Until(t)
			if d <= 0 {
				return 0
			}
			if d > maxRetryDelay {
				return maxRetryDelay
			}
			return d
		}
	}
	return backoffDelay(attempt)
}

func isPermanentTLSError(err error) bool {
	var unknownAuth x509.UnknownAuthorityError
	var hostErr x509.HostnameError
	var certInvalid x509.CertificateInvalidError
	return errors.As(err, &unknownAuth) || errors.As(err, &hostErr) || errors.As(err, &certInvalid)
}

func parseAPIError(status int, raw []byte, token string) error {
	var parsed apiErrorBody
	if err := json.Unmarshal(raw, &parsed); err == nil && (parsed.Error.Code != "" || parsed.Error.Message != "") {
		msg := sanitizeErrorString(parsed.Error.Message, token)
		if len(msg) > maxErrorMsgBytes {
			msg = msg[:maxErrorMsgBytes]
		}
		return &APIError{
			StatusCode: status,
			Code:       sanitizeErrorString(parsed.Error.Code, token),
			Message:    msg,
			RequestID:  sanitizeErrorString(parsed.RequestID, token),
		}
	}
	// Redact BEFORE truncating so secrets split across the byte boundary cannot leak.
	msg := sanitizeErrorString(strings.TrimSpace(string(raw)), token)
	if len(msg) > 256 {
		msg = msg[:256]
	}
	if msg == "" {
		msg = http.StatusText(status)
	}
	return &APIError{
		StatusCode: status,
		Message:    msg,
	}
}

func sanitizeErrorString(msg, token string) string {
	if token != "" {
		msg = strings.ReplaceAll(msg, token, "[REDACTED]")
		if enc := url.QueryEscape(token); enc != token {
			msg = strings.ReplaceAll(msg, enc, "[REDACTED]")
		}
	}
	return bearerPattern.ReplaceAllString(msg, "Bearer [REDACTED]")
}

// ListDomains retrieves all accessible domains across all pages.
func (c *Client) ListDomains(ctx context.Context) ([]Domain, error) {
	var all []Domain
	for page := 1; page <= maxPages; page++ {
		q := url.Values{}
		q.Set("page", strconv.Itoa(page))
		q.Set("per_page", strconv.Itoa(pageSize))

		var resp domainsListResponse
		if _, err := c.doJSON(ctx, http.MethodGet, "domains", q, nil, &resp); err != nil {
			return nil, err
		}
		all = append(all, resp.Data...)
		if len(resp.Data) == 0 || (resp.Meta.TotalPages > 0 && page >= resp.Meta.TotalPages) || (resp.Meta.TotalPages == 0 && len(resp.Data) < pageSize) {
			break
		}
	}
	return all, nil
}

// FindZone locates the active domain (status_code == 3) with the longest matching suffix for fqdn.
func (c *Client) FindZone(ctx context.Context, fqdn string) (*Domain, error) {
	target := normalizeDNSName(fqdn)
	if target == "" {
		return nil, errors.New("vps4you: empty domain for zone lookup")
	}

	domains, err := c.ListDomains(ctx)
	if err != nil {
		return nil, err
	}

	var best *Domain
	bestLen := -1
	for i := range domains {
		d := &domains[i]
		// VPS4You API v2 DNS endpoints strictly require active domains (status_code == 3).
		if d.StatusCode != 3 {
			continue
		}
		zoneName := normalizeDNSName(d.Domain)
		if zoneName == "" {
			continue
		}
		if target != zoneName && !strings.HasSuffix(target, "."+zoneName) {
			continue
		}
		if len(zoneName) > bestLen {
			cp := *d
			cp.Domain = zoneName
			best = &cp
			bestLen = len(zoneName)
		}
	}
	if best == nil {
		return nil, fmt.Errorf("vps4you: no active managed zone found for %q", target)
	}
	return best, nil
}

// ListDNSRecords retrieves all DNS records for a domain across all pages.
func (c *Client) ListDNSRecords(ctx context.Context, domainID int64) ([]DNSRecord, error) {
	if domainID <= 0 {
		return nil, fmt.Errorf("vps4you: invalid domain ID %d", domainID)
	}
	path := fmt.Sprintf("domains/%s/dns", url.PathEscape(strconv.FormatInt(domainID, 10)))
	var all []DNSRecord
	for page := 1; page <= maxPages; page++ {
		q := url.Values{}
		q.Set("page", strconv.Itoa(page))
		q.Set("per_page", strconv.Itoa(pageSize))

		var resp dnsListResponse
		if _, err := c.doJSON(ctx, http.MethodGet, path, q, nil, &resp); err != nil {
			return nil, err
		}
		all = append(all, resp.Data...)
		if len(resp.Data) == 0 || (resp.Meta.TotalPages > 0 && page >= resp.Meta.TotalPages) || (resp.Meta.TotalPages == 0 && len(resp.Data) < pageSize) {
			break
		}
	}
	return all, nil
}

// CreateTXTRecord creates a TXT DNS record in the given domain zone.
func (c *Client) CreateTXTRecord(ctx context.Context, domainID int64, name, value string, ttl int) (*DNSRecord, error) {
	if domainID <= 0 {
		return nil, fmt.Errorf("vps4you: invalid domain ID %d", domainID)
	}
	path := fmt.Sprintf("domains/%s/dns", url.PathEscape(strconv.FormatInt(domainID, 10)))
	req := createDNSRecordRequest{
		Name: normalizeDNSName(name),
		Type: "TXT",
		Data: value,
		TTL:  ClampTTL(ttl),
	}
	var resp dnsRecordResponse
	if _, err := c.doJSON(ctx, http.MethodPost, path, nil, req, &resp); err != nil {
		return nil, err
	}
	rec := resp.Data
	rec.Name = normalizeDNSName(rec.Name)
	return &rec, nil
}

// DeleteDNSRecord removes a DNS record by ID.
func (c *Client) DeleteDNSRecord(ctx context.Context, domainID, recordID int64) error {
	if domainID <= 0 || recordID <= 0 {
		return fmt.Errorf("vps4you: invalid domain/record ID (%d/%d)", domainID, recordID)
	}
	path := fmt.Sprintf(
		"domains/%s/dns/%s",
		url.PathEscape(strconv.FormatInt(domainID, 10)),
		url.PathEscape(strconv.FormatInt(recordID, 10)),
	)
	_, err := c.doJSON(ctx, http.MethodDelete, path, nil, nil, nil)
	return err
}
