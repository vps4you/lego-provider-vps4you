// Package vps4you implements an ACME DNS-01 challenge provider for VPS4You API v2.
package vps4you

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

type recordKey struct {
	fqdn  string
	value string
}

type trackedRecord struct {
	domainID int64
	recordID int64
}

// DNSProvider implements the go-acme/lego challenge.Provider and ProviderTimeout interfaces.
type DNSProvider struct {
	config *Config
	client *Client

	mu      sync.Mutex
	records map[recordKey][]trackedRecord
}

// NewDNSProvider returns a DNSProvider configured from environment variables.
func NewDNSProvider() (*DNSProvider, error) {
	return NewDNSProviderConfig(NewDefaultConfig())
}

// NewDNSProviderConfig returns a DNSProvider configured from the supplied Config.
func NewDNSProviderConfig(config *Config) (*DNSProvider, error) {
	if config == nil {
		return nil, errors.New("vps4you: config must not be nil")
	}
	cfg := *config
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	client, err := NewClient(cfg.APIURL, cfg.APIToken, cfg.HTTPTimeout, cfg.AllowInsecureHTTP, cfg.HTTPClient)
	if err != nil {
		return nil, err
	}
	return &DNSProvider{
		config:  &cfg,
		client:  client,
		records: make(map[recordKey][]trackedRecord),
	}, nil
}

// Timeout returns the timeout and polling interval for DNS propagation checks.
func (d *DNSProvider) Timeout() (timeout, interval time.Duration) {
	return d.config.PropagationTimeout, d.config.PollingInterval
}

// Present creates a TXT record to fulfill the ACME DNS-01 challenge.
func (d *DNSProvider) Present(domain, token, keyAuth string) error {
	_ = token
	fqdn := ChallengeFQDN(domain)
	value := ChallengeKeyAuth(keyAuth)
	return d.PresentRecord(fqdn, value)
}

// CleanUp removes the TXT record created for the ACME DNS-01 challenge.
func (d *DNSProvider) CleanUp(domain, token, keyAuth string) error {
	_ = token
	fqdn := ChallengeFQDN(domain)
	value := ChallengeKeyAuth(keyAuth)
	return d.CleanUpRecord(fqdn, value)
}

// PresentRecord creates a TXT record for the given FQDN and value.
func (d *DNSProvider) PresentRecord(fqdn, value string) error {
	ctx := context.Background()
	normFQDN := normalizeDNSName(fqdn)
	if normFQDN == "" {
		return errors.New("vps4you: challenge FQDN must not be empty")
	}
	if value == "" {
		return errors.New("vps4you: challenge TXT value must not be empty")
	}

	zone, err := d.client.FindZone(ctx, normFQDN)
	if err != nil {
		return err
	}

	rec, err := d.client.CreateTXTRecord(ctx, zone.ID, normFQDN, value, d.config.TTL)
	if err != nil {
		return fmt.Errorf("vps4you: present TXT record for %s: %w", normFQDN, err)
	}

	if rec != nil && rec.ID > 0 {
		key := recordKey{fqdn: normFQDN, value: value}
		d.mu.Lock()
		d.records[key] = append(d.records[key], trackedRecord{domainID: zone.ID, recordID: rec.ID})
		d.mu.Unlock()
	}
	return nil
}

// CleanUpRecord removes the TXT record matching the exact (fqdn, value) pair.
// Concurrent apex and wildcard challenges are isolated by keying on both FQDN and value.
// If the record ID is not tracked in memory (for example, in a separate CLI hook process),
// CleanUpRecord falls back to listing the zone records and matching exact name, type TXT, and value.
func (d *DNSProvider) CleanUpRecord(fqdn, value string) error {
	ctx := context.Background()
	normFQDN := normalizeDNSName(fqdn)
	if normFQDN == "" {
		return errors.New("vps4you: challenge FQDN must not be empty")
	}
	if value == "" {
		return errors.New("vps4you: challenge TXT value must not be empty")
	}

	key := recordKey{fqdn: normFQDN, value: value}
	var tracked []trackedRecord
	d.mu.Lock()
	if list, ok := d.records[key]; ok && len(list) > 0 {
		tracked = make([]trackedRecord, len(list))
		copy(tracked, list)
		delete(d.records, key)
	}
	d.mu.Unlock()

	if len(tracked) > 0 {
		var errs []error
		var retry []trackedRecord
		for _, tr := range tracked {
			if err := d.client.DeleteDNSRecord(ctx, tr.domainID, tr.recordID); err != nil {
				var apiErr *APIError
				if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound {
					continue
				}
				retry = append(retry, tr)
				errs = append(errs, err)
			}
		}
		if len(retry) > 0 {
			d.mu.Lock()
			d.records[key] = append(d.records[key], retry...)
			d.mu.Unlock()
		}
		if len(errs) > 0 {
			return fmt.Errorf("vps4you: cleanup TXT record for %s: %w", normFQDN, errors.Join(errs...))
		}
		return nil
	}

	// Fallback lookup for stateless CLI hooks or process restarts.
	zone, err := d.client.FindZone(ctx, normFQDN)
	if err != nil {
		return err
	}
	records, err := d.client.ListDNSRecords(ctx, zone.ID)
	if err != nil {
		return fmt.Errorf("vps4you: list records for cleanup of %s: %w", normFQDN, err)
	}

	var errs []error
	for _, rec := range records {
		if !strings.EqualFold(rec.Type, "TXT") {
			continue
		}
		if resolveRecordFQDN(rec.Name, zone.Domain) != normFQDN {
			continue
		}
		if !txtValuesEqual(rec.Data, value) {
			continue
		}
		if err := d.client.DeleteDNSRecord(ctx, zone.ID, rec.ID); err != nil {
			var apiErr *APIError
			if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound {
				continue
			}
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("vps4you: cleanup TXT record for %s: %w", normFQDN, errors.Join(errs...))
	}
	return nil
}

// ChallengeKeyAuth returns the DNS-01 TXT digest (base64url without padding of SHA-256(keyAuth)).
func ChallengeKeyAuth(keyAuth string) string {
	sum := sha256.Sum256([]byte(keyAuth))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// ChallengeFQDN converts a domain (including wildcard *.example.hu) into the
// canonical ACME DNS-01 challenge FQDN with a trailing dot.
func ChallengeFQDN(domain string) string {
	norm := normalizeDNSName(domain)
	norm = strings.TrimPrefix(norm, "*.")
	if norm == "" {
		return ""
	}
	if !strings.HasPrefix(norm, "_acme-challenge.") {
		norm = "_acme-challenge." + norm
	}
	return norm + "."
}

func normalizeDNSName(name string) string {
	s := strings.ToLower(strings.TrimSpace(name))
	s = strings.TrimRight(s, ".")
	s = strings.TrimPrefix(s, ".")
	for strings.HasPrefix(s, "@.") {
		s = strings.TrimPrefix(s[2:], ".")
	}
	if s == "@" {
		return ""
	}
	return idnaToASCII(s)
}

// idnaToASCII converts precomposed lowercase Unicode DNS labels to RFC 3492 Punycode
// (xn--...) using only the Go standard library, leaving ASCII, "*", "@", and "_"-prefixed labels untouched.
func idnaToASCII(domain string) string {
	if isASCII(domain) {
		return domain
	}
	labels := strings.Split(domain, ".")
	for i, label := range labels {
		if label == "" || label == "*" || label == "@" || strings.HasPrefix(label, "_") || isASCII(label) {
			continue
		}
		if encoded, err := encodePunycode(label); err == nil {
			labels[i] = "xn--" + encoded
		}
	}
	return strings.Join(labels, ".")
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func encodePunycode(label string) (string, error) {
	const (
		base        = 36
		tMin        = 1
		tMax        = 26
		skew        = 38
		damp        = 700
		initialBias = 72
		initialN    = 0x80
	)
	runes := []rune(label)
	var out strings.Builder
	b := 0
	for _, r := range runes {
		if r < initialN {
			out.WriteByte(byte(r))
			b++
		}
	}
	h := b
	if b > 0 {
		out.WriteByte('-')
	}
	n := initialN
	delta := 0
	bias := initialBias

	for h < len(runes) {
		m := int(^uint(0) >> 1)
		for _, r := range runes {
			if int(r) >= n && int(r) < m {
				m = int(r)
			}
		}
		if m-n > (int(^uint(0)>>1)-delta)/(h+1) {
			return "", errors.New("punycode overflow")
		}
		delta += (m - n) * (h + 1)
		n = m
		for _, r := range runes {
			if int(r) < n {
				delta++
				if delta < 0 {
					return "", errors.New("punycode overflow")
				}
			}
			if int(r) == n {
				q := delta
				for k := base; ; k += base {
					t := k - bias
					if t < tMin {
						t = tMin
					} else if t > tMax {
						t = tMax
					}
					if q < t {
						break
					}
					out.WriteByte(punycodeDigit(t + (q-t)%(base-t)))
					q = (q - t) / (base - t)
				}
				out.WriteByte(punycodeDigit(q))
				// adapt(delta, h+1, h==b)
				d := delta
				if h == b {
					d /= damp
				} else {
					d /= 2
				}
				d += d / (h + 1)
				k := 0
				for d > ((base-tMin)*tMax)/2 {
					d /= base - tMin
					k += base
				}
				bias = k + (((base - tMin + 1) * d) / (d + skew))
				delta = 0
				h++
			}
		}
		delta++
		n++
	}
	return out.String(), nil
}

func punycodeDigit(d int) byte {
	if d < 26 {
		return byte('a' + d)
	}
	return byte('0' + d - 26)
}

func resolveRecordFQDN(recordName, zoneDomain string) string {
	normZone := normalizeDNSName(zoneDomain)
	normName := normalizeDNSName(recordName)
	if normName == "" {
		return normZone
	}
	if normZone == "" {
		return normName
	}
	if normName == normZone || strings.HasSuffix(normName, "."+normZone) {
		return normName
	}
	return normName + "." + normZone
}

func txtValuesEqual(existing, expected string) bool {
	return unquoteTXT(existing) == unquoteTXT(expected)
}

func unquoteTXT(s string) string {
	trimmed := strings.TrimSpace(s)
	if len(trimmed) >= 2 && trimmed[0] == '"' && trimmed[len(trimmed)-1] == '"' {
		return trimmed[1 : len(trimmed)-1]
	}
	return trimmed
}
