package vps4you

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultAPIURL is the production VPS4You REST API v2 base URL.
	DefaultAPIURL = "https://vps4you.hu/api/v2"
	// DefaultTTL is the default DNS TXT record TTL (seconds).
	DefaultTTL = 120
	// MinTTL is the minimum TTL accepted by VPS4You API v2.
	MinTTL = 60
	// MaxTTL is the maximum TTL accepted by VPS4You API v2.
	MaxTTL = 86400
	// DefaultPropagationTimeout is the default time to wait for DNS propagation.
	DefaultPropagationTimeout = 120 * time.Second
	// DefaultPollingInterval is the default polling interval during DNS propagation checks.
	DefaultPollingInterval = 5 * time.Second
	// DefaultHTTPTimeout is the default HTTP client timeout.
	DefaultHTTPTimeout = 30 * time.Second
)

const (
	envAPIToken           = "VPS4YOU_API_TOKEN"
	envAPIURL             = "VPS4YOU_API_URL"
	envTTL                = "VPS4YOU_TTL"
	envPropagationTimeout = "VPS4YOU_PROPAGATION_TIMEOUT"
	envPollingInterval    = "VPS4YOU_POLLING_INTERVAL"
	envHTTPTimeout        = "VPS4YOU_HTTP_TIMEOUT"
	envAllowInsecureHTTP  = "VPS4YOU_ALLOW_INSECURE_HTTP"
)

// Config holds configuration for the VPS4You ACME DNS-01 provider.
type Config struct {
	APIToken           string
	APIURL             string
	TTL                int
	PropagationTimeout time.Duration
	PollingInterval    time.Duration
	HTTPTimeout        time.Duration
	AllowInsecureHTTP  bool
	HTTPClient         *http.Client
}

// NewDefaultConfig returns a Config initialized with defaults and environment variables.
func NewDefaultConfig() *Config {
	cfg := &Config{
		APIToken:           strings.TrimSpace(os.Getenv(envAPIToken)),
		APIURL:             DefaultAPIURL,
		TTL:                DefaultTTL,
		PropagationTimeout: DefaultPropagationTimeout,
		PollingInterval:    DefaultPollingInterval,
		HTTPTimeout:        DefaultHTTPTimeout,
		AllowInsecureHTTP:  parseEnvBool(envAllowInsecureHTTP),
	}

	if v := strings.TrimSpace(os.Getenv(envAPIURL)); v != "" {
		cfg.APIURL = v
	}
	if v := strings.TrimSpace(os.Getenv(envTTL)); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.TTL = ClampTTL(n)
		}
	}
	if v := strings.TrimSpace(os.Getenv(envPropagationTimeout)); v != "" {
		if d, err := parseDurationOrSeconds(v); err == nil && d > 0 {
			cfg.PropagationTimeout = d
		}
	}
	if v := strings.TrimSpace(os.Getenv(envPollingInterval)); v != "" {
		if d, err := parseDurationOrSeconds(v); err == nil && d > 0 {
			cfg.PollingInterval = d
		}
	}
	if v := strings.TrimSpace(os.Getenv(envHTTPTimeout)); v != "" {
		if d, err := parseDurationOrSeconds(v); err == nil && d > 0 {
			cfg.HTTPTimeout = d
		}
	}

	return cfg
}

// ClampTTL clamps TTL values into the API v2 supported range [60, 86400].
func ClampTTL(ttl int) int {
	if ttl < MinTTL {
		return MinTTL
	}
	if ttl > MaxTTL {
		return MaxTTL
	}
	return ttl
}

// Validate checks and normalizes the Config.
func (c *Config) Validate() error {
	if c == nil {
		return errors.New("vps4you: configuration is nil")
	}
	c.APIToken = strings.TrimSpace(c.APIToken)
	if c.APIToken == "" {
		return fmt.Errorf("vps4you: %s is required", envAPIToken)
	}
	if containsControlOrWhitespace(c.APIToken) {
		return fmt.Errorf("vps4you: %s must contain only printable non-whitespace ASCII characters", envAPIToken)
	}

	if containsControlChar(c.APIURL) {
		return errors.New("vps4you: API URL must not contain control characters")
	}
	if strings.TrimSpace(c.APIURL) == "" {
		c.APIURL = DefaultAPIURL
	}
	c.APIURL = strings.TrimRight(strings.TrimSpace(c.APIURL), "/")

	u, err := validateAPIURL(c.APIURL, c.AllowInsecureHTTP)
	if err != nil {
		return err
	}
	c.APIURL = strings.TrimRight(u.String(), "/")

	if c.TTL == 0 {
		c.TTL = DefaultTTL
	}
	c.TTL = ClampTTL(c.TTL)

	if c.PropagationTimeout <= 0 {
		c.PropagationTimeout = DefaultPropagationTimeout
	}
	if c.PollingInterval <= 0 {
		c.PollingInterval = DefaultPollingInterval
	}
	if c.HTTPTimeout <= 0 {
		c.HTTPTimeout = DefaultHTTPTimeout
	}

	return nil
}

func validateAPIURL(raw string, allowInsecure bool) (*url.URL, error) {
	if containsControlChar(raw) {
		return nil, errors.New("vps4you: API URL must not contain control characters")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, errors.New("vps4you: invalid API URL syntax")
	}
	if u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, fmt.Errorf("vps4you: API URL must include an http/https scheme and host")
	}
	if u.User != nil {
		return nil, fmt.Errorf("vps4you: API URL must not embed user credentials")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("vps4you: API URL must not include query parameters or fragments")
	}
	if u.Scheme == "http" && !allowInsecure && !isLoopbackHost(u.Hostname()) {
		return nil, fmt.Errorf("vps4you: non-HTTPS API URL %q rejected (set %s=1 to override)", raw, envAllowInsecureHTTP)
	}
	return u, nil
}

func containsControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func containsControlOrWhitespace(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] >= 0x7f {
			return true
		}
	}
	return false
}

func isLoopbackHost(host string) bool {
	h := strings.TrimSpace(strings.ToLower(host))
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func parseEnvBool(key string) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	return v == "1" || v == "true" || v == "yes"
}

func parseDurationOrSeconds(raw string) (time.Duration, error) {
	if secs, err := strconv.Atoi(raw); err == nil {
		return time.Duration(secs) * time.Second, nil
	}
	return time.ParseDuration(raw)
}
