// Package config loads the collector configuration (config/sources.toml):
// which sources are enabled, per-source URL overrides, timeouts and the
// user agent override. Unknown source names in the config are refused
// (fail-closed): the entitlement registry is the single source of truth.
package config

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/BurntSushi/toml"

	"gseer.dev/gseer-dataset/internal/entitlement"
)

// SourceCfg is the per-source configuration block.
type SourceCfg struct {
	Enabled bool   `toml:"enabled"`
	URL     string `toml:"url"` // empty = entitlement registry canonical URL
	// MaxRows caps how many records one source may contribute per run
	// (0 = unlimited). For rank-ordered sources (majestic-million) the cap
	// selects the deterministic top-N prefix; the applied cap is recorded
	// in the source's provenance notes.
	MaxRows int `toml:"max_rows"`
}

// Config is the collector configuration.
type Config struct {
	// Settings are the global collection settings.
	Settings struct {
		TimeoutSeconds    int    `toml:"timeout_seconds"`
		MaxResponseMB     int    `toml:"max_response_mb"`
		DNSTimeoutSeconds int    `toml:"dns_timeout_seconds"`
		DNSResolver       string `toml:"dns_resolver"` // host:port; empty = system resolver
	} `toml:"settings"`

	// Fingerprint configures the web-fingerprint probe source
	// (internal-only): one rate-limited GET per authorized target per run.
	Fingerprint struct {
		TargetsPath string `toml:"targets_path"` // authorized target list (TOML); empty = probe not collected
		IntervalMS  int    `toml:"interval_ms"`  // minimum interval between requests (default 1000)
		MaxBodyKB   int    `toml:"max_body_kb"`  // response body cap (default 512)
	} `toml:"fingerprint"`

	// Sources maps canonical source names to their configuration.
	Sources map[string]SourceCfg `toml:"sources"`

	// Path is the config file the configuration was loaded from.
	Path string `toml:"-"`
}

// Timeout is the collection HTTP timeout (default 60s).
func (c *Config) Timeout() time.Duration {
	if c.Settings.TimeoutSeconds <= 0 {
		return 60 * time.Second
	}
	return time.Duration(c.Settings.TimeoutSeconds) * time.Second
}

// MaxResponseBytes is the decompressed-response cap (default 512 MiB).
func (c *Config) MaxResponseBytes() int64 {
	if c.Settings.MaxResponseMB <= 0 {
		return 512 << 20
	}
	return int64(c.Settings.MaxResponseMB) << 20
}

// DNSTimeout is the per-query DNS timeout (default 5s).
func (c *Config) DNSTimeout() time.Duration {
	if c.Settings.DNSTimeoutSeconds <= 0 {
		return 5 * time.Second
	}
	return time.Duration(c.Settings.DNSTimeoutSeconds) * time.Second
}

// EnabledSources returns the enabled fetch specs in stable name order,
// resolved against the entitlement registry (fail-closed: unknown names in
// the config are an error; disabled sources are skipped).
func (c *Config) EnabledSources() ([]entitlement.Entry, error) {
	names := make([]string, 0, len(c.Sources))
	for n := range c.Sources {
		names = append(names, n)
	}
	sortStrings(names)
	out := make([]entitlement.Entry, 0, len(names))
	for _, n := range names {
		sc := c.Sources[n]
		e, err := entitlement.Lookup(n)
		if err != nil {
			return nil, fmt.Errorf("%s: %v", c.Path, err)
		}
		if !sc.Enabled {
			continue
		}
		if sc.URL != "" {
			e.URL = sc.URL // documented per-source override
		}
		out = append(out, e)
	}
	return out, nil
}

// Load parses the sources.toml at path. A missing file is an error: the
// collector never guesses its collection policy.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %v", err)
	}
	var c Config
	if err := toml.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("parse %s: %v", path, err)
	}
	if len(c.Sources) == 0 {
		return nil, fmt.Errorf("%s: no sources configured", path)
	}
	c.Path = path
	return &c, nil
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

// FingerprintTarget is one authorized observation target from the
// owner-curated target list.
type FingerprintTarget struct {
	Host          string `toml:"host"`
	URL           string `toml:"url"`
	Authorization string `toml:"authorization"`
}

// LoadFingerprintTargets reads the authorized target list — fail-closed:
// every entry must carry a non-empty host, an http(s) URL and a stated
// authorization basis; an unparsable or empty list is an error.
func LoadFingerprintTargets(path string) ([]FingerprintTarget, error) {
	var doc struct {
		Targets []FingerprintTarget `toml:"target"`
	}
	if _, err := toml.DecodeFile(path, &doc); err != nil {
		return nil, fmt.Errorf("%s: %v", path, err)
	}
	if len(doc.Targets) == 0 {
		return nil, fmt.Errorf("%s: no targets declared", path)
	}
	out := make([]FingerprintTarget, 0, len(doc.Targets))
	for i, t := range doc.Targets {
		if t.Host == "" || t.Authorization == "" ||
			(!strings.HasPrefix(t.URL, "https://") && !strings.HasPrefix(t.URL, "http://")) {
			return nil, fmt.Errorf("%s: target %d: host, http(s) url and authorization basis are mandatory", path, i+1)
		}
		out = append(out, t)
	}
	return out, nil
}

// FingerprintInterval is the minimum interval between probe requests
// (default 1s).
func (c *Config) FingerprintInterval() time.Duration {
	if c.Fingerprint.IntervalMS <= 0 {
		return time.Second
	}
	return time.Duration(c.Fingerprint.IntervalMS) * time.Millisecond
}

// FingerprintMaxBodyBytes caps the retained response body (default 512 KiB).
func (c *Config) FingerprintMaxBodyBytes() int64 {
	if c.Fingerprint.MaxBodyKB <= 0 {
		return 512 << 10
	}
	return int64(c.Fingerprint.MaxBodyKB) << 10
}
