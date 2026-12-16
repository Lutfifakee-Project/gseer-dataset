package config

// Contract tests: config load, entitlement-resolved source discovery
// (fail-closed on unknown names) and the fingerprint target-list contract.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadAndEnabledSources(t *testing.T) {
	root := t.TempDir()
	p := filepath.Join(root, "sources.toml")
	content := `[settings]
timeout_seconds = 7
dns_timeout_seconds = 2

[fingerprint]
targets_path = "targets.toml"
interval_ms = 250

[sources.iana-ipv4-special-registry]
enabled = true

[sources.iana-root-zone]
enabled = false
`
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Timeout() != 7*1e9 || cfg.DNSTimeout() != 2*1e9 {
		t.Fatalf("timeouts wrong: %v %v", cfg.Timeout(), cfg.DNSTimeout())
	}
	if cfg.FingerprintInterval() != 250*1e6 {
		t.Fatalf("interval wrong: %v", cfg.FingerprintInterval())
	}
	specs, err := cfg.EnabledSources()
	if err != nil {
		t.Fatal(err)
	}
	if len(specs) != 1 || specs[0].Name != "iana-ipv4-special-registry" {
		t.Fatalf("enabled sources wrong: %+v", specs)
	}
	// disabled sources are skipped; unknown names are refused (fail-closed)
	bad := filepath.Join(root, "bad.toml")
	if err := os.WriteFile(bad, []byte("[sources.no-such-source]\nenabled = true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	badCfg, err := Load(bad)
	if err != nil {
		t.Fatal(err)
	}
	// the fail-closed unknown-name refusal happens when sources resolve
	// against the entitlement registry
	if _, err := badCfg.EnabledSources(); err == nil || !strings.Contains(err.Error(), "no-such-source") {
		t.Fatalf("unknown source must be refused, got %v", err)
	}
}

func TestLoadFingerprintTargetsContract(t *testing.T) {
	root := t.TempDir()
	good := filepath.Join(root, "targets.toml")
	if err := os.WriteFile(good, []byte("[[target]]\nhost = \"ma.tt\"\nurl = \"https://ma.tt/\"\nauthorization = \"operator-approved observation target\"\n\n[[target]]\nhost = \"example.com\"\nurl = \"http://example.com/\"\nauthorization = \"IANA documentation domain\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	targets, err := LoadFingerprintTargets(good)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 2 || targets[0].Host != "ma.tt" || !strings.HasPrefix(targets[1].URL, "http://") {
		t.Fatalf("targets wrong: %+v", targets)
	}
	// a target without an authorization basis is refused
	bad := filepath.Join(root, "bad.toml")
	if err := os.WriteFile(bad, []byte("[[target]]\nhost = \"x\"\nurl = \"https://x/\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFingerprintTargets(bad); err == nil || !strings.Contains(err.Error(), "authorization basis") {
		t.Fatalf("missing authorization must be refused, got %v", err)
	}
	// an empty list is refused
	empty := filepath.Join(root, "empty.toml")
	if err := os.WriteFile(empty, []byte("# nothing\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFingerprintTargets(empty); err == nil || !strings.Contains(err.Error(), "no targets") {
		t.Fatalf("empty list must be refused, got %v", err)
	}
}
