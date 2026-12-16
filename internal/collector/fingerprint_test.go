package collector

// web-fingerprint probe source regression tests (fixture mode — no network):
// confirmed verdicts emit the reserved attrs, probable/no-signal stay out,
// and the RC-4 aggregate guard refuses a run whose probes all fail.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gseer.dev/gseer-dataset/internal/config"
)

const fpFixtureWPGenerator = `{"host":"wp0001.example-benchmark.invalid","url":"https://wp0001.example-benchmark.invalid/","status":200,"headers":{"server":"Apache"},"body":"<!doctype html><html><head><meta name=\"generator\" content=\"WordPress 6.4.2\"><link href=\"/wp-content/themes/x/style.css\"></head><body>post</body></html>"}`
const fpFixtureNoSignal = `{"host":"plain0001.example-benchmark.invalid","url":"https://plain0001.example-benchmark.invalid/","status":200,"body":"<!doctype html><html><head><title>static</title></head><body>text</body></html>"}`
const fpFixtureProbable = `{"host":"prob0001.example-benchmark.invalid","url":"https://prob0001.example-benchmark.invalid/","status":200,"body":"<a href=\"/wp-json/wp/v2/posts\">api</a>"}`

func fingerprintEnv(t *testing.T, entries []string, withTargets bool) (*config.Config, string) {
	t.Helper()
	root := t.TempDir()
	cfgDir := filepath.Join(root, "config")
	if err := os.MkdirAll(cfgDir, 0o750); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	b.WriteString("[settings]\ntimeout_seconds = 5\n\n")
	if withTargets {
		b.WriteString("[fingerprint]\ntargets_path = \"config/fingerprint-targets.toml\"\ninterval_ms = 1\n\n")
	}
	b.WriteString("[sources.web-fingerprint]\nenabled = true\n\n")
	// a second record source so the overall run is never an empty staging
	// run (the Run-level empty refusal is a separate, pre-existing guard)
	b.WriteString("[sources.iana-ipv4-special-registry]\nenabled = true\n\n")
	cfgPath := filepath.Join(cfgDir, "sources.toml")
	if err := os.WriteFile(cfgPath, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if withTargets {
		// point the target list at a temporary file so real-mode runs are
		// fully offline-deterministic (used only where the test needs it)
		cfg.Fingerprint.TargetsPath = filepath.Join(root, "targets.toml")
	}
	fixDir := filepath.Join(root, "fixtures")
	if err := os.MkdirAll(fixDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fixDir, "iana-ipv4-special-registry.jsonl"),
		[]byte("Address,Last Updated,Terminology,Description,References\n0.0.0.0 - 0.255.255.255,,True for Source,\"\"\"This network\"\"\",\"[RFC791]\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if len(entries) > 0 {
		if err := os.WriteFile(filepath.Join(fixDir, "web-fingerprint.jsonl"), []byte(strings.Join(entries, "\n")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return cfg, fixDir
}

// TestFingerprintFixtureEmission pins the fixture-mode contract: confirmed
// verdicts emit the reserved attrs; probable and no-signal targets are
// honestly absent from observations (diagnostics only).
func TestFingerprintFixtureEmission(t *testing.T) {
	cfg, fixDir := fingerprintEnv(t, []string{fpFixtureWPGenerator, fpFixtureNoSignal, fpFixtureProbable}, false)
	out := filepath.Join(t.TempDir(), "staging")
	stats, err := Run("1.1.0", cfg, out, fixDir)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if stats.BySource["web-fingerprint"] != 1 {
		t.Fatalf("web-fingerprint observations = %d, want 1 (confirmed only)", stats.BySource["web-fingerprint"])
	}
	b, err := os.ReadFile(filepath.Join(out, "obs-parts", "web-fingerprint.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var o struct {
		Value  string         `json:"value"`
		Attrs  map[string]any `json:"attrs"`
		Source struct {
			Kind       string `json:"kind"`
			URL        string `json:"url"`
			ConsentRef string `json:"consent_ref"`
		} `json:"source"`
	}
	if err := json.Unmarshal(b, &o); err != nil {
		t.Fatal(err)
	}
	if o.Value != "wp0001.example-benchmark.invalid" {
		t.Fatalf("emitted value %q", o.Value)
	}
	if o.Attrs["app"] != "wordpress" || o.Attrs["version"] != "6.4.2" || o.Attrs["protocol"] != "https" {
		t.Fatalf("attrs wrong: %v", o.Attrs)
	}
	if o.Source.Kind != "fixture" || !strings.HasPrefix(o.Source.URL, "fixture://") {
		t.Fatalf("fixture relabel wrong: %+v", o.Source)
	}
	// evidence retention: the per-run summary documents all three targets
	sb, err := os.ReadFile(filepath.Join(out, "raw", "web-fingerprint-summary.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(sb), `"confirmed": 1`) || !strings.Contains(string(sb), "plain0001") || !strings.Contains(string(sb), "prob0001") {
		t.Fatalf("evidence summary incomplete: %s", sb)
	}
	// provenance notes carry the honest diagnostics split
	pb, err := os.ReadFile(filepath.Join(out, "provenance", "web-fingerprint.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(pb), "confirmed=1 probable=1") {
		t.Fatalf("provenance notes wrong: %s", pb)
	}
}

// TestFingerprintNoSignalRunOK pins the honest-zero case: fetches succeed
// but no target carries a fingerprint → the run succeeds with zero probe
// observations (no signal is a valid outcome, unlike a dead network).
func TestFingerprintNoSignalRunOK(t *testing.T) {
	cfg, fixDir := fingerprintEnv(t, []string{fpFixtureNoSignal}, false)
	out := filepath.Join(t.TempDir(), "staging")
	stats, err := Run("1.1.0", cfg, out, fixDir)
	if err != nil {
		t.Fatalf("no-signal run must succeed honestly: %v (stats %+v)", err, stats)
	}
	if stats.BySource["web-fingerprint"] != 0 {
		t.Fatalf("no-signal probe must emit nothing, got %d", stats.BySource["web-fingerprint"])
	}
}

// TestFingerprintZeroSignalFixtureIsRefused pins the RC-4 zero-records rule
// for the probe: a fixture file that exists but carries no usable entries
// is a format failure, not an honest no-signal run.
func TestFingerprintZeroSignalFixtureIsRefused(t *testing.T) {
	cfg, fixDir := fingerprintEnv(t, []string{}, false)
	// write an empty fixture file (exists, zero entries)
	if err := os.WriteFile(filepath.Join(fixDir, "web-fingerprint.jsonl"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "staging")
	if _, err := Run("1.1.0", cfg, out, fixDir); err == nil {
		t.Fatal("an empty probe fixture must be refused (format failure)")
	}
}

// TestFingerprintTargetListValidation pins the fail-closed target-list
// contract: entries without an authorization basis are refused.
func TestFingerprintTargetListValidation(t *testing.T) {
	root := t.TempDir()
	p := filepath.Join(root, "targets.toml")
	if err := os.WriteFile(p, []byte("[[target]]\nhost = \"x.example\"\nurl = \"https://x.example/\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := config.LoadFingerprintTargets(p); err == nil || !strings.Contains(err.Error(), "authorization basis") {
		t.Fatalf("missing authorization must be refused, got %v", err)
	}
}
