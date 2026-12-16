package collector

// RC-4 aggregate guard regression tests: silent degradation of a derived
// or fetched source must fail the collection run (exit != 0 through the
// existing fail-closed path, staging.json.errors filled, nothing
// published) — the dead-resolver audit (Phase 1) showed a run can
// otherwise lose 17% of its coverage with errors = null and exit 0.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gseer.dev/gseer-dataset/internal/config"
)

// guardEnv builds a config + fixtures dir for the named sources. fixture
// contents map source name -> raw content ("missing" = no fixture file,
// "empty" = zero-byte file).
func guardEnv(t *testing.T, contents map[string]string) (*config.Config, string) {
	t.Helper()
	root := t.TempDir()
	cfgDir := filepath.Join(root, "config")
	if err := os.MkdirAll(cfgDir, 0o750); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	b.WriteString("[settings]\ntimeout_seconds = 5\n\n")
	for name := range contents {
		if contents[name] == "disabled" {
			continue
		}
		b.WriteString("[sources." + name + "]\nenabled = true\n\n")
	}
	cfgPath := filepath.Join(cfgDir, "sources.toml")
	if err := os.WriteFile(cfgPath, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	fixDir := filepath.Join(root, "fixtures")
	if err := os.MkdirAll(fixDir, 0o750); err != nil {
		t.Fatal(err)
	}
	for name, content := range contents {
		if content == "disabled" || content == "missing" {
			continue
		}
		data := []byte(content)
		if content == "empty" {
			data = nil
		}
		if err := os.WriteFile(filepath.Join(fixDir, name+".jsonl"), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return cfg, fixDir
}

func readStagingErrorsField(t *testing.T, stagingDir string) []string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(stagingDir, "staging.json"))
	if err != nil {
		t.Fatal(err)
	}
	var s struct {
		Errors []string `json:"errors"`
	}
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	return s.Errors
}

// TestGuardZeroRecordsSource pins the RC-4 zero-records rule: a fetched
// source that yields zero parsed records fails the run instead of passing
// as a healthy empty run.
func TestGuardZeroRecordsSource(t *testing.T) {
	// header-only content parses cleanly but yields zero records — the
	// exact silent-degradation shape the RC-4 guard must refuse (a
	// zero-byte file is caught earlier, by the csv-header parse error)
	cfg, fixDir := guardEnv(t, map[string]string{
		"iana-ipv4-special-registry": "Address,Last Updated,Terminology,Description,References\n",
		"iana-ipv6-special-registry": `Prefix,Allocation,Terminology,Description,References
2001:db8::/32,,Documentation,IPv6 documentation prefix,"[RFC3849]"
`,
	})
	out := filepath.Join(t.TempDir(), "staging")
	stats, err := Run("1.1.0", cfg, out, fixDir)
	if err == nil {
		t.Fatalf("zero-record source must fail the run (RC-4 guard), got stats %+v", stats)
	}
	// the returned error is the generic fail-closed wrapper; the guard detail
	// lives in stats.Errors (and staging.json)
	// the zero-records rule lives in emitParsed (surviving R3-era guard)
	if joined := strings.Join(stats.Errors, " | "); !strings.Contains(joined, "kept 0 records") || !strings.Contains(joined, "fail-closed") {
		t.Fatalf("stats.Errors must carry the zero-records guard detail: %v", stats.Errors)
	}
	errs := readStagingErrorsField(t, out)
	if len(errs) == 0 || !strings.Contains(errs[0], "kept 0 records") || !strings.Contains(errs[0], "fail-closed") {
		t.Fatalf("staging.json.errors must record the zero-records guard: %v", errs)
	}
}

// TestGuardFixtureDNSZeroRecords pins the dns-resolution fixture variant of
// the zero-records rule.
func TestGuardFixtureDNSZeroRecords(t *testing.T) {
	cfg, fixDir := guardEnv(t, map[string]string{
		"iana-root-zone": "test. 172800 IN NS a.iana-servers.net.\n",
		"dns-resolution": "empty",
	})
	out := filepath.Join(t.TempDir(), "staging")
	stats, err := Run("1.1.0", cfg, out, fixDir)
	if err == nil {
		t.Fatalf("zero-record dns fixture must fail the run, got %+v", stats)
	}
	if joined := strings.Join(stats.Errors, " | "); !strings.Contains(joined, "dns-resolution") || !strings.Contains(joined, "kept 0 records") {
		t.Fatalf("stats.Errors must carry the dns fixture guard detail: %v", stats.Errors)
	}
}

// TestGuardDNSDeadResolver pins the dead-resolver scenario end to end: the
// zone source arrives via the raw-cache bridge (real fetched bytes), the
// configured resolver is unreachable, and the run must fail with the
// aggregate guard instead of publishing a pack that lost the dns-resolution
// coverage silently.
func TestGuardDNSDeadResolver(t *testing.T) {
	root := t.TempDir()
	cfgDir := filepath.Join(root, "config")
	if err := os.MkdirAll(cfgDir, 0o750); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(cfgDir, "sources.toml")
	content := `[settings]
timeout_seconds = 5
dns_timeout_seconds = 1
dns_resolver = "127.0.0.1:1"

[sources.iana-root-zone]
enabled = true

[sources.dns-resolution]
enabled = true
`
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	// 60 distinct nameserver hostnames from a real-shaped root zone
	var zone strings.Builder
	for i := 0; i < 60; i++ {
		zone.WriteString("test" + twoDigits(i) + ". 172800 IN NS ns" + twoDigits(i) + ".example-zone.test.\n")
	}
	rawCache := filepath.Join(root, "raw")
	if err := os.MkdirAll(rawCache, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rawCache, "iana-root-zone"), []byte(zone.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(root, "staging")
	stats, err := RunWithRawCache("1.1.0", cfg, out, "", rawCache)
	if err == nil {
		t.Fatalf("dead resolver must fail the run (RC-4 guard), got %+v", stats)
	}
	joined := strings.Join(stats.Errors, " | ")
	if !strings.Contains(joined, "dns-resolution") || !strings.Contains(joined, "0 of 60 requested hostnames resolved") {
		t.Fatalf("stats.Errors must carry the dead-resolver guard: %v", stats.Errors)
	}
	errs := readStagingErrorsField(t, out)
	if len(errs) == 0 || !strings.Contains(errs[0], "dns-resolution") {
		t.Fatalf("staging.json.errors must record the dead resolver: %v", errs)
	}
}

// TestDNSRatioGuardThresholds pins the relative-threshold function directly:
// >=10% resolved passes, <10% over the minimum batch fails, small batches
// are exempt (the absolute zero-answer guard covers them).
func TestDNSRatioGuardThresholds(t *testing.T) {
	for _, tc := range []struct {
		requested, resolved int
		want                string
	}{
		{0, 0, ""},
		{49, 0, ""},     // small batch: absolute guard's jurisdiction
		{100, 10, ""},   // exactly 10% passes
		{100, 9, "10%"}, // below 10% fails
		{5900, 0, "10%"},
	} {
		got := dnsRatioGuard(tc.requested, tc.resolved)
		if tc.want == "" && got != "" {
			t.Errorf("ratio(%d/%d) = %q, want no error", tc.requested, tc.resolved, got)
		}
		if tc.want == "10%" && !strings.Contains(got, "10%") {
			t.Errorf("ratio(%d/%d) = %q, want the threshold error", tc.requested, tc.resolved, got)
		}
	}
}

func twoDigits(i int) string {
	return string(rune('0'+i/10)) + string(rune('0'+i%10))
}
