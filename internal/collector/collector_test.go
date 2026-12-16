package collector

// Contract tests for the collection phase (reconstruction suite): the
// fixture pipeline produces canonical, honestly-labeled staging, and the
// fail-closed contract refuses broken sources.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gseer.dev/gseer-dataset/internal/config"
)

// writeTestEnv builds a config + fixtures dir for the two fixture sources.
func writeTestEnv(t *testing.T, v4ok, v6ok bool) (string, string) {
	t.Helper()
	root := t.TempDir()
	cfgDir := filepath.Join(root, "config")
	if err := os.MkdirAll(cfgDir, 0o750); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(cfgDir, "sources.toml")
	content := `[settings]
timeout_seconds = 5

[sources.iana-ipv4-special-registry]
enabled = true

[sources.iana-ipv6-special-registry]
enabled = true
`
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	fixDir := filepath.Join(root, "fixtures")
	if err := os.MkdirAll(fixDir, 0o750); err != nil {
		t.Fatal(err)
	}
	v4 := "Address,Last Updated,Terminology,Description,References\n0.0.0.0 - 0.255.255.255,,True for Source,\"\"\"This network\"\"\",\"[RFC791]\"\n"
	v6 := "Prefix,Allocation,Terminology,Description,References\n2001:db8::/32,,Documentation,IPv6 documentation prefix,\"[RFC3849]\"\n"
	if !v4ok {
		v4 = "Address\nbroken\n"
	}
	if !v6ok {
		v6 = "Prefix\nnot-a-prefix\n"
	}
	if err := os.WriteFile(filepath.Join(fixDir, "iana-ipv4-special-registry.jsonl"), []byte(v4), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fixDir, "iana-ipv6-special-registry.jsonl"), []byte(v6), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfgPath, fixDir
}

// stampTool mirrors main()'s build-identity stamping for deterministic
// staging.json tool blocks.
func stampTool() {
	Tool.Name = "gseer-dataset"
	Tool.Version = "1.1.0"
	Tool.Commit = "test-commit"
	Producer.Commit = "test-commit"
	Producer.BuildInfo.GoVersion = "go-test"
}

// TestCollectFixturePipeline pins the collection contract on labeled
// fixtures: both sources parse through the real parsers, records are
// relabeled fixture://, the merged staging file is canonical, and the
// provenance documents carry the raw content hashes.
func TestCollectFixturePipeline(t *testing.T) {
	stampTool()
	cfgPath, fixDir := writeTestEnv(t, true, true)
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "staging")
	stats, err := Run("1.1.0", cfg, out, fixDir)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	if stats.Observations != 2 {
		t.Fatalf("observations = %d, want 2", stats.Observations)
	}
	if stats.BySource["iana-ipv4-special-registry"] != 1 || stats.BySource["iana-ipv6-special-registry"] != 1 {
		t.Fatalf("by_source = %v", stats.BySource)
	}
	if stats.ByType["cidr"] != 2 {
		t.Fatalf("by_type = %v", stats.ByType)
	}
	if stats.Errors != nil {
		t.Fatalf("clean run must record no errors, got %v", stats.Errors)
	}
	// merged staging observations carry fixture provenance
	b, err := os.ReadFile(filepath.Join(out, "observations.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 2 {
		t.Fatalf("staging has %d lines, want 2", len(lines))
	}
	for _, l := range lines {
		if !strings.Contains(l, `"kind":"fixture"`) || !strings.Contains(l, `"url":"fixture://`) {
			t.Fatalf("record lacks fixture provenance: %q", l)
		}
	}
	// sorted by asset_id (canonical merge order)
	if !strings.Contains(lines[0], "2001:db8::/32") {
		t.Fatalf("merge order wrong: first line must be the smaller asset_id (2001:db8::/32): %q", lines[0][:80])
	}
	// provenance documents carry the content hash of the raw fixture
	prov := filepath.Join(out, "provenance", "iana-ipv4-special-registry.json")
	pb, err := os.ReadFile(prov)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(pb), `"content_sha256"`) || !strings.Contains(string(pb), "NOT production data") {
		t.Fatalf("provenance doc incomplete: %q", pb[:80])
	}
	// staging.json carries the tool identity (ISS-024)
	sb, err := os.ReadFile(filepath.Join(out, "staging.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(sb), `"commit": "test-commit"`) {
		t.Fatalf("staging.json lacks the producing commit: %s", sb[:120])
	}
}

// TestCollectFailClosed pins the fail-closed contract: a broken source
// records the error in staging.json, refuses the run, and still keeps the
// diagnostics on disk for inspection.
func TestCollectFailClosed(t *testing.T) {
	stampTool()
	cfgPath, fixDir := writeTestEnv(t, true, false) // v6 fixture is broken
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "staging")
	stats, err := Run("1.1.0", cfg, out, fixDir)
	if err == nil {
		t.Fatalf("broken source must fail the run, got %+v", stats)
	}
	if len(stats.Errors) == 0 {
		t.Fatal("stats.Errors must record the failure")
	}
	// staging.json on disk carries the errors (nothing downstream consumes it)
	sb, err := os.ReadFile(filepath.Join(out, "staging.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(sb), `"errors"`) || strings.Contains(string(sb), `[]`) {
		t.Fatalf("staging.json.errors must be filled: %s", sb[:160])
	}
	// diagnostics stay on disk
	if _, err := os.Stat(filepath.Join(out, "provenance", "iana-ipv4-special-registry.json")); err != nil {
		t.Fatal("healthy source provenance must remain for inspection")
	}
}
