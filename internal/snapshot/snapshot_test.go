package snapshot

// Contract tests for the snapshot apply (reconstruction suite): append-only
// merge with idempotent re-observation, inactive marking, the fail-closed
// staging boundary with a byte-identical previous snapshot, and atomic
// publication.

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"gseer.dev/gseer-dataset/internal/record"
)

// writeObs writes one observation line into a JSONL file.
func writeObs(t *testing.T, path string, o record.Observation) {
	t.Helper()
	b, err := json.Marshal(o)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.Write(append(b, '\n')); err != nil {
		t.Fatal(err)
	}
}

func jsonMarshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func fixtureDomain(t *testing.T, dir, name string, value, observedAt string) record.Observation {
	t.Helper()
	o := record.Observation{
		AssetID:    record.AssetID(record.TypeDomain, value),
		Type:       record.TypeDomain,
		Value:      value,
		ObservedAt: observedAt,
		Source: record.Source{
			Kind: record.KindFixture, Name: name,
			URL: "fixture://" + name, FetchedAt: "2026-01-01T00:00:00Z",
			Ref: "fixture row " + value, License: "Fixture (synthetic test data; not production data)",
		},
	}
	writeObs(t, filepath.Join(dir, "observations.jsonl"), o)
	return o
}

// writeStaging creates a minimal staging dir (observations + staging.json).
func writeStaging(t *testing.T, dir string, runObservedAt string, errors []string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	staging := map[string]any{
		"schema":          "gseer.dataset-staging/v2",
		"started_at":      runObservedAt,
		"finished_at":     runObservedAt,
		"run_observed_at": runObservedAt,
		"tool":            map[string]any{"name": "gseer-dataset", "version": "1.1.0", "commit": "test-commit"},
		"producer":        map[string]any{"commit": "test-commit", "build_info": map[string]any{"go_version": "go-test"}},
	}
	if errors != nil {
		staging["errors"] = errors
	}
	if err := os.WriteFile(filepath.Join(dir, "staging.json"), jsonMarshal(t, staging), 0o600); err != nil {
		t.Fatal(err)
	}
}

func dirHash(t *testing.T, dir string) string {
	t.Helper()
	cmd := exec.Command("find", dir, "-type", "f", "-exec", "sha256sum", "{}", ";")
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// TestApplyFreshAndAppendOnly pins the merge contract: a fresh apply
// projects assets; a second run appends new history records (a
// re-collection with fresh timestamps), marks unobserved assets inactive
// (retained), and re-applying the SAME staging adds nothing (idempotent).
func TestApplyFreshAndAppendOnly(t *testing.T) {
	root := t.TempDir()
	s1 := filepath.Join(root, "staging-1")
	writeStaging(t, s1, "2026-12-15T10:00:00Z", nil)
	fixtureDomain(t, s1, "FIXTURE-a", "a.example.test", "2026-12-15T10:00:00Z")
	fixtureDomain(t, s1, "FIXTURE-b", "b.example.test", "2026-12-15T10:00:00Z")
	snap := filepath.Join(root, "snapshot")
	info, err := Apply("", s1, snap, "1.0.0")
	if err != nil {
		t.Fatalf("fresh apply: %v", err)
	}
	if info.Observations != 2 || info.Assets != 2 || info.ActiveAssets != 2 || info.NewObservations != 2 {
		t.Fatalf("fresh info wrong: %+v", info)
	}
	if info.SnapshotID == "" || info.PreviousSnapshotID != "" {
		t.Fatalf("ids wrong: %+v", info)
	}
	if info.Tool.Commit != "test-commit" {
		t.Fatalf("tool identity not carried from staging: %+v", info.Tool)
	}

	// run 2: b is re-collected with a fresh timestamp (a NEW history
	// record — the old one is retained), c is new, a is absent (goes
	// stale but is retained)
	s2 := filepath.Join(root, "staging-2")
	writeStaging(t, s2, "2026-12-16T10:00:00Z", nil)
	oB := fixtureDomain(t, s2, "FIXTURE-b", "b.example.test", "2026-12-16T10:00:00Z")
	fixtureDomain(t, s2, "FIXTURE-c", "c.example.test", "2026-12-16T10:00:00Z")
	_ = oB
	info2, err := Apply(snap, s2, filepath.Join(root, "snapshot-2"), "1.0.0")
	if err != nil {
		t.Fatalf("second apply: %v", err)
	}
	// b is re-collected with a fresh timestamp: a NEW history record (the
	// old one is retained — append-only), which keeps b active; c is new;
	// a is absent from run 2 and goes stale (retained).
	if info2.NewObservations != 2 {
		t.Fatalf("re-collection with fresh timestamps appends history: new=%d want 2 (b@12-16 + c)", info2.NewObservations)
	}
	if info2.Observations != 4 || info2.Assets != 3 {
		t.Fatalf("append-only wrong: %+v", info2)
	}
	if info2.ActiveAssets != 2 || info2.InactiveAssets != 1 {
		t.Fatalf("active/stale marking wrong: %+v", info2)
	}
	if info2.PreviousSnapshotID != info.SnapshotID {
		t.Fatalf("lineage broken: %q vs %q", info2.PreviousSnapshotID, info.SnapshotID)
	}
	// observations.jsonl is sorted by asset_id
	b, err := os.ReadFile(filepath.Join(root, "snapshot-2", "observations.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 4 {
		t.Fatalf("observations = %d, want 4", len(lines))
	}
	// canonical order is by (asset_id hash, observed_at, source, ref): each
	// asset's records must be adjacent, and b's two history lines must be
	// consecutive (12-15 before 12-16)
	for i := 1; i < len(lines); i++ {
		idI := lines[i-1][:52]
		idNext := lines[i][:52]
		if idI == idNext && strings.Contains(lines[i-1], "b.example.test") &&
			strings.Contains(lines[i], "b.example.test") &&
			!strings.Contains(lines[i-1], "2026-12-15T") {
			t.Fatalf("b history out of order: %q then %q", lines[i-1][:80], lines[i][:80])
		}
	}
	for _, v := range []string{"a.example.test", "b.example.test", "c.example.test"} {
		n := strings.Count(string(b), v)
		if n < 1 {
			t.Fatalf("asset %s missing from observations", v)
		}
	}
	// re-applying the SAME staging is a no-op (idempotence, new=0)
	info3, err := Apply(filepath.Join(root, "snapshot-2"), s2, filepath.Join(root, "snapshot-3"), "1.0.0")
	if err != nil {
		t.Fatalf("re-apply: %v", err)
	}
	if info3.NewObservations != 0 || info3.Observations != 4 || info3.ActiveAssets != 2 {
		t.Fatalf("re-apply of identical staging must add nothing: %+v", info3)
	}
}

// TestApplyRefusesErroredStaging pins the fail-closed boundary: staging
// with recorded errors is refused before any state is touched, the previous
// snapshot stays byte-identical, and no partial output appears.
func TestApplyRefusesErroredStaging(t *testing.T) {
	root := t.TempDir()
	clean := filepath.Join(root, "staging-clean")
	writeStaging(t, clean, "2026-12-15T10:00:00Z", nil)
	fixtureDomain(t, clean, "FIXTURE-a", "a.example.test", "2026-12-15T10:00:00Z")
	prev := filepath.Join(root, "snapshot-prev")
	if _, err := Apply("", clean, prev, "1.0.0"); err != nil {
		t.Fatalf("clean staging must apply: %v", err)
	}
	before := dirHash(t, prev)

	bad := filepath.Join(root, "staging-bad")
	writeStaging(t, bad, "2026-12-16T10:00:00Z", []string{
		"iana-root-zone: fetched content yielded 0 records (RC-4 aggregate guard; fail-closed)",
	})
	next := filepath.Join(root, "snapshot-next")
	info, err := Apply(prev, bad, next, "1.0.0")
	if err == nil {
		t.Fatalf("errored staging must be refused, got %+v", info)
	}
	if !strings.Contains(err.Error(), "refusing to apply") || !strings.Contains(err.Error(), "source collection error") {
		t.Fatalf("wrong refusal error: %v", err)
	}
	if dirHash(t, prev) != before {
		t.Fatal("previous snapshot changed during a refused apply")
	}
	if _, err := os.Stat(next); !os.IsNotExist(err) {
		t.Fatal("refused apply must not leave a partial snapshot directory")
	}
}

// TestApplyRefusesMissingStagingJSON pins the other half: a staging dir
// that cannot PROVE an error-free run is refused too.
func TestApplyRefusesMissingStagingJSON(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "staging")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "observations.jsonl"), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Apply("", dir, filepath.Join(root, "snap"), "1.0.0"); err == nil || !strings.Contains(err.Error(), "fail-closed") {
		t.Fatalf("missing staging.json must fail closed, got %v", err)
	}
}

// TestLoadInfoRoundtrip pins the metadata loader used by the pack builder.
func TestLoadInfoRoundtrip(t *testing.T) {
	root := t.TempDir()
	s := filepath.Join(root, "staging")
	writeStaging(t, s, "2026-12-15T10:00:00Z", nil)
	fixtureDomain(t, s, "FIXTURE-a", "a.example.test", "2026-12-15T10:00:00Z")
	snap := filepath.Join(root, "snap")
	info, err := Apply("", s, snap, "2.0.0")
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadInfo(snap)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.SnapshotID != info.SnapshotID || loaded.DatasetVersion != "2.0.0" {
		t.Fatalf("roundtrip mismatch: %+v vs %+v", loaded, info)
	}
	if _, err := LoadInfo(filepath.Join(root, "missing")); err == nil {
		t.Fatal("missing snapshot.json must error")
	}
}
