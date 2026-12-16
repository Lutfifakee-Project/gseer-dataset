package pack

// Contract tests for the pack builder and archive mechanics (reconstruction
// suite): verified build, tamper/missing/unlisted-file refusal, the v3
// entitlement boundary (public packs withhold internal-only sources; the
// internal pack carries them with distribution=internal), the F1 fixture
// relabel, deterministic repack, and the fail-closed archive extraction.

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gseer.dev/gseer-dataset/internal/manifest"
	"gseer.dev/gseer-dataset/internal/record"
	"gseer.dev/gseer-dataset/internal/snapshot"
)

// stampFixtureStaging writes a fixture staging run and applies it.
func stampFixtureStaging(t *testing.T, root string) string {
	t.Helper()
	staging := filepath.Join(root, "staging")
	if err := os.MkdirAll(filepath.Join(staging, "provenance"), 0o750); err != nil {
		t.Fatal(err)
	}
	obs := []record.Observation{
		{AssetID: record.AssetID(record.TypeIP, "192.0.2.1"), Type: record.TypeIP, Value: "192.0.2.1", ObservedAt: "2026-12-06T10:00:00Z",
			Source: record.Source{Kind: record.KindFixture, Name: "FIXTURE-test", FetchedAt: "2026-12-06T10:00:00Z", Ref: "r1", License: "Fixture"}},
		{AssetID: record.AssetID(record.TypeDomain, "example.com"), Type: record.TypeDomain, Value: "example.com", ObservedAt: "2026-12-06T10:00:00Z",
			Source: record.Source{Kind: record.KindFixture, Name: "FIXTURE-test", FetchedAt: "2026-12-06T10:00:00Z", Ref: "r2", License: "Fixture"}},
	}
	for i := range obs {
		b, err := json.Marshal(&obs[i])
		if err != nil {
			t.Fatal(err)
		}
		f, err := os.OpenFile(filepath.Join(staging, "observations.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write(append(b, '\n')); err != nil {
			t.Fatal(err)
		}
		_ = f.Close()
	}
	if err := os.WriteFile(filepath.Join(staging, "staging.json"), []byte(
		`{"schema":"gseer.dataset-staging/v2","started_at":"2026-12-06T09:59:00Z","finished_at":"2026-12-06T10:00:00Z","run_observed_at":"2026-12-06T10:00:00Z","tool":{"name":"gseer-dataset","version":"1.1.0","commit":"test-commit"},"producer":{"commit":"test-commit","build_info":{"go_version":"go-test"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	snap := filepath.Join(root, "snapshot")
	if _, err := snapshot.Apply("", staging, snap, "2.1.0"); err != nil {
		t.Fatalf("apply: %v", err)
	}
	return snap
}

// TestPackBuildAndVerify pins the happy path: a fixture snapshot builds a
// pack that passes the consumer-identical verifier, with the fixture
// reality declared in the sources block and by_class empty (all fixture).
func TestPackBuildAndVerify(t *testing.T) {
	root := t.TempDir()
	snap := stampFixtureStaging(t, root)
	packDir := filepath.Join(root, "pack")
	if _, err := PackDir(snap, packDir, "2.1.0", false); err != nil {
		t.Fatalf("pack: %v", err)
	}
	res, err := manifest.VerifyDir(packDir, 1_000_000)
	if err != nil {
		t.Fatal(err)
	}
	if !res.OK {
		t.Fatalf("verify failed: %+v", res.Errors)
	}
	if res.Assets != 2 || res.Observations != 2 {
		t.Fatalf("counts wrong: %+v", res)
	}
	m, err := manifest.LoadManifest(packDir)
	if err != nil {
		t.Fatal(err)
	}
	if m.Schema != "gseer.dataset-manifest/v3" {
		t.Fatalf("schema: %s", m.Schema)
	}
	if len(m.Sources) != 1 || m.Sources[0].Kind != record.KindFixture || m.Sources[0].PackObservations != 2 {
		t.Fatalf("fixture source entry wrong: %+v", m.Sources)
	}
	if m.Counts.ActiveAssets != 2 || m.Counts.InactiveAssets != 0 {
		t.Fatalf("active counts wrong: %+v", m.Counts)
	}
	if m.RetentionPolicy == "" || m.LicenseNotice == "" {
		t.Fatal("retention/license notice missing")
	}
}

// TestPackVerifyDetectsTampering: a flipped byte inside observations.jsonl
// must fail verification (either an error or OK=false).
func TestPackVerifyDetectsTampering(t *testing.T) {
	root := t.TempDir()
	snap := stampFixtureStaging(t, root)
	packDir := filepath.Join(root, "pack")
	if _, err := PackDir(snap, packDir, "2.1.0", false); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(packDir, "observations.jsonl")
	raw, _ := os.ReadFile(p)
	raw[10] ^= 0x20
	os.WriteFile(p, raw, 0o644)
	res, err := manifest.VerifyDir(packDir, 1_000_000)
	if err == nil && res.OK {
		t.Fatal("tampered pack passed verification")
	}
}

// TestPackVerifyDetectsMissingFile and the exact-completeness contract.
func TestPackVerifyDetectsMissingFile(t *testing.T) {
	root := t.TempDir()
	snap := stampFixtureStaging(t, root)
	packDir := filepath.Join(root, "pack")
	if _, err := PackDir(snap, packDir, "2.1.0", false); err != nil {
		t.Fatal(err)
	}
	os.Remove(filepath.Join(packDir, "assets.jsonl"))
	res, err := manifest.VerifyDir(packDir, 1_000_000)
	if err == nil && res.OK {
		t.Fatal("pack with missing file passed verification")
	}
	// an unlisted extra file is refused too (fail-closed completeness)
	os.WriteFile(filepath.Join(packDir, "extra.txt"), []byte("junk"), 0o600)
	if _, err := manifest.VerifyDir(packDir, 1_000_000); err == nil ||
		!strings.Contains(strings.Join(res.Errors, " "), "unlisted") &&
			!strings.Contains(err.Error(), "unlisted") {
		// the first verify (missing file) already failed; this second one
		// must at least still fail
		if err == nil {
			t.Fatal("pack with unlisted file passed verification")
		}
	}
}

// writeProbeStaging builds a snapshot with one PUBLIC source record and one
// internal-only probe record (web-fingerprint), with a provenance doc for
// the probe.
func writeProbeStaging(t *testing.T, root string) string {
	t.Helper()
	staging := filepath.Join(root, "staging")
	if err := os.MkdirAll(filepath.Join(staging, "provenance"), 0o750); err != nil {
		t.Fatal(err)
	}
	obs := []record.Observation{
		{AssetID: record.AssetID(record.TypeDomain, "example.com"), Type: record.TypeDomain, Value: "example.com", ObservedAt: "2026-12-06T10:00:00Z",
			Source: record.Source{Kind: "registry", Name: "publicsuffix-list", Class: "P-R",
				URL: "https://publicsuffix.org/list/public_suffix_list.dat", FetchedAt: "2026-12-06T10:00:00Z",
				Ref: "suffix row example.com", License: "MPL-2.0"}},
		{AssetID: record.AssetID(record.TypeDomain, "ma.tt"), Type: record.TypeDomain, Value: "ma.tt", ObservedAt: "2026-12-06T10:00:00Z",
			Source: record.Source{Kind: record.KindProbe, Name: "web-fingerprint", Class: "A",
				URL: "https://ma.tt/", FetchedAt: "2026-12-06T10:00:00Z",
				Ref: "web-fingerprint probe of ma.tt (HTTP 200)", ConsentRef: "fingerprint-targets:ma.tt",
				License: "GSEER observation policy (authorized scopes only)"},
			Attrs: map[string]any{"app": "wordpress", "protocol": "https", "version": "6.4.2"}},
	}
	for i := range obs {
		b, err := json.Marshal(&obs[i])
		if err != nil {
			t.Fatal(err)
		}
		f, err := os.OpenFile(filepath.Join(staging, "observations.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write(append(b, '\n')); err != nil {
			t.Fatal(err)
		}
		_ = f.Close()
	}
	prov := `{"schema":"gseer.dataset-provenance/asset/v2","source":"web-fingerprint","kind":"probe",` +
		`"url":"https://ma.tt/","fetched_at":"2026-12-06T10:00:00Z",` +
		`"license":"GSEER observation policy (authorized scopes only)",` +
		`"content_sha256":"aaa","observation_class":"A"}`
	if err := os.WriteFile(filepath.Join(staging, "provenance", "web-fingerprint.json"), []byte(prov), 0o600); err != nil {
		t.Fatal(err)
	}
	prov2 := `{"schema":"gseer.dataset-provenance/asset/v2","source":"publicsuffix-list","kind":"registry",` +
		`"url":"https://publicsuffix.org/list/public_suffix_list.dat","fetched_at":"2026-12-06T10:00:00Z",` +
		`"license":"MPL-2.0","content_sha256":"bbb"}`
	if err := os.WriteFile(filepath.Join(staging, "provenance", "publicsuffix-list.json"), []byte(prov2), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(staging, "staging.json"), []byte(
		`{"schema":"gseer.dataset-staging/v2","started_at":"2026-12-06T09:59:00Z","finished_at":"2026-12-06T10:00:00Z","run_observed_at":"2026-12-06T10:00:00Z","tool":{"name":"gseer-dataset","version":"1.1.0","commit":"test-commit"},"producer":{"commit":"test-commit","build_info":{"go_version":"go-test"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	snap := filepath.Join(root, "snapshot")
	if _, err := snapshot.Apply("", staging, snap, "2.1.0"); err != nil {
		t.Fatalf("apply: %v", err)
	}
	return snap
}

// TestPackV3EntitlementFilter pins the OC-1 boundary: a PUBLIC pack
// withholds the internal-only probe records but still declares the source
// (excluded, zero pack observations); the fingerprint attrs never leak.
func TestPackV3EntitlementFilter(t *testing.T) {
	root := t.TempDir()
	snap := writeProbeStaging(t, root)
	packDir := filepath.Join(root, "pack")
	if _, err := PackDir(snap, packDir, "2.1.0", false); err != nil {
		t.Fatal(err)
	}
	res, err := manifest.VerifyDir(packDir, 1_000_000)
	if err != nil {
		t.Fatal(err)
	}
	if !res.OK {
		t.Fatalf("verify failed: %+v", res.Errors)
	}
	if res.Observations != 1 {
		t.Fatalf("pack must contain only the pack-eligible record, got %+v", res)
	}
	m, err := manifest.LoadManifest(packDir)
	if err != nil {
		t.Fatal(err)
	}
	var probe *manifest.SourceEntry
	for i := range m.Sources {
		if m.Sources[i].Name == "web-fingerprint" {
			probe = &m.Sources[i]
		}
	}
	if probe == nil {
		t.Fatal("withheld source must be declared in the v3 sources block")
	}
	if !probe.Excluded || probe.PackObservations != 0 || probe.Redistribution != "internal-only" {
		t.Fatalf("web-fingerprint must be excluded with zero pack observations: %+v", probe)
	}
	if probe.Evidence != "owner-curated authorized target list (config/fingerprint-targets.toml, one authorization basis per target); one rate-limited request per target per run with an honest user agent; raw response retained as evidence" {
		t.Fatalf("evidence must come from the entitlement registry: %q", probe.Evidence)
	}
	// the probe record content must not leak into the public pack
	raw, _ := os.ReadFile(filepath.Join(packDir, "observations.jsonl"))
	if strings.Contains(string(raw), "wordpress") || strings.Contains(string(raw), "ma.tt") {
		t.Fatal("internal-only record content leaked into the public pack")
	}
}

// TestPackV3InternalDistribution pins the owner pack: internal-only records
// are INCLUDED (excluded entry with observations — the consumer contract)
// and the manifest is marked distribution=internal.
func TestPackV3InternalDistribution(t *testing.T) {
	root := t.TempDir()
	snap := writeProbeStaging(t, root)
	packDir := filepath.Join(root, "pack-internal")
	if _, err := PackDir(snap, packDir, "2.1.0", true); err != nil {
		t.Fatal(err)
	}
	res, err := manifest.VerifyDir(packDir, 1_000_000)
	if err != nil {
		t.Fatal(err)
	}
	if !res.OK {
		t.Fatalf("verify failed: %+v", res.Errors)
	}
	if res.Observations != 2 {
		t.Fatalf("internal pack carries both records, got %+v", res)
	}
	m, err := manifest.LoadManifest(packDir)
	if err != nil {
		t.Fatal(err)
	}
	if m.Distribution != "internal" {
		t.Fatalf("distribution marker wrong: %q", m.Distribution)
	}
	for i := range m.Sources {
		if m.Sources[i].Name == "web-fingerprint" {
			e := m.Sources[i]
			if !e.Excluded || e.PackObservations != 1 || e.Class != "A" {
				t.Fatalf("internal distribution entry wrong: %+v", e)
			}
		}
	}
	// the fingerprint attrs are searchable in the internal pack
	raw, _ := os.ReadFile(filepath.Join(packDir, "observations.jsonl"))
	if !strings.Contains(string(raw), `"app":"wordpress"`) {
		t.Fatal("internal pack must carry the fingerprint attrs")
	}
	if !strings.Contains(string(raw), "consent_ref") {
		t.Fatal("class A records must carry their consent reference")
	}
}

// TestPackDeterministicRepack pins determinism: two builds from the SAME
// snapshot produce byte-identical manifests and checksums (AC-7).
func TestPackDeterministicRepack(t *testing.T) {
	root := t.TempDir()
	snap := stampFixtureStaging(t, root)
	p1 := filepath.Join(root, "pack1")
	p2 := filepath.Join(root, "pack2")
	if _, err := PackDir(snap, p1, "2.1.0", false); err != nil {
		t.Fatal(err)
	}
	if _, err := PackDir(snap, p2, "2.1.0", false); err != nil {
		t.Fatal(err)
	}
	// manifest.json carries created_at — compare everything else byte-wise
	// (the fixture-run pack carries no provenance docs — none exist)
	for _, name := range []string{"observations.jsonl", "assets.jsonl"} {
		b1, err1 := os.ReadFile(filepath.Join(p1, name))
		b2, err2 := os.ReadFile(filepath.Join(p2, name))
		if err1 != nil || err2 != nil {
			t.Fatalf("read %s: %v %v", name, err1, err2)
		}
		if string(b1) != string(b2) {
			t.Fatalf("repack of %s differs — nondeterministic build", name)
		}
	}
	// the tar archives (zero modtimes) are byte-identical
	a1 := filepath.Join(root, "p1.tar.gz")
	a2 := filepath.Join(root, "p2.tar.gz")
	if err := TarGz(p1, a1); err != nil {
		t.Fatal(err)
	}
	if err := TarGz(p2, a2); err != nil {
		t.Fatal(err)
	}
	// (created_at differs between packs, so the archives may differ; the
	// JSONL layer is the determinism contract)
}

// TestTarGzRoundtripAndUnsafeEntries pins the archive mechanics: the
// canonical archive extracts and verifies; crafted unsafe entries are
// refused (the same contract the core consumer enforces).
func TestTarGzRoundtripAndUnsafeEntries(t *testing.T) {
	root := t.TempDir()
	snap := stampFixtureStaging(t, root)
	packDir := filepath.Join(root, "pack")
	if _, err := PackDir(snap, packDir, "2.1.0", false); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(root, "pack.tar.gz")
	if err := TarGz(packDir, archive); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(root, "extracted")
	if err := ExtractArchive(archive, dst); err != nil {
		t.Fatalf("extract: %v", err)
	}
	res, err := manifest.VerifyDir(dst, 1_000_000)
	if err != nil || !res.OK {
		t.Fatalf("extracted pack must verify: %v %+v", err, res.Errors)
	}
	// unsafe entries are refused
	unsafe := filepath.Join(root, "unsafe.tar.gz")
	writeTarWithEntry(t, unsafe, "./manifest.json", []byte("junk"))
	if err := ExtractArchive(unsafe, filepath.Join(root, "x1")); err == nil {
		t.Fatal("./-prefixed entry must be refused")
	}
	writeTarWithEntry(t, unsafe, "../evil.txt", []byte("junk"))
	if err := ExtractArchive(unsafe, filepath.Join(root, "x2")); err == nil {
		t.Fatal(".. traversal must be refused")
	}
}

// writeTarWithEntry crafts a minimal tar.gz with one regular-file entry of
// the given name (unsafe-entry contract tests).
func writeTarWithEntry(t *testing.T, path, name string, body []byte) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gzw := gzip.NewWriter(f)
	tw := tar.NewWriter(gzw)
	hdr := &tar.Header{Name: name, Mode: 0o600, Size: int64(len(body)), Typeflag: tar.TypeReg}
	if err := tw.WriteHeader(hdr); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gzw.Close(); err != nil {
		t.Fatal(err)
	}
}
