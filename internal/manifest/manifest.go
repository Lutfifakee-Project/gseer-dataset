// Package manifest implements the gseer.dataset-manifest contract on the
// producer side: build, write and verify pack manifests. VerifyDir mirrors
// the consumer-side verification (gseer core packloader) exactly — a pack
// that does not pass here cannot pass a consumer either (fail-closed on
// both sides).
package manifest

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gseer.dev/gseer-dataset/internal/entitlement"
	"gseer.dev/gseer-dataset/internal/record"
	"gseer.dev/gseer-dataset/internal/snapshot"
	"gseer.dev/gseer-dataset/internal/source"
)

// RetentionText is the policy statement embedded in every pack manifest.
const RetentionText = "Append-only: observations are never modified or deleted by normal updates; assets unseen in the latest collection run are marked inactive (stale) and retained with full history; permanent deletion is not performed by gseer-dataset v1.0.0. Retention rules are uniform across classes in Phase 1; per-class TTL is a Phase 2+ owner decision."

// LicenseText is the pack-level license notice.
const LicenseText = "See NOTICE.md. IANA data: IANA Data Terms of Use. PSL: MPL-2.0. DB-IP Country Lite: CC BY 4.0 (Contains data from DB-IP.com). DNS observations: collected by the GSEER Dataset collector. Pack provenance documents carry per-source fetch metadata (URLs, content hashes, counts), never record data."

// FileEntry mirrors the manifest file table.
type FileEntry struct {
	SHA256  string `json:"sha256"`
	Size    int64  `json:"size"`
	Records int64  `json:"records,omitempty"`
}

// Counts mirrors the manifest counts block (ByClass is the v2 addition).
type Counts struct {
	Assets          int            `json:"assets"`
	Observations    int            `json:"observations"`
	ActiveAssets    int            `json:"active_assets"`
	InactiveAssets  int            `json:"inactive_assets"`
	NewObservations int            `json:"new_observations_in_snapshot"`
	ByType          map[string]int `json:"by_type"`
	BySource        map[string]int `json:"by_source"`
	ByCountry       map[string]int `json:"by_country"`
	ByClass         map[string]int `json:"by_class,omitempty"`
}

// Freshness mirrors the manifest freshness block.
type Freshness struct {
	SnapshotStartedAt  string `json:"snapshot_started_at"`
	SnapshotFinishedAt string `json:"snapshot_finished_at"`
	RunObservedAt      string `json:"run_observed_at"`
	OldestObservation  string `json:"oldest_observation"`
	NewestObservation  string `json:"newest_observation"`
}

// SourceEntry is the v3 per-source entitlement block entry.
type SourceEntry struct {
	Name             string `json:"name"`
	Kind             string `json:"kind"`
	Class            string `json:"class,omitempty"`
	URL              string `json:"url,omitempty"`
	License          string `json:"license"`
	Redistribution   string `json:"redistribution"`
	Attribution      string `json:"attribution,omitempty"`
	Evidence         string `json:"evidence"`
	ContentSHA       string `json:"content_sha256,omitempty"`
	FetchedAt        string `json:"fetched_at,omitempty"`
	PackObservations int    `json:"pack_observations"`
	Excluded         bool   `json:"excluded"`
}

// Manifest mirrors the producer manifest (consumer-visible surface).
type Manifest struct {
	Schema             string               `json:"schema"`
	DatasetVersion     string               `json:"dataset_version"`
	SnapshotID         string               `json:"snapshot_id"`
	PreviousSnapshotID string               `json:"previous_snapshot_id,omitempty"`
	CreatedAt          string               `json:"created_at"`
	Tool               source.Tool          `json:"tool"`
	Producer           *source.Producer     `json:"producer,omitempty"`
	Counts             Counts               `json:"counts"`
	Freshness          Freshness            `json:"freshness"`
	Files              map[string]FileEntry `json:"files"`
	RetentionPolicy    string               `json:"retention_policy"`
	LicenseNotice      string               `json:"license_notice"`
	Sources            []SourceEntry        `json:"sources,omitempty"`
	Distribution       string               `json:"distribution,omitempty"`
}

// VerifyResult is the validate-command output.
type VerifyResult struct {
	OK             bool     `json:"ok"`
	FilesChecked   int      `json:"files_checked"`
	Assets         int      `json:"assets"`
	Observations   int      `json:"observations"`
	DatasetVersion string   `json:"dataset_version"`
	SnapshotID     string   `json:"snapshot_id"`
	Errors         []string `json:"errors,omitempty"`
}

// maxVerifyFileBytes caps any single manifest-listed file that VerifyDir
// reads into memory (2 GiB — the same ceiling as the pack extractor and the
// core packloader's MaxFileBytes). It is a var so tests can shrink it;
// release behavior is the 2 GiB ceiling.
var maxVerifyFileBytes int64 = 2 << 30

// LoadManifest reads and parses a pack manifest.json.
func LoadManifest(packDir string) (*Manifest, error) {
	b, err := os.ReadFile(filepath.Join(packDir, "manifest.json"))
	if err != nil {
		return nil, fmt.Errorf("read manifest: %v", err)
	}
	var m Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("parse manifest: %v", err)
	}
	return &m, nil
}

// LoadSnapshotInfo re-exports the snapshot info loader (pack builder entry).
func LoadSnapshotInfo(snapDir string) (*snapshot.Info, error) {
	return snapshot.LoadInfo(snapDir)
}

// Write writes manifest.json into packDir.
func (m *Manifest) Write(packDir string) error {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(packDir, "manifest.json"), append(b, '\n'), 0o600)
}

// SortedFileNames returns deterministic file order for checksum files.
func SortedFileNames(files map[string]FileEntry) []string {
	names := make([]string, 0, len(files)+1)
	for n := range files {
		names = append(names, n)
	}
	names = append(names, "manifest.json")
	sort.Strings(names)
	return names
}

// WriteSHA256SUMS writes the pack checksum file covering manifest.json and
// every manifest-listed file.
func WriteSHA256SUMS(packDir string, m *Manifest) error {
	var b strings.Builder
	for _, name := range SortedFileNames(m.Files) {
		sum, err := fileSHA256(filepath.Join(packDir, name))
		if err != nil {
			return err
		}
		b.WriteString(sum)
		b.WriteString("  ")
		b.WriteString(name)
		b.WriteString("\n")
	}
	return os.WriteFile(filepath.Join(packDir, "SHA256SUMS"), []byte(b.String()), 0o600)
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// VerifyDir validates a pack directory: SHA256SUMS consistency, manifest
// file hashes, record validation and count consistency.
func VerifyDir(packDir string, maxRecords int64) (*VerifyResult, error) {
	res := &VerifyResult{}
	fail := func(format string, args ...any) (*VerifyResult, error) {
		res.OK = false
		res.Errors = append(res.Errors, fmt.Sprintf(format, args...))
		return res, fmt.Errorf(format, args...)
	}
	b, err := os.ReadFile(filepath.Join(packDir, "manifest.json"))
	if err != nil {
		return fail("manifest.json unreadable: %v", err)
	}
	var m Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return fail("manifest.json invalid JSON: %v", err)
	}
	switch m.Schema {
	case source.ManifestSchemaV1, source.ManifestSchemaV2, source.ManifestSchemaV3:
	default:
		return fail("manifest schema %q unsupported — this tool verifies up to %q", m.Schema, source.ManifestSchemaV3)
	}
	res.DatasetVersion = m.DatasetVersion
	res.SnapshotID = m.SnapshotID
	if m.DatasetVersion == "" || m.SnapshotID == "" {
		return fail("manifest lacks dataset_version or snapshot_id")
	}
	if len(m.Files) == 0 {
		return fail("manifest lists no files")
	}
	if m.Schema == source.ManifestSchemaV3 {
		if err := validateV3Sources(&m); err != nil {
			return fail("%v", err)
		}
	}

	sumsBytes, err := os.ReadFile(filepath.Join(packDir, "SHA256SUMS"))
	if err != nil {
		return fail("SHA256SUMS unreadable: %v", err)
	}
	sums := parseSHA256SUMS(sumsBytes)

	// fail-closed pack completeness: the directory must contain exactly the
	// manifest-listed files plus manifest.json and SHA256SUMS — any unlisted
	// file (stale leftovers from an in-place rebuild, foreign archives, extra
	// payloads) means the checksum set does not describe what is actually
	// published, so verification refuses instead of silently ignoring it.
	allowed := map[string]bool{"manifest.json": true, "SHA256SUMS": true}
	for name := range m.Files {
		allowed[name] = true
	}
	err = filepath.WalkDir(packDir, func(p string, d os.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		if d.IsDir() {
			return nil
		}
		rel, rerr := filepath.Rel(packDir, p)
		if rerr != nil {
			return rerr
		}
		rel = filepath.ToSlash(rel)
		if !allowed[rel] {
			return fmt.Errorf("unlisted file %q (pack must contain exactly manifest.json, SHA256SUMS and the manifest-listed files)", rel)
		}
		return nil
	})
	if err != nil {
		return fail("pack dir completeness: %v", err)
	}

	// every manifest file: hash + size (size pre-check BEFORE reading: a
	// pack that claims or carries a file larger than the cap is refused
	// without reading — no memory blowup, and a manifest that lies about
	// size cannot smuggle a bigger file past the hash check)
	names := make([]string, 0, len(m.Files))
	for name := range m.Files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		fe := m.Files[name]
		res.FilesChecked++
		p := filepath.Join(packDir, name)
		fi, serr := os.Stat(p)
		if serr != nil {
			return fail("manifest file %s unreadable: %v", name, serr)
		}
		if fi.Size() > maxVerifyFileBytes {
			return fail("manifest file %s is %d bytes, exceeding the verification size cap of %d bytes — refusing to read", name, fi.Size(), maxVerifyFileBytes)
		}
		if fi.Size() != fe.Size {
			return fail("manifest size mismatch for %s (manifest %d, actual %d)", name, fe.Size, fi.Size())
		}
		data, rerr := os.ReadFile(p)
		if rerr != nil {
			return fail("manifest file %s unreadable: %v", name, rerr)
		}
		sum := sha256.Sum256(data)
		got := hex.EncodeToString(sum[:])
		if got != fe.SHA256 {
			return fail("manifest hash mismatch for %s (manifest %s, actual %s)", name, fe.SHA256, got)
		}
		if s, ok := sums[name]; !ok || s != got {
			return fail("SHA256SUMS mismatch for %s", name)
		}
	}
	if _, ok := sums["manifest.json"]; !ok {
		return fail("SHA256SUMS lacks entry for manifest.json")
	}
	for name := range sums {
		if _, ok := m.Files[name]; !ok && name != "manifest.json" && name != "SHA256SUMS" {
			return fail("SHA256SUMS references unknown file %s", name)
		}
	}

	// stream-validate every record (mirrors the consumer side)
	obsCount, byClass, nonFixture, perSource, err := streamVerifyObservations(packDir, &m, maxRecords)
	if err != nil {
		return fail("%v", err)
	}
	res.Observations = obsCount
	if m.Schema == source.ManifestSchemaV2 || m.Schema == source.ManifestSchemaV3 {
		if err := checkByClassInvariant(&m, byClass, nonFixture); err != nil {
			return fail("%v", err)
		}
	}
	if m.Schema == source.ManifestSchemaV3 {
		for _, e := range m.Sources {
			if perSource[e.Name] != e.PackObservations {
				return fail("sources entry %q pack_observations %d != %d in content", e.Name, e.PackObservations, perSource[e.Name])
			}
		}
	}
	assetsCount, err := streamVerifyAssets(packDir, maxRecords)
	if err != nil {
		return fail("%v", err)
	}
	res.Assets = assetsCount
	if obsCount != m.Counts.Observations {
		return fail("manifest observations=%d but pack has %d", m.Counts.Observations, obsCount)
	}
	if assetsCount != m.Counts.Assets {
		return fail("manifest assets=%d but pack has %d", m.Counts.Assets, assetsCount)
	}
	if fe, ok := m.Files["observations.jsonl"]; !ok || fe.Records != int64(obsCount) {
		return fail("observations.jsonl records entry mismatch")
	}
	if fe, ok := m.Files["assets.jsonl"]; !ok || fe.Records != int64(assetsCount) {
		return fail("assets.jsonl records entry mismatch")
	}
	res.OK = true
	return res, nil
}

// validateV3Sources mirrors the consumer entitlement block validation:
// well-formed entries, unique names, redistribution consistency.
func validateV3Sources(m *Manifest) error {
	if len(m.Sources) == 0 {
		return fmt.Errorf("v3 manifest carries no sources block")
	}
	declared := map[string]bool{}
	for i := range m.Sources {
		e := &m.Sources[i]
		if e.Name == "" || e.License == "" || (e.Evidence == "" && e.Kind != record.KindFixture) {
			return fmt.Errorf("sources entry %d lacks name/license/evidence", i)
		}
		if declared[e.Name] {
			return fmt.Errorf("sources entry %q declared twice", e.Name)
		}
		declared[e.Name] = true
		switch e.Redistribution {
		case entitlement.RedistributionAllowed:
			if e.Excluded {
				return fmt.Errorf("sources entry %q: redistribution allowed but marked excluded", e.Name)
			}
		case entitlement.RedistributionInternalOnly:
			if m.Distribution == "internal" {
				if !e.Excluded || e.PackObservations <= 0 {
					return fmt.Errorf("sources entry %q: internal distribution must carry excluded entries with observations", e.Name)
				}
			} else if !e.Excluded || e.PackObservations != 0 {
				return fmt.Errorf("sources entry %q: internal-only must be excluded with zero pack observations", e.Name)
			}
		default:
			return fmt.Errorf("sources entry %q: unknown redistribution %q", e.Name, e.Redistribution)
		}
	}
	return nil
}

func parseSHA256SUMS(b []byte) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "  ", 2)
		if len(parts) != 2 {
			continue
		}
		out[strings.TrimSpace(parts[1])] = strings.TrimSpace(parts[0])
	}
	return out
}

// streamVerifyObservations validates every observation record and returns
// the counts the manifest must reconcile against.
func streamVerifyObservations(packDir string, m *Manifest, maxRecords int64) (int, map[string]int, int, map[string]int, error) {
	obsCount := 0
	byClass := map[string]int{}
	nonFixture := 0
	perSource := map[string]int{}
	var declared map[string]bool
	if m.Schema == source.ManifestSchemaV3 {
		declared = map[string]bool{}
		for i := range m.Sources {
			declared[m.Sources[i].Name] = true
		}
	}
	f, err := os.Open(filepath.Join(packDir, "observations.jsonl"))
	if err != nil {
		return 0, nil, 0, nil, fmt.Errorf("observations.jsonl unreadable: %v", err)
	}
	defer func() { _ = f.Close() }()
	dec := json.NewDecoder(bufio.NewReader(f))
	dec.UseNumber()
	for {
		var o record.Observation
		if err := dec.Decode(&o); err != nil {
			if err == io.EOF {
				break
			}
			return 0, nil, 0, nil, fmt.Errorf("observations.jsonl: %v", err)
		}
		obsCount++
		if int64(obsCount) > maxRecords {
			return 0, nil, 0, nil, fmt.Errorf("pack exceeds max observations %d", maxRecords)
		}
		if o.Source.Kind != record.KindFixture {
			nonFixture++
			c := o.Source.Class
			if c == "" {
				c = record.ClassOfKind(o.Source.Kind)
			}
			byClass[c]++
		}
		perSource[o.Source.Name]++
		if declared != nil && !declared[o.Source.Name] {
			return 0, nil, 0, nil, fmt.Errorf("observation source %q is not declared in the v3 sources block", o.Source.Name)
		}
		if err := record.ValidateObservation(&o); err != nil {
			return 0, nil, 0, nil, fmt.Errorf("observations.jsonl record %d: %v", obsCount, err)
		}
	}
	return obsCount, byClass, nonFixture, perSource, nil
}

func streamVerifyAssets(packDir string, maxRecords int64) (int, error) {
	assetsCount := 0
	f, err := os.Open(filepath.Join(packDir, "assets.jsonl"))
	if err != nil {
		return 0, fmt.Errorf("assets.jsonl unreadable: %v", err)
	}
	defer func() { _ = f.Close() }()
	dec := json.NewDecoder(bufio.NewReader(f))
	for {
		var a record.Asset
		if err := dec.Decode(&a); err != nil {
			if err == io.EOF {
				break
			}
			return assetsCount, fmt.Errorf("assets.jsonl: %v", err)
		}
		assetsCount++
		if int64(assetsCount) > maxRecords {
			return assetsCount, fmt.Errorf("pack exceeds max assets %d", maxRecords)
		}
		if err := record.ValidateAsset(&a); err != nil {
			return assetsCount, fmt.Errorf("assets.jsonl record %d: %v", assetsCount, err)
		}
	}
	return assetsCount, nil
}

// checkByClassInvariant enforces Σ by_class == non-fixture observations.
func checkByClassInvariant(m *Manifest, byClass map[string]int, nonFixture int) error {
	sum := 0
	for _, n := range m.Counts.ByClass {
		sum += n
	}
	if sum != nonFixture {
		return fmt.Errorf("by_class inconsistent: Σ by_class %d != %d non-fixture observations", sum, nonFixture)
	}
	for c, n := range byClass {
		if m.Counts.ByClass[c] != n {
			return fmt.Errorf("by_class[%q] manifest %d != pack %d", c, m.Counts.ByClass[c], n)
		}
	}
	return nil
}

// LoadSnapshotContents streams both snapshot JSONL files and validates all
// observation records (pack builder and verification entry).
func LoadSnapshotContents(snapDir string) ([]snapshot.Asset, []record.Observation, error) {
	// assets
	var assets []snapshot.Asset
	{
		f, err := os.Open(filepath.Join(snapDir, "assets.jsonl"))
		if err != nil {
			return nil, nil, err
		}
		defer f.Close()
		dec := json.NewDecoder(f)
		for {
			var a snapshot.Asset
			if err := dec.Decode(&a); err != nil {
				if err.Error() == "EOF" || err == io.EOF {
					break
				}
				return nil, nil, fmt.Errorf("assets.jsonl: %v", err)
			}
			assets = append(assets, a)
		}
	}
	// observations (validated)
	obs, err := snapshot.LoadObservations(filepath.Join(snapDir, "observations.jsonl"))
	if err != nil {
		return nil, nil, err
	}
	return assets, obs, nil
}
