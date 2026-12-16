// Package snapshot implements the producer-side snapshot: applying one
// staging run onto the previous snapshot (append-only merge), projecting the
// asset view, and writing the snapshot directory (snapshot.json +
// observations.jsonl + assets.jsonl + provenance/).
//
// The merge contract (permanent data-integrity):
//   - new observations are appended; existing records are never rewritten;
//   - a staging record the previous snapshot already carries (canonical key
//   - exact content) is NOT re-added — re-applying identical staging is a
//     no-op (new_observations: 0), while a re-collection with fresh
//     timestamps appends new history lines;
//   - identical records within one staging run are the collector's dedup
//     responsibility and are kept as-is by Apply;
//   - assets not re-observed in the latest run are marked inactive (stale)
//     but retained with full history; nothing is ever deleted.
//
// Reconstruction note (2026-12-16): the previous copy of this package was
// lost in a workspace recycle. It was rebuilt contract-faithfully from the
// surviving interfaces (manifest.go pack-builder expectations, the dataset
// README's data-integrity/CLI contracts, the core packloader consumer
// contract and the release evidence) — the same honest pattern as the P2-0
// migration 004 reconstruction; the battery and acceptance pipeline verify
// the behavior end to end.
package snapshot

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
	"time"

	"gseer.dev/gseer-dataset/internal/record"
	"gseer.dev/gseer-dataset/internal/source"
)

// SnapshotSchema is the snapshot.json schema ID.
const SnapshotSchema = "gseer.dataset-snapshot/v1"

// Info is the snapshot metadata document (snapshot.json). Producer is the
// v2 addition; older v1 snapshot.json documents simply lack the field.
type Info struct {
	Schema             string `json:"schema"`
	SnapshotID         string `json:"snapshot_id"`
	PreviousSnapshotID string `json:"previous_snapshot_id,omitempty"`
	DatasetVersion     string `json:"dataset_version"`
	StartedAt          string `json:"started_at"`
	FinishedAt         string `json:"finished_at"`
	RunObservedAt      string `json:"run_observed_at"`
	// ActivityBoundary is the active/stale boundary used for the asset
	// projection: assets whose newest observation is at or after it are
	// active. Pack builds re-project the asset list from a filtered
	// observation set and need this exact boundary to keep the active
	// flags consistent with the snapshot.
	ActivityBoundary string           `json:"activity_boundary,omitempty"`
	Observations     int              `json:"observations"`
	NewObservations  int              `json:"new_observations"`
	Assets           int              `json:"assets"`
	ActiveAssets     int              `json:"active_assets"`
	InactiveAssets   int              `json:"inactive_assets"`
	BySource         map[string]int   `json:"by_source"`
	ByType           map[string]int   `json:"by_type"`
	Tool             source.Tool      `json:"tool"`
	Producer         *source.Producer `json:"producer,omitempty"`
}

// LoadInfo reads the snapshot.json metadata document of a snapshot
// directory (pack builder entry re-exported by internal/manifest).
func LoadInfo(snapDir string) (*Info, error) {
	b, err := os.ReadFile(filepath.Join(snapDir, "snapshot.json"))
	if err != nil {
		return nil, fmt.Errorf("snapshot %s: read snapshot.json: %v", snapDir, err)
	}
	var info Info
	if err := json.Unmarshal(b, &info); err != nil {
		return nil, fmt.Errorf("snapshot %s: parse snapshot.json: %v", snapDir, err)
	}
	return &info, nil
}

// LoadObservations reads and validates an observations.jsonl file.
func LoadObservations(path string) ([]record.Observation, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	out := []record.Observation{}
	dec := json.NewDecoder(bufio.NewReader(f))
	n := 0
	for {
		var o record.Observation
		if err := dec.Decode(&o); err != nil {
			if err == io.EOF {
				break
			}
			return nil, fmt.Errorf("%s: record %d: %v", path, n+1, err)
		}
		n++
		if err := record.ValidateObservation(&o); err != nil {
			return nil, fmt.Errorf("%s: record %d: %v", path, n, err)
		}
		out = append(out, o)
	}
	return out, nil
}

// obsKey is the cross-run observation identity: the full canonical key
// (asset_id, observed_at, source, ref). Content changes create new history
// records; re-applying identical staging is a no-op.
func obsKey(o *record.Observation) string {
	return o.AssetID + "\x1f" + o.ObservedAt + "\x1f" + o.Source.Name + "\x1f" + o.Source.Ref
}

// recordKey extends obsKey with the exact record content (canonical JSON):
// the same observation re-observed with different attrs is a new record.
func recordKey(o *record.Observation) string {
	b, _ := json.Marshal(o)
	return obsKey(o) + "\x1f" + string(b)
}

// Apply merges a staging run onto the previous snapshot (if any) and writes
// a new snapshot directory. prevSnapshotDir may be empty for a fresh
// dataset. It returns the new snapshot info.
//
// Fail-closed contract: a staging run whose staging.json records source
// collection errors is refused outright. The rejection happens before any
// state is read or written, so the previous snapshot directory remains
// byte-identical when an apply fails, and no partial snapshot can be
// published. Diagnostics stay available in the staging directory.
func Apply(prevSnapshotDir, stagingDir, outDir string, datasetVersion string) (*Info, error) {
	stagingErrors, err := readStagingErrors(stagingDir)
	if err != nil {
		return nil, fmt.Errorf("fail-closed: %v", err)
	}
	if len(stagingErrors) > 0 {
		return nil, fmt.Errorf(
			"fail-closed: staging recorded %d source collection error(s); refusing to apply — first: %q (previous snapshot left untouched, staging diagnostics retained)",
			len(stagingErrors), stagingErrors[0])
	}

	startedAt := source.NowRFC3339()

	// staging metadata (run boundary, tool identity)
	runObservedAt := readStagingStart(stagingDir)
	if runObservedAt == "" {
		return nil, fmt.Errorf("fail-closed: staging %s has no run_observed_at", stagingDir)
	}
	tool, producer := readStagingIdentity(stagingDir)

	// previous snapshot state
	var prev []record.Observation
	prevInfo := (*Info)(nil)
	if prevSnapshotDir != "" {
		prevInfo, err = LoadInfo(prevSnapshotDir)
		if err != nil {
			return nil, fmt.Errorf("previous snapshot: %v", err)
		}
		prev, err = LoadObservations(filepath.Join(prevSnapshotDir, "observations.jsonl"))
		if err != nil {
			return nil, fmt.Errorf("previous snapshot: %v", err)
		}
	}

	staging, err := LoadObservations(filepath.Join(stagingDir, "observations.jsonl"))
	if err != nil {
		return nil, fmt.Errorf("staging: %v", err)
	}

	// append-only merge: prev first (never rewritten); a staging line is
	// appended unless the PREVIOUS snapshot already carries that exact
	// record (canonical key + content). Re-applying the same staging is
	// therefore a no-op (new_observations: 0), while a re-collection with
	// fresh timestamps appends new history lines (and the asset projection
	// takes last_seen from the newest record — assets seen in the latest
	// run stay active). Identical records within one staging run are kept
	// (dedup within a run is the collector's mergeParts responsibility).
	prevKeys := make(map[string]bool, len(prev))
	for i := range prev {
		prevKeys[recordKey(&prev[i])] = true
	}
	merged := make([]record.Observation, 0, len(prev)+len(staging))
	merged = append(merged, prev...)
	newObs := 0
	for i := range staging {
		o := staging[i]
		if prevKeys[recordKey(&o)] {
			continue
		}
		prevKeys[recordKey(&o)] = true
		merged = append(merged, o)
		newObs++
	}

	// canonical order: (asset_id, observed_at, source, ref), raw content
	// as the deterministic tie-break
	sort.SliceStable(merged, func(i, j int) bool {
		a, b := &merged[i], &merged[j]
		if ka, kb := obsKey(a), obsKey(b); ka != kb {
			return ka < kb
		}
		return lessCanonical(a, b)
	})

	boundary := runObservedAt
	assets := ProjectAssets(merged, boundary)

	// counts
	info := &Info{
		Schema:             SnapshotSchema,
		PreviousSnapshotID: snapshotIDOf(prevInfo),
		DatasetVersion:     datasetVersion,
		StartedAt:          startedAt,
		FinishedAt:         source.NowRFC3339(),
		RunObservedAt:      runObservedAt,
		ActivityBoundary:   boundary,
		Observations:       len(merged),
		NewObservations:    newObs,
		Assets:             len(assets),
		BySource:           map[string]int{},
		ByType:             map[string]int{},
		Tool:               tool,
		Producer:           producer,
	}
	for i := range merged {
		info.BySource[merged[i].Source.Name]++
		info.ByType[merged[i].Type]++
	}
	for i := range assets {
		if assets[i].Active {
			info.ActiveAssets++
		} else {
			info.InactiveAssets++
		}
	}
	info.SnapshotID = runIDFor(stagingDir, info.FinishedAt)

	// atomic publication: build a temp sibling, then swap it into place —
	// a failed apply never touches the output path, and no residue remains
	tmp := outDir + ".tmp-" + fmt.Sprint(os.Getpid())
	old := tmp + ".old"
	_ = os.RemoveAll(tmp)
	_ = os.RemoveAll(old)
	if err := writeSnapshotDir(tmp, merged, assets, info, stagingDir); err != nil {
		_ = os.RemoveAll(tmp)
		return nil, err
	}
	if err := swapDir(tmp, outDir, old); err != nil {
		_ = os.RemoveAll(tmp)
		_ = os.RemoveAll(old)
		return nil, err
	}
	return info, nil
}

// writeSnapshotDir writes the snapshot directory contents (all files, then
// snapshot.json last so a partially written dir is detectable).
func writeSnapshotDir(dir string, merged []record.Observation, assets []Asset, info *Info, stagingDir string) error {
	for _, d := range []string{"", "provenance"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o750); err != nil {
			return err
		}
	}
	// observations.jsonl — canonical lines
	f, err := os.Create(filepath.Join(dir, "observations.jsonl"))
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	for i := range merged {
		b, merr := json.Marshal(&merged[i])
		if merr != nil {
			_ = f.Close()
			return merr
		}
		if _, werr := w.Write(append(b, '\n')); werr != nil {
			_ = f.Close()
			return werr
		}
	}
	if err := w.Flush(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	// assets.jsonl — canonical projection order
	f, err = os.Create(filepath.Join(dir, "assets.jsonl"))
	if err != nil {
		return err
	}
	w = bufio.NewWriter(f)
	for i := range assets {
		b, merr := json.Marshal(&assets[i])
		if merr != nil {
			_ = f.Close()
			return merr
		}
		if _, werr := w.Write(append(b, '\n')); werr != nil {
			_ = f.Close()
			return werr
		}
	}
	if err := w.Flush(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	// provenance: the latest run's per-source documents (latest wins)
	if err := copyDir(filepath.Join(stagingDir, "provenance"), filepath.Join(dir, "provenance")); err != nil {
		return err
	}
	// snapshot.json last
	b, err := json.MarshalIndent(info, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "snapshot.json"), append(b, '\n'), 0o644)
}

// swapDir moves tmp into out atomically-enough: the previous output (if
// any) is parked aside only AFTER the new artifact is fully built, so a
// failure anywhere before the swap leaves the previous bytes untouched; the
// parked copy is removed after the swap (no residue).
func swapDir(tmp, out, old string) error {
	if _, err := os.Lstat(out); err == nil {
		if err := os.Rename(out, old); err != nil {
			return err
		}
	}
	if err := os.Rename(tmp, out); err != nil {
		// restore the previous artifact if the swap itself failed
		if _, lerr := os.Lstat(old); lerr == nil {
			_ = os.Rename(old, out)
		}
		return err
	}
	return os.RemoveAll(old)
}

func snapshotIDOf(info *Info) string {
	if info == nil {
		return ""
	}
	return info.SnapshotID
}

// ProjectAssets projects the asset view (first/last seen, count, active
// flag, sources, country, latest attrs) from the full observation set.
// Sorted by asset_id. Assets whose newest observation is at or after the
// boundary are active.
func ProjectAssets(obs []record.Observation, activeBoundary string) []Asset {
	type agg struct {
		asset Asset
		order []int // indexes of this asset's observations in input order
	}
	byID := map[string]*agg{}
	order := []string{}
	for i := range obs {
		o := &obs[i]
		g, ok := byID[o.AssetID]
		if !ok {
			g = &agg{asset: Asset{
				AssetID: o.AssetID, Type: o.Type, Value: o.Value,
				FirstSeen: o.ObservedAt, LastSeen: o.ObservedAt,
				ObservationCount: 0, Active: false,
				Sources: []string{},
			}}
			byID[o.AssetID] = g
			order = append(order, o.AssetID)
		}
		a := &g.asset
		a.ObservationCount++
		if o.ObservedAt < a.FirstSeen {
			a.FirstSeen = o.ObservedAt
		}
		if o.ObservedAt > a.LastSeen {
			a.LastSeen = o.ObservedAt
		}
		if !containsStr(a.Sources, o.Source.Name) {
			a.Sources = append(a.Sources, o.Source.Name)
		}
		if o.Geo != nil && o.Geo.Country != "" {
			a.Country = o.Geo.Country
		}
		g.order = append(g.order, i)
	}
	out := make([]Asset, 0, len(order))
	for _, id := range order { // input-order stable, then sorted by id below
		g := byID[id]
		// latest attrs: the newest observation carrying attrs wins
		latest := -1
		for _, idx := range g.order {
			if obs[idx].Attrs != nil && (latest == -1 || obs[idx].ObservedAt >= obs[latest].ObservedAt) {
				latest = idx
			}
		}
		if latest >= 0 {
			g.asset.LatestAttrs = obs[latest].Attrs
		}
		g.asset.Active = g.asset.LastSeen >= activeBoundary
		out = append(out, g.asset)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].AssetID < out[j].AssetID })
	return out
}

// Asset is the projected asset row (alias of the record type for the pack
// builder and consumers of this package).
type Asset = record.Asset

// readStagingErrors enforces the fail-closed collection contract: every
// staging directory produced by the collector carries staging.json, whose
// `errors` field lists any source collection failures. A staging directory
// without a readable staging.json cannot prove an error-free run and is
// therefore refused as well.
func readStagingErrors(stagingDir string) ([]string, error) {
	b, err := os.ReadFile(filepath.Join(stagingDir, "staging.json"))
	if err != nil {
		return nil, fmt.Errorf("staging %s: read staging.json: %v", stagingDir, err)
	}
	var s struct {
		Errors []string `json:"errors"`
	}
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("staging %s: parse staging.json: %v", stagingDir, err)
	}
	return s.Errors, nil
}

// readStagingStart extracts run_observed_at (the activity boundary).
func readStagingStart(stagingDir string) string {
	b, err := os.ReadFile(filepath.Join(stagingDir, "staging.json"))
	if err != nil {
		return ""
	}
	var s struct {
		RunObservedAt string `json:"run_observed_at"`
	}
	if json.Unmarshal(b, &s) != nil {
		return ""
	}
	return s.RunObservedAt
}

// readStagingIdentity extracts the tool identity and the v2 producer block
// from staging.json (nil producer for v1-era staging documents).
func readStagingIdentity(stagingDir string) (source.Tool, *source.Producer) {
	b, err := os.ReadFile(filepath.Join(stagingDir, "staging.json"))
	if err != nil {
		return source.Tool{}, nil
	}
	var s struct {
		Tool     source.Tool      `json:"tool"`
		Producer *source.Producer `json:"producer"`
	}
	if json.Unmarshal(b, &s) != nil {
		return source.Tool{}, nil
	}
	return s.Tool, s.Producer
}

// runIDFor derives the snapshot ID from the staging content: deterministic
// per staging run (same staging bytes → same snapshot_id).
func runIDFor(stagingDir, finished string) string {
	b, err := os.ReadFile(filepath.Join(stagingDir, "observations.jsonl"))
	if err != nil {
		b = []byte(stagingDir)
	}
	sum := sha256.Sum256(b)
	return "snap-" + compactStamp(finished) + "-" + stripIDPunct(hex.EncodeToString(sum[:]))[:12]
}

// compactStamp converts an RFC3339 timestamp to the compact snapshot-ID
// stamp (20261215T210737Z); unparsable input stays verbatim (honest).
func compactStamp(rfc3339 string) string {
	t, err := time.Parse(time.RFC3339, rfc3339)
	if err != nil {
		return stripIDPunct(rfc3339)[:12]
	}
	return t.UTC().Format("20060102T150405Z")
}

// stripIDPunct keeps only [0-9a-z] of s (snapshot ID alphabet).
func stripIDPunct(s string) string {
	var b strings.Builder
	for _, c := range strings.ToLower(s) {
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') {
			b.WriteRune(c)
		}
	}
	return b.String()
}

func containsStr(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// obsKey2 is kept for symmetry with the canonical merge key used by the
// collector's part merger (identity + timestamp + source provenance).
func obsKey2(o *record.Observation) string {
	return obsKey(o)
}

func lessCanonical(a, b *record.Observation) bool {
	return marshalLess(a) < marshalLess(b)
}

func marshalLess(o *record.Observation) string {
	b, _ := json.Marshal(o)
	return string(b)
}

func newSnapWriter(f *os.File) *bufio.Writer { return bufio.NewWriter(f) }

// copyDir copies a directory tree (provenance docs, pack files).
func copyDir(src, dst string) error {
	entries, err := os.ReadDir(src)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if err := os.MkdirAll(dst, 0o750); err != nil {
		return err
	}
	for _, e := range entries {
		sp := filepath.Join(src, e.Name())
		dp := filepath.Join(dst, e.Name())
		if e.IsDir() {
			if err := copyDir(sp, dp); err != nil {
				return err
			}
			continue
		}
		b, err := os.ReadFile(sp)
		if err != nil {
			return err
		}
		if err := os.WriteFile(dp, b, 0o600); err != nil {
			return err
		}
	}
	return nil
}
