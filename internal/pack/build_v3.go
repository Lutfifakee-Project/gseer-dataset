// build_v3.go — the v3 pack builder: stream the snapshot through the
// entitlement keep filter (public packs withhold internal-only sources;
// --internal includes them by explicit construction and marks the manifest
// distribution=internal), project the asset view from the filtered stream
// in the same pass, synthesize the per-source entitlement block, and
// publish atomically — the pack is self-verified with manifest.VerifyDir
// (the same verifier a consumer runs) before it is swapped into the output
// path. A failed build leaves any previous pack byte-identical.
package pack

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
	"gseer.dev/gseer-dataset/internal/manifest"
	"gseer.dev/gseer-dataset/internal/record"
	"gseer.dev/gseer-dataset/internal/source"
)

// maxPackRecords is the self-verification record ceiling (matches the
// CLI validate default).
const maxPackRecords int64 = 10_000_000

// provDoc is the per-source provenance document as the pack builder reads
// it (counts and fetch metadata only). observation_class is optional: the
// pack builder falls back to the entitlement entry or the kind derivation.
type provDoc struct {
	Source           string `json:"source"`
	Kind             string `json:"kind"`
	URL              string `json:"url"`
	License          string `json:"license"`
	ContentSHA       string `json:"content_sha256"`
	FetchedAt        string `json:"fetched_at"`
	ObservationClass string `json:"observation_class"`
}

// assetAgg is the builder-side asset aggregate.
type assetAgg = struct {
	asset record.Asset
	last  string
}

// packEligible reports whether a source may enter a public pack: fixture
// sources are always eligible; every other source must be registered in the
// entitlement registry, not marked internal-only, and carry an allowed
// redistribution entitlement (fail-closed otherwise).
func packEligible(name, kind string) bool {
	if kind == record.KindFixture {
		return true
	}
	ent, err := entitlement.Lookup(name)
	return err == nil && !ent.Internal && ent.Redistribution == entitlement.RedistributionAllowed
}

// manifestClass resolves the v3 source-entry class: explicit entitlement
// class first, then the provenance-stamped class, then the kind derivation.
func manifestClass(ent *entitlement.Entry, p provDoc) string {
	if ent != nil && ent.Class != "" {
		return ent.Class
	}
	if p.ObservationClass != "" {
		return p.ObservationClass
	}
	return record.ClassOfKind(p.Kind)
}

// withheldCount surfaces withheld records in the manifest entry only for
// the owner's full pack (a public pack must report internal-only sources
// with zero pack observations — the consumer contract).
func withheldCount(name string, withheldBySource map[string]int, full bool) int {
	if full {
		return withheldBySource[name]
	}
	return 0
}

// PackDir builds the pack directory from a snapshot directory. internal =
// the owner's own full-distribution pack: internal-only records are
// INCLUDED and the manifest is marked distribution=internal (never publish).
func PackDir(snapDir, packDir, datasetVersion string, internal bool) (string, error) {
	info, err := manifest.LoadSnapshotInfo(snapDir)
	if err != nil {
		return "", fmt.Errorf("snapshot: %v", err)
	}
	version := datasetVersion
	if version == "" {
		version = info.DatasetVersion
	}
	if version == "" {
		return "", fmt.Errorf("pack needs a dataset_version (snapshot has none and none was passed)")
	}

	tmp := packDir + ".tmp-" + fmt.Sprint(os.Getpid())
	_ = os.RemoveAll(tmp)
	defer func() { _ = os.RemoveAll(tmp) }()
	for _, d := range []string{"", "provenance"} {
		if err := os.MkdirAll(filepath.Join(tmp, d), 0o750); err != nil {
			return "", err
		}
	}

	packBySource := map[string]int{}
	withheldBySource := map[string]int{}
	allFixture := map[string]bool{}
	fixtureSample := map[string]*record.Observation{}
	byType := map[string]int{}
	byCountry := map[string]int{}
	byClass := map[string]int{}
	packObsCount := 0
	nonFixture := 0
	oldest, newest := "", ""

	// single streaming pass: entitlement filter + canonical observation
	// lines + in-memory asset aggregation (bounded by the asset count)
	byID := map[string]*assetAgg{}
	order := []string{}

	obsFile, err := os.Create(filepath.Join(tmp, "observations.jsonl"))
	if err != nil {
		return "", err
	}
	obsW := bufio.NewWriter(obsFile)
	dec, derr := record.NewDecoder(filepath.Join(snapDir, "observations.jsonl"))
	if derr != nil {
		_ = obsFile.Close()
		return "", fmt.Errorf("snapshot observations: %v", derr)
	}
	filterErr := func() error {
		for {
			o, nerr := dec.Next()
			if nerr != nil {
				return nerr
			}
			if o == nil { // clean EOF; Next() validated every record
				break
			}
			name := o.Source.Name
			if o.Source.Kind == record.KindFixture && fixtureSample[name] == nil {
				cp := *o
				fixtureSample[name] = &cp
			}
			if !internal && !packEligible(name, o.Source.Kind) {
				withheldBySource[name]++
				continue
			}
			packBySource[name]++
			if _, seen := allFixture[name]; !seen {
				allFixture[name] = o.Source.Kind == record.KindFixture
			} else if o.Source.Kind != record.KindFixture {
				allFixture[name] = false
			}
			if o.Source.Kind != record.KindFixture {
				nonFixture++
				c := o.Source.Class
				if c == "" {
					c = record.ClassOfKind(o.Source.Kind)
				}
				byClass[c]++
			}
			byType[o.Type]++
			if o.Geo != nil && o.Geo.Country != "" {
				byCountry[o.Geo.Country]++
			}
			if oldest == "" || o.ObservedAt < oldest {
				oldest = o.ObservedAt
			}
			if newest == "" || o.ObservedAt > newest {
				newest = o.ObservedAt
			}
			packObsCount++
			b, merr := json.Marshal(o)
			if merr != nil {
				return merr
			}
			if _, werr := obsW.Write(append(b, '\n')); werr != nil {
				return werr
			}
			// asset aggregation
			g, ok := byID[o.AssetID]
			if !ok {
				g = &assetAgg{asset: record.Asset{
					AssetID: o.AssetID, Type: o.Type, Value: o.Value,
					FirstSeen: o.ObservedAt, LastSeen: o.ObservedAt,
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
			if !containsStr(a.Sources, name) {
				a.Sources = append(a.Sources, name)
			}
			if o.Geo != nil && o.Geo.Country != "" {
				a.Country = o.Geo.Country
			}
			if o.Attrs != nil && o.ObservedAt >= g.last {
				g.last = o.ObservedAt
				a.LatestAttrs = o.Attrs
			}
		}
		return obsW.Flush()
	}()
	closeErr := dec.Close()
	if filterErr == nil {
		filterErr = closeErr
	}
	if fErr := obsFile.Close(); filterErr == nil {
		filterErr = fErr
	}
	if filterErr != nil {
		return "", filterErr
	}

	// fail-closed: an empty pack publishes nothing
	if packObsCount == 0 {
		return "", fmt.Errorf("pack would contain zero observations (public packs withhold internal-only sources) — refusing to publish an empty pack")
	}

	// assets.jsonl — sorted by asset_id, active flags from the boundary
	activeCount, inactiveCount, aerr := writeAssets(tmp, byID, order, info.ActivityBoundary)
	if aerr != nil {
		return "", aerr
	}

	// provenance docs (fetched metadata only) copied from the snapshot
	if err := copyDir(filepath.Join(snapDir, "provenance"), filepath.Join(tmp, "provenance")); err != nil {
		return "", fmt.Errorf("provenance: %v", err)
	}

	// files table
	files := map[string]manifest.FileEntry{}
	for _, name := range []string{"observations.jsonl", "assets.jsonl"} {
		fe, ferr := fileEntryFor(filepath.Join(tmp, name))
		if ferr != nil {
			return "", ferr
		}
		files[name] = fe
	}
	provEntries, err := os.ReadDir(filepath.Join(tmp, "provenance"))
	if err != nil {
		return "", err
	}
	for _, e := range provEntries {
		if !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		fe, ferr := fileEntryFor(filepath.Join(tmp, "provenance", e.Name()))
		if ferr != nil {
			return "", ferr
		}
		files[filepath.ToSlash(filepath.Join("provenance", e.Name()))] = fe
	}

	entries, err := buildSourceEntries(snapDir, fixtureSample, packBySource, withheldBySource, allFixture, internal)
	if err != nil {
		return "", err
	}

	m := &manifest.Manifest{
		Schema:             source.ManifestSchemaV3,
		DatasetVersion:     version,
		SnapshotID:         info.SnapshotID,
		PreviousSnapshotID: info.PreviousSnapshotID,
		CreatedAt:          source.NowRFC3339(),
		Tool:               info.Tool,
		Producer:           info.Producer,
		Counts: manifest.Counts{
			Assets:          len(order),
			Observations:    packObsCount,
			ActiveAssets:    activeCount,
			InactiveAssets:  inactiveCount,
			NewObservations: info.NewObservations,
			ByType:          byType,
			BySource:        packBySource,
			ByCountry:       byCountry,
			ByClass:         byClass,
		},
		Freshness: manifest.Freshness{
			SnapshotStartedAt:  info.StartedAt,
			SnapshotFinishedAt: info.FinishedAt,
			RunObservedAt:      info.RunObservedAt,
			OldestObservation:  oldest,
			NewestObservation:  newest,
		},
		Files:           files,
		RetentionPolicy: manifest.RetentionText,
		LicenseNotice:   licenseNoticeWithEntitlements(entries, internal),
		Sources:         entries,
	}
	if internal {
		m.Distribution = "internal"
	}

	if err := m.Write(tmp); err != nil {
		return "", err
	}
	if err := manifest.WriteSHA256SUMS(tmp, m); err != nil {
		return "", err
	}

	// self-verification with the consumer-identical verifier before the swap
	res, verr := manifest.VerifyDir(tmp, maxPackRecords)
	if verr != nil {
		return "", fmt.Errorf("self-verification refused the pack: %v (%+v)", verr, res.Errors)
	}
	if !res.OK {
		return "", fmt.Errorf("self-verification refused the pack: %+v", res.Errors)
	}

	// atomic swap
	old := tmp + ".old"
	if _, lerr := os.Lstat(packDir); lerr == nil {
		if rerr := os.Rename(packDir, old); rerr != nil {
			return "", rerr
		}
	}
	if rerr := os.Rename(tmp, packDir); rerr != nil {
		if _, lerr := os.Lstat(old); lerr == nil {
			_ = os.Rename(old, packDir)
		}
		return "", rerr
	}
	_ = os.RemoveAll(old)
	return packDir, nil
}

// writeAssets writes assets.jsonl (sorted by asset_id) and returns the
// active/inactive counts.
func writeAssets(packDir string, byID map[string]*assetAgg, order []string, boundary string) (int, int, error) {
	sort.Strings(order)
	active, inactive := 0, 0
	f, err := os.Create(filepath.Join(packDir, "assets.jsonl"))
	if err != nil {
		return 0, 0, err
	}
	w := bufio.NewWriter(f)
	for _, id := range order {
		a := byID[id].asset
		a.Active = a.LastSeen >= boundary
		if a.Active {
			active++
		} else {
			inactive++
		}
		b, merr := json.Marshal(&a)
		if merr != nil {
			_ = f.Close()
			return 0, 0, merr
		}
		if _, werr := w.Write(append(b, '\n')); werr != nil {
			_ = f.Close()
			return 0, 0, werr
		}
	}
	if werr := w.Flush(); werr != nil {
		_ = f.Close()
		return 0, 0, werr
	}
	return active, inactive, f.Close()
}

// fileEntryFor hashes and sizes one pack file (records = JSONL line count).
func fileEntryFor(path string) (manifest.FileEntry, error) {
	f, err := os.Open(path)
	if err != nil {
		return manifest.FileEntry{}, err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	records, err := countJSONLRecords(h, f)
	if err != nil {
		return manifest.FileEntry{}, err
	}
	fi, err := os.Stat(path)
	if err != nil {
		return manifest.FileEntry{}, err
	}
	return manifest.FileEntry{
		SHA256:  hex.EncodeToString(h.Sum(nil)),
		Size:    fi.Size(),
		Records: records,
	}, nil
}

// countJSONLRecords counts newlines while hashing (JSONL contract: one
// record per line).
func countJSONLRecords(h interface{ Write([]byte) (int, error) }, f *os.File) (int64, error) {
	buf := make([]byte, 64*1024)
	var records int64
	for {
		n, rerr := f.Read(buf)
		if n > 0 {
			if _, werr := h.Write(buf[:n]); werr != nil {
				return 0, werr
			}
			for _, c := range buf[:n] {
				if c == '\n' {
					records++
				}
			}
		}
		if rerr != nil {
			if rerr == io.EOF {
				break
			}
			return records, rerr
		}
	}
	return records, nil
}

// buildSourceEntries synthesizes the v3 per-source entitlement block from
// the snapshot provenance documents, the pack counting and the entitlement
// registry (fail-closed: an undeclared non-fixture source refuses the pack).
func buildSourceEntries(snapDir string, fixtureSample map[string]*record.Observation, packBySource, withheldBySource map[string]int, allFixture map[string]bool, full bool) ([]manifest.SourceEntry, error) {
	allFixtureMap := allFixture
	provDir := filepath.Join(snapDir, "provenance")
	provEntries, err := os.ReadDir(provDir)
	if err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("read provenance: %v", err)
	}
	prov := map[string]provDoc{}
	for _, e := range provEntries {
		if !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(provDir, e.Name()))
		if err != nil {
			return nil, err
		}
		var p provDoc
		if json.Unmarshal(b, &p) == nil && p.Source != "" {
			prov[p.Source] = p
		}
	}
	// fixtureSample carries the first fixture observation per source
	// (collected during the streaming pass) for sources that lack
	// provenance documents
	var out []manifest.SourceEntry
	seen := map[string]bool{}
	declare := func(name string) error {
		if seen[name] {
			return nil
		}
		seen[name] = true
		// fixture-run override: when every pack observation from this
		// source is fixture-kind, the entry describes the fixture reality
		// (F1).
		if allFixtureMap[name] {
			if sample, ok := fixtureSample[name]; ok {
				out = append(out, manifest.SourceEntry{
					Name:             name,
					Kind:             record.KindFixture,
					License:          sample.Source.License,
					Redistribution:   entitlement.RedistributionAllowed,
					Evidence:         sample.Source.URL,
					PackObservations: packBySource[name],
				})
				return nil
			}
		}
		if p, ok := prov[name]; ok {
			// F7: self-collected kinds never rely on third-party
			// entitlement — an unregistered dns source is honestly
			// "allowed" (OC-1 D-5 semantics); a consent-gated probe source
			// stays internal-only unless explicitly registered.
			if _, lerr := entitlement.Lookup(p.Source); lerr != nil && p.Kind == record.KindDNS {
				out = append(out, manifest.SourceEntry{
					Name:             p.Source,
					Kind:             p.Kind,
					Class:            manifestClass(nil, p),
					URL:              p.URL,
					License:          p.License,
					Redistribution:   entitlement.RedistributionAllowed,
					Evidence:         p.URL + " (self-collected via ordinary rate-limited DNS lookups; OC-1 D-5)",
					ContentSHA:       p.ContentSHA,
					FetchedAt:        p.FetchedAt,
					PackObservations: packBySource[p.Source],
				})
				return nil
			}
			if _, lerr := entitlement.Lookup(p.Source); lerr != nil && p.Kind == record.KindProbe {
				out = append(out, manifest.SourceEntry{
					Name:             p.Source,
					Kind:             p.Kind,
					Class:            manifestClass(nil, p),
					URL:              p.URL,
					License:          p.License,
					Redistribution:   entitlement.RedistributionInternalOnly,
					Evidence:         p.URL + " (consent-gated active probing; internal-only until registered)",
					ContentSHA:       p.ContentSHA,
					FetchedAt:        p.FetchedAt,
					PackObservations: packBySource[p.Source] + withheldCount(p.Source, withheldBySource, full),
					Excluded:         true,
				})
				return nil
			}
			ent, lerr := entitlement.Lookup(p.Source)
			if lerr != nil {
				return fmt.Errorf("fail-closed: provenance source %q has no entitlement registry entry; refusing to build a pack whose boundary cannot be verified", p.Source)
			}
			out = append(out, manifest.SourceEntry{
				Name:             p.Source,
				Kind:             p.Kind,
				Class:            manifestClass(&ent, p),
				URL:              p.URL,
				License:          p.License,
				Redistribution:   ent.Redistribution,
				Attribution:      ent.Attribution,
				Evidence:         ent.Evidence,
				ContentSHA:       p.ContentSHA,
				FetchedAt:        p.FetchedAt,
				PackObservations: packBySource[p.Source] + withheldCount(p.Source, withheldBySource, full),
				Excluded:         ent.Redistribution != entitlement.RedistributionAllowed,
			})
			return nil
		}
		if sample, ok := fixtureSample[name]; ok {
			// fixture sources without provenance: synthetic test data,
			// always pack-eligible, declared honestly
			out = append(out, manifest.SourceEntry{
				Name:             name,
				Kind:             record.KindFixture,
				License:          sample.Source.License,
				Redistribution:   entitlement.RedistributionAllowed,
				Evidence:         sample.Source.URL,
				PackObservations: packBySource[name],
			})
			return nil
		}
		return fmt.Errorf("fail-closed: pack source %q has neither a provenance document nor fixture labeling; the v3 entitlement block cannot be built", name)
	}
	for name := range packBySource {
		if err := declare(name); err != nil {
			return nil, err
		}
	}
	for name := range withheldBySource {
		if _, ok := prov[name]; ok {
			if err := declare(name); err != nil {
				return nil, err
			}
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("fail-closed: the pack would declare no sources")
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// licenseNoticeWithEntitlements extends the pack license notice with the
// per-source entitlement lines (full = the owner's internal pack, which
// includes internal-only sources).
func licenseNoticeWithEntitlements(entries []manifest.SourceEntry, full bool) string {
	var b strings.Builder
	b.WriteString(manifest.LicenseText)
	if len(entries) > 0 {
		b.WriteString("\n\nPer-source entitlements:\n")
		for _, e := range entries {
			status := "included"
			if e.Excluded {
				if full {
					status = "included (internal-only source; never publish this pack)"
				} else {
					status = "withheld (internal-only source)"
				}
			}
			fmt.Fprintf(&b, "  %s: %s [%s]\n", e.Name, e.License, status)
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
