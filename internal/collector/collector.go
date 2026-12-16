// Package collector implements the collection phase of the gseer-dataset
// pipeline: fetch every enabled source (or load labeled local fixtures),
// parse canonical observation records, deduplicate within the run and write
// the staging directory (raw/, obs-parts/, provenance/, observations.jsonl,
// staging.json).
//
// Collection is fail-closed: any source error is recorded in staging.json
// and returned — apply/build then refuse the run, so nothing partial can
// ever be published.
package collector

import (
	"bufio"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gseer.dev/gseer-dataset/internal/config"
	"gseer.dev/gseer-dataset/internal/entitlement"
	"gseer.dev/gseer-dataset/internal/record"
	"gseer.dev/gseer-dataset/internal/source"
)

// Tool and Producer are stamped by main() from the build identity; they are
// recorded in staging.json and every provenance document (ISS-024).
var (
	Tool     source.Tool
	Producer source.Producer
)

// maxFetchBytes caps the raw response of a single source fetch (2 GiB —
// aligned with the pack file ceiling).
const maxFetchBytes int64 = 2 << 30

// dnsGuardMinHosts is the batch size under which the relative DNS
// resolution guard stays silent: tiny runs legitimately resolve few hosts
// and must not be failed by the percentage rule (the absolute zero-answer
// guard in collectDNS covers them).
const dnsGuardMinHosts = 50

// dnsRatioGuard is the relative-threshold check of the RC-4 aggregate
// guard: fewer than 10% resolved over a meaningful batch (>=
// dnsGuardMinHosts requested) indicates resolver failure, not honest
// sparsity. It returns the error message, or "" when the run is plausible.
func dnsRatioGuard(requested, resolved int) string {
	if requested >= dnsGuardMinHosts && resolved*10 < requested {
		return fmt.Sprintf(
			"dns-resolution: only %d of %d requested hostnames resolved (<10%%) — resolver failure or silent degradation (RC-4 aggregate guard; fail-closed)",
			resolved, requested)
	}
	return ""
}

// Stats is the staging.json document: the honest, machine-readable summary
// of one collection run (errors != null marks a failed, refused run).
type Stats struct {
	Schema              string          `json:"schema"`
	StartedAt           string          `json:"started_at"`
	FinishedAt          string          `json:"finished_at"`
	RunObservedAt       string          `json:"run_observed_at"`
	Observations        int             `json:"observations"`
	BySource            map[string]int  `json:"by_source"`
	ByType              map[string]int  `json:"by_type"`
	DuplicatesWithinRun int             `json:"duplicates_within_run"`
	DNSHostsRequested   int             `json:"dns_hosts_requested"`
	DNSHostsResolved    int             `json:"dns_hosts_resolved"`
	EnrichedWithCountry int             `json:"enriched_with_country"`
	Errors              []string        `json:"errors"`
	Producer            source.Producer `json:"producer"`
	Tool                source.Tool     `json:"tool"`
	UserAgent           string          `json:"user_agent"`
}

// provenanceDoc is the per-source fetch metadata document
// (gseer.dataset-provenance/asset/v2). It carries fetch metadata and counts
// only — never record data.
type provenanceDoc struct {
	Schema      string           `json:"schema"`
	Source      string           `json:"source"`
	Kind        string           `json:"kind"`
	Parser      string           `json:"parser"`
	URL         string           `json:"url"`
	FetchedAt   string           `json:"fetched_at"`
	License     string           `json:"license"`
	ContentSHA  string           `json:"content_sha256"`
	ContentSize int64            `json:"content_size"`
	UserAgent   string           `json:"user_agent"`
	Build       source.BuildInfo `json:"build"`
	Notes       string           `json:"notes,omitempty"`
	Stats       struct {
		RowsRead int `json:"rows_read"`
		RowsKept int `json:"rows_kept"`
	} `json:"stats"`
	Tool source.Tool `json:"tool"`
}

// collectionContext carries state shared between sources in one run (the
// DNS source resolves the nameserver hostnames collected from the root
// zone; the DB-IP source enriches ip observations with country data).
type collectionContext struct {
	nsHostnames []string
	country     *countryIndex
	cfg         *config.Config // per-source operator settings (row caps)
}

// Run executes the collection phase: fetch/parse every enabled source,
// write staging (raw/, obs-parts/, provenance/) and the merged, deduplicated
// observations.jsonl plus staging.json. fixturesDir != "" switches to the
// labeled-fixture mode used by tests and cleanroom rehearsals: sources with
// a fixtures/<name>.jsonl file are loaded from disk with fixture://
// provenance and never touch the network.
//
// Run is fail-closed: it returns an error whenever any enabled source
// failed, and staging.json records the errors — nothing downstream may
// consume such a staging run.
func Run(version string, cfg *config.Config, stagingDir, fixturesDir string) (*Stats, error) {
	return RunWithRawCache(version, cfg, stagingDir, fixturesDir, "")
}

// RunWithRawCache is Run with an optional raw-cache bridge: when rawCache is
// set, a source whose content already exists at rawCache/<name> is loaded
// from disk instead of being fetched in-process. This is the restricted-
// environment fetch bridge: the bytes ARE the real fetched content of the
// real source URL (fetched by the operator with the same user agent the
// collector uses), so provenance stays fully real — kind, URL, license and
// content_sha256 all describe the actual fetch. Sources without a cache
// entry are fetched in-process as usual.
func RunWithRawCache(version string, cfg *config.Config, stagingDir, fixturesDir, rawCache string) (*Stats, error) {
	runVersion = version
	stats := &Stats{
		Schema:    source.StagingSchema,
		StartedAt: source.NowRFC3339(),
		BySource:  map[string]int{},
		ByType:    map[string]int{},
		Tool:      Tool,
		Producer:  Producer,
		UserAgent: source.UserAgent(version),
	}
	// One collection timestamp per run: every observation of this run
	// carries observed_at = run_observed_at. The apply step uses it as the
	// activity boundary — assets observed by THIS run are active, anything
	// not re-observed goes stale — which keeps re-applies idempotent and
	// long-running collections honest (an observation is never newer than
	// the moment the collector actually looked).
	runObsAt := sourceNow()
	stats.RunObservedAt = runObsAt
	prevSourceNow := sourceNow
	sourceNow = func() string { return runObsAt }
	defer func() { sourceNow = prevSourceNow }()
	for _, d := range []string{"", "raw", "obs-parts", "provenance"} {
		if err := os.MkdirAll(filepath.Join(stagingDir, d), 0o750); err != nil {
			return stats, err
		}
	}

	specs, err := cfg.EnabledSources()
	if err != nil {
		return stats, err
	}

	ctx := &collectionContext{cfg: cfg}

	// record sources first (the root zone feeds the DNS resolution source)
	for _, spec := range specs {
		switch spec.Name {
		case "dbip-country-lite", "dns-resolution", "web-fingerprint":
			continue // handled below, in dependency order
		}
		if err := collectOne(spec, cfg, stagingDir, fixturesDir, rawCache, stats, ctx); err != nil {
			stats.Errors = append(stats.Errors, fmt.Sprintf("%s: %v", spec.Name, err))
		}
	}

	// enrichment source: builds the ip→country index (no record emission)
	if spec, ok := enabledSpec(specs, "dbip-country-lite"); ok {
		if err := collectCountryIndex(spec, cfg, stagingDir, fixturesDir, rawCache, ctx); err != nil {
			stats.Errors = append(stats.Errors, fmt.Sprintf("%s: %v", spec.Name, err))
		}
	}

	// dns-resolution: resolves the nameserver hostnames gathered from the
	// root zone (fixture mode loads a labeled fixture instead)
	if spec, ok := enabledSpec(specs, "dns-resolution"); ok {
		if fixturesDir == "" && len(ctx.nsHostnames) == 0 {
			stats.Errors = append(stats.Errors, "dns-resolution: no nameserver hostnames available (iana-root-zone must be collected in the same run)")
		} else {
			if err := collectDNS(spec, cfg, stagingDir, fixturesDir, ctx, stats); err != nil {
				stats.Errors = append(stats.Errors, fmt.Sprintf("%s: %v", spec.Name, err))
			}
		}
	}

	// RC-4 aggregate guard (relative threshold): a resolver that resolves
	// fewer than 10% of a meaningful batch (>= dnsGuardMinHosts requested)
	// is a failing resolver, not honest sparsity — the dead-resolver audit
	// showed a full run can otherwise lose 17% of its coverage silently.
	if msg := dnsRatioGuard(stats.DNSHostsRequested, stats.DNSHostsResolved); msg != "" {
		stats.Errors = append(stats.Errors, msg)
	}

	// web-fingerprint probe source (internal-only): one honest,
	// rate-limited request per authorized target; the WordPress rule
	// engine classifies the response; confirmed verdicts emit one domain
	// observation each with the reserved fingerprint attrs
	if spec, ok := enabledSpec(specs, "web-fingerprint"); ok {
		if err := collectFingerprint(spec, cfg, stagingDir, fixturesDir, stats); err != nil {
			stats.Errors = append(stats.Errors, fmt.Sprintf("%s: %v", spec.Name, err))
		}
	}

	// country enrichment of already-emitted ip observations
	if ctx.country != nil {
		if err := enrichWithCountry(stagingDir, ctx.country, stats); err != nil {
			stats.Errors = append(stats.Errors, fmt.Sprintf("country enrichment: %v", err))
		}
	}

	// merge the per-source part files into the canonical, deduplicated
	// staging observations.jsonl
	dups, mergeErr := mergeParts(stagingDir, stats)
	if mergeErr != nil {
		stats.FinishedAt = source.NowRFC3339()
		if werr := writeStats(stagingDir, stats); werr != nil {
			return stats, werr
		}
		return stats, mergeErr
	}
	stats.DuplicatesWithinRun = dups

	stats.FinishedAt = source.NowRFC3339()
	writeErr := writeStats(stagingDir, stats)
	if len(stats.Errors) > 0 {
		if writeErr == nil {
			writeErr = fmt.Errorf("collection failed for %d source(s) — staging kept on disk for inspection (fail-closed, nothing published)", len(stats.Errors))
		}
		return stats, writeErr
	}
	if stats.Observations == 0 && writeErr == nil {
		return stats, fmt.Errorf("collection produced no observations — refusing an empty staging run")
	}
	return stats, writeErr
}

// enabledSpec returns the enabled spec by canonical name.
func enabledSpec(specs []entitlement.Entry, name string) (entitlement.Entry, bool) {
	for _, s := range specs {
		if s.Name == name {
			return s, true
		}
	}
	return entitlement.Entry{}, false
}

// collectOne fetches (or loads) one record source and emits its parsed
// observations into the staging part files plus its provenance document.
func collectOne(spec entitlement.Entry, cfg *config.Config, stagingDir, fixturesDir, rawCache string, stats *Stats, ctx *collectionContext) error {
	raw, skipped, err := loadSource(spec, cfg, stagingDir, fixturesDir, rawCache, stats.UserAgent)
	if err != nil {
		return err
	}
	if skipped {
		return nil
	}
	rowsRead, rowsKept, emitErr := emitParsed(spec, raw, stagingDir, ctx, fixturesDir != "")
	if emitErr != nil {
		return emitErr
	}
	// honest row cap note: when an operator cap applied, the provenance
	// record must say the build is a deterministic top-N prefix
	capNote := ""
	if cfg != nil {
		if sc, ok := cfg.Sources[spec.Name]; ok && sc.MaxRows > 0 {
			capNote = fmt.Sprintf("row cap applied: max_rows=%d (operator setting; rank-ordered source → deterministic top-N prefix, the full source has more rows)", sc.MaxRows)
		}
	}
	// (the zero-records fail-closed rule lives in emitParsed: a fetched
	// source that parses to zero records is refused there)
	if err := writeProvenance(spec, raw, stagingDir, stats.UserAgent, rowsRead, rowsKept, fixturesDir != "", capNote); err != nil {
		return fmt.Errorf("provenance: %v", err)
	}
	return nil
}

// loadSource returns the raw source content, storing it under
// staging/raw/<name>. In fixture mode a missing fixture file means the
// source is skipped (skipped=true), never fabricated.
func loadSource(spec entitlement.Entry, cfg *config.Config, stagingDir, fixturesDir, rawCache, ua string) ([]byte, bool, error) {
	// raw-cache bridge: real fetched bytes supplied out-of-band (see
	// RunWithRawCache) — provenance remains the real source's
	if rawCache != "" {
		p := filepath.Join(rawCache, spec.Name)
		if b, err := os.ReadFile(p); err == nil {
			if err := writeRaw(stagingDir, spec.Name, b); err != nil {
				return nil, false, err
			}
			return b, false, nil
		}
	}
	if fixturesDir != "" {
		p := filepath.Join(fixturesDir, spec.Name+".jsonl")
		b, err := os.ReadFile(p)
		if os.IsNotExist(err) {
			return nil, true, nil
		}
		if err != nil {
			return nil, false, err
		}
		if err := writeRaw(stagingDir, spec.Name, b); err != nil {
			return nil, false, err
		}
		return b, false, nil
	}
	b, err := fetchSource(spec, cfg, stagingDir, ua)
	if err != nil {
		return nil, false, err
	}
	return b, false, nil
}

// writeRaw stores the raw fetched bytes for provenance retention.
func writeRaw(stagingDir, name string, b []byte) error {
	return os.WriteFile(filepath.Join(stagingDir, "raw", name), b, 0o600)
}

// fetchSource performs the HTTPS fetch of one source with the collection
// safety controls: explicit timeout, honest user agent, https-only redirect
// guard (S2-2) and a hard response cap (S2-3). The raw bytes are retained.
func fetchSource(spec entitlement.Entry, cfg *config.Config, stagingDir, ua string) ([]byte, error) {
	if !strings.HasPrefix(spec.URL, "https://") {
		return nil, fmt.Errorf("source URL must be https:// (got %q)", spec.URL)
	}
	client := &http.Client{
		Timeout: cfg.Timeout(),
		// S2-2 https-only redirect guard: a redirect that would downgrade
		// the scheme is refused instead of followed.
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if req.URL.Scheme != "https" {
				return fmt.Errorf("refusing non-https redirect to %q", req.URL.String())
			}
			if len(via) > 5 {
				return fmt.Errorf("too many redirects")
			}
			return nil
		},
	}
	req, err := http.NewRequest(http.MethodGet, spec.URL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", ua)
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch %s: %v", spec.URL, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch %s: HTTP %d", spec.URL, resp.StatusCode)
	}
	// S2-3 decompression cap: gzip bodies cannot be trusted to match
	// Content-Length, so the cap is enforced while reading.
	var body io.Reader = resp.Body
	if resp.Header.Get("Content-Encoding") == "gzip" ||
		strings.HasSuffix(strings.ToLower(spec.URL), ".gz") {
		gz, err := gzip.NewReader(resp.Body)
		if err != nil {
			return nil, fmt.Errorf("gzip %s: %v", spec.URL, err)
		}
		defer func() { _ = gz.Close() }()
		body = gz
	}
	body = io.LimitReader(body, maxFetchBytes)
	b, err := io.ReadAll(body)
	if err != nil {
		return nil, fmt.Errorf("read %s: %v", spec.URL, err)
	}
	if int64(len(b)) >= maxFetchBytes {
		return nil, fmt.Errorf("source %s exceeds the %d byte fetch cap (S2-3)", spec.URL, maxFetchBytes)
	}
	if err := writeRaw(stagingDir, spec.Name, b); err != nil {
		return nil, err
	}
	return b, nil
}

// writeProvenance writes the per-source provenance document
// (fetch metadata and counts only — never record data).
func writeProvenance(spec entitlement.Entry, raw []byte, stagingDir, ua string, rowsRead, rowsKept int, fixtureMode bool, notes ...string) error {
	sum := sha256.Sum256(raw)
	doc := provenanceDoc{
		Schema:      source.ProvenanceSchema,
		Source:      spec.Name,
		Kind:        spec.Kind,
		Parser:      parserName(spec.Name),
		URL:         spec.URL,
		FetchedAt:   source.NowRFC3339(),
		License:     spec.License,
		ContentSHA:  hex.EncodeToString(sum[:]),
		ContentSize: int64(len(raw)),
		UserAgent:   ua,
		Build:       Producer.BuildInfo,
		Tool:        Tool,
	}
	doc.Stats.RowsRead = rowsRead
	doc.Stats.RowsKept = rowsKept
	if fixtureMode {
		doc.URL = "fixture://" + spec.Name
		doc.License = fixtureLicense
		doc.FetchedAt = fixtureFetchedAt
		doc.Notes = "FIXTURE data loaded from a local test fixture (NOT production data)"
	} else if spec.Attribution != "" {
		doc.License = spec.License + " — " + spec.Attribution
	}
	// operator notes (e.g. a row cap) ride along on the provenance record —
	// an honest subset build must say so in its own provenance
	var joined []string
	for _, n := range notes {
		if strings.TrimSpace(n) != "" {
			joined = append(joined, strings.TrimSpace(n))
		}
	}
	if len(joined) > 0 {
		if doc.Notes != "" {
			doc.Notes = doc.Notes + "; " + strings.Join(joined, "; ")
		} else {
			doc.Notes = strings.Join(joined, "; ")
		}
	}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(stagingDir, "provenance", spec.Name+".json"), append(b, '\n'), 0o600)
}

// writeStats writes staging.json.
func writeStats(stagingDir string, stats *Stats) error {
	b, err := json.MarshalIndent(stats, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(stagingDir, "staging.json"), append(b, '\n'), 0o600)
}

const (
	fixtureLicense   = "Fixture (synthetic test data; not production data)"
	fixtureFetchedAt = "2026-01-01T00:00:00Z"
)

// mergeParts k-way merges the per-source part files into the canonical
// staging observations.jsonl: sorted by (asset_id, observed_at, source,
// ref), deduplicated by identical record content, counted into BySource /
// ByType / Observations.
func mergeParts(stagingDir string, stats *Stats) (int, error) {
	partsDir := filepath.Join(stagingDir, "obs-parts")
	entries, err := os.ReadDir(partsDir)
	if err != nil {
		return 0, err
	}
	var files []string
	for _, e := range entries {
		if !e.IsDir() {
			files = append(files, filepath.Join(partsDir, e.Name()))
		}
	}
	if len(files) == 0 {
		return 0, nil
	}
	sort.Strings(files)

	out, err := os.Create(filepath.Join(stagingDir, "observations.jsonl"))
	if err != nil {
		return 0, err
	}
	w := bufio.NewWriter(out)

	merger, err := newPartMerger(files)
	if err != nil {
		_ = out.Close()
		return 0, err
	}
	dups := 0
	prevKey, prevLine := "", ""
	for merger.next() {
		line := merger.line()
		key := merger.key()
		if key == prevKey && line == prevLine {
			dups++ // identical record re-emitted within the run
			continue
		}
		var o record.Observation
		if err := json.Unmarshal([]byte(line), &o); err != nil {
			_ = out.Close()
			return dups, fmt.Errorf("merged observation: %v", err)
		}
		if err := record.ValidateObservation(&o); err != nil {
			_ = out.Close()
			return dups, fmt.Errorf("merged observation from %q: %v", o.Source.Name, err)
		}
		if _, err := w.WriteString(line + "\n"); err != nil {
			_ = out.Close()
			return dups, err
		}
		stats.Observations++
		stats.BySource[o.Source.Name]++
		stats.ByType[o.Type]++
		prevKey, prevLine = key, line
	}
	mErr := merger.err()
	if mErr == nil {
		mErr = w.Flush()
	}
	cErr := out.Close()
	switch {
	case mErr != nil:
		return dups, mErr
	case cErr != nil:
		return dups, cErr
	}
	return dups, nil
}
