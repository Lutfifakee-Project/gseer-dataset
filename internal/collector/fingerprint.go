// web-fingerprint probe source: one honest, rate-limited GET per authorized
// target (owner-curated target list), the multi-app fingerprint rule engine
// classifying the captured response (WordPress, Joomla, Drupal, Next.js,
// Squarespace), and the raw response retained as evidence.
// Internal-only (entitlement: kind probe, class A) — records are withheld
// from public packs by the pack builder.
package collector

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gseer.dev/gseer-dataset/internal/config"
	"gseer.dev/gseer-dataset/internal/entitlement"
	"gseer.dev/gseer-dataset/internal/fingerprint"
	"gseer.dev/gseer-dataset/internal/record"
	"gseer.dev/gseer-dataset/internal/source"
)

// probeResult is the outcome of one target probe.
type probeResult struct {
	host, url, scheme string
	status            int
	sha               string
	size              int64
	err               string
	result            fingerprint.Result
}

// fingerprintFixtureEntry is one labeled fixture response (fixture mode
// only — never production data).
type fingerprintFixtureEntry struct {
	Host    string            `json:"host"`
	URL     string            `json:"url"`
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body"`
}

// probeTimeout bounds each probe request: the probe must never stall a
// collection run (same rationale as the DNS budget).
const probeTimeout = 30 * time.Second

// collectFingerprint executes the web-fingerprint probe source.
func collectFingerprint(spec entitlement.Entry, cfg *config.Config, stagingDir, fixturesDir string, stats *Stats) error {
	var results []probeResult
	if fixturesDir != "" {
		// fixture mode: labeled responses from disk, no network
		raw, skipped, err := loadSource(spec, cfg, stagingDir, fixturesDir, "", stats.UserAgent)
		if err != nil {
			return err
		}
		if skipped {
			return nil
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		for {
			var fe fingerprintFixtureEntry
			if derr := dec.Decode(&fe); derr != nil {
				if derr.Error() == "EOF" {
					break
				}
				return fmt.Errorf("fixture: %v", derr)
			}
			if fe.Host == "" {
				return fmt.Errorf("fixture entry with empty host")
			}
			r := probeResult{host: fe.Host, url: fe.URL, scheme: schemeOf(fe.URL), status: fe.Status}
			sum := sha256.Sum256([]byte(fe.Body))
			r.sha = hex.EncodeToString(sum[:])
			r.size = int64(len(fe.Body))
			r.result = fingerprint.Classify(&fingerprint.Evidence{
				Host: fe.Host, URL: fe.URL, Status: fe.Status, Headers: fe.Headers, Body: fe.Body,
			})
			results = append(results, r)
		}
		if len(results) == 0 {
			return fmt.Errorf("web-fingerprint fixture parsed 0 targets — refusing (fail-closed: possible format change)")
		}
	} else {
		if cfg.Fingerprint.TargetsPath == "" {
			return fmt.Errorf("enabled probe source has no target list (fingerprint.targets_path is unset) — fail-closed misconfiguration")
		}
		targets, err := config.LoadFingerprintTargets(cfg.Fingerprint.TargetsPath)
		if err != nil {
			return err
		}
		client := &http.Client{Timeout: probeTimeout}
		interval := cfg.FingerprintInterval()
		for i, t := range targets {
			if i > 0 {
				time.Sleep(interval) // rate limit: one request per interval
			}
			r := probeResult{host: t.Host, url: t.URL, scheme: schemeOf(t.URL)}
			req, rerr := http.NewRequest(http.MethodGet, t.URL, nil)
			if rerr != nil {
				r.err = rerr.Error()
				results = append(results, r)
				continue
			}
			req.Header.Set("User-Agent", stats.UserAgent)
			req.Header.Set("Accept", "text/html,application/xhtml+xml")
			resp, ferr := client.Do(req)
			if ferr != nil {
				r.err = ferr.Error()
				results = append(results, r)
				continue
			}
			body, rerr := io.ReadAll(io.LimitReader(resp.Body, cfg.FingerprintMaxBodyBytes()))
			_ = resp.Body.Close()
			if rerr != nil {
				r.err = rerr.Error()
				results = append(results, r)
				continue
			}
			headers := map[string]string{}
			for _, k := range []string{"X-Pingback", "Link", "Server", "Content-Type"} {
				if v := resp.Header.Get(k); v != "" {
					headers[strings.ToLower(k)] = v
				}
			}
			sum := sha256.Sum256(body)
			r.status = resp.StatusCode
			r.sha = hex.EncodeToString(sum[:])
			r.size = int64(len(body))
			// evidence retention: the raw response is kept for inspection
			if werr := os.WriteFile(filepath.Join(stagingDir, "raw", "web-fingerprint-"+t.Host+".json"),
				evidenceJSON(t.Host, t.URL, resp.StatusCode, headers, body, r.sha), 0o600); werr != nil {
				return werr
			}
			r.result = fingerprint.Classify(&fingerprint.Evidence{
				Host: t.Host, URL: t.URL, Status: resp.StatusCode, Headers: headers, Body: string(body),
			})
			results = append(results, r)
		}
	}

	// RC-4 aggregate guard for the probe: attempted targets whose fetches
	// ALL failed at the transport level mean a dead network or a wrong
	// scope — never a healthy run. (An HTTP error status IS a response:
	// its evidence is retained and the engine honestly finds no signal.)
	failed := 0
	for _, r := range results {
		if r.err != "" {
			failed++
		}
	}
	if len(results) > 0 && failed == len(results) {
		return fmt.Errorf("all %d targets failed to fetch (transport errors) — dead network or wrong scope? (RC-4 aggregate guard; fail-closed)", len(results))
	}

	// emission: confirmed verdicts become ONE domain observation each with
	// the reserved fingerprint attrs; probable verdicts stay in diagnostics
	// (search coverage must mean confirmed fingerprints).
	f, err := os.Create(filepath.Join(stagingDir, "obs-parts", spec.Name+".jsonl"))
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	rowsKept := 0
	var emitErr error
	for _, r := range results {
		if r.err != "" || r.result.Class != "confirmed" {
			continue
		}
		o := &record.Observation{
			Type:       record.TypeDomain,
			Value:      r.host,
			ObservedAt: sourceNow(),
			Attrs:      r.result.Attrs(r.scheme),
		}
		o.Source.Kind = spec.Kind
		o.Source.Name = spec.Name
		o.Source.URL = r.url
		o.Source.FetchedAt = sourceNow()
		o.Source.Ref = fmt.Sprintf("web-fingerprint probe of %s (HTTP %d; body sha256 %s)", r.host, r.status, r.sha)
		o.Source.License = spec.License
		o.Source.Class = spec.Class
		o.Source.ConsentRef = "fingerprint-targets:" + r.host
		if fixturesDir != "" {
			o.Source.Kind = record.KindFixture
			o.Source.URL = "fixture://" + spec.Name
			o.Source.License = fixtureLicense
			o.Source.FetchedAt = fixtureFetchedAt
			o.Source.Class = ""
		}
		norm, nerr := record.Normalize(o.Type, o.Value)
		if nerr != nil {
			emitErr = fmt.Errorf("row %s: %v", r.host, nerr)
			break
		}
		o.Value = norm
		o.AssetID = record.AssetID(o.Type, record.Identity(o.Type, o.Value, o.Attrs))
		if verr := record.ValidateObservation(o); verr != nil {
			emitErr = fmt.Errorf("row %s: %v", r.host, verr)
			break
		}
		b, merr := json.Marshal(o)
		if merr != nil {
			emitErr = merr
			break
		}
		if _, werr := w.Write(append(b, '\n')); werr != nil {
			emitErr = werr
			break
		}
		rowsKept++
	}
	if ferr := w.Flush(); emitErr == nil {
		emitErr = ferr
	}
	if cerr := f.Close(); emitErr == nil {
		emitErr = cerr
	}
	if emitErr != nil {
		return emitErr
	}

	// provenance: the evidence summary is the retained raw content
	summary := evidenceSummaryJSON(spec.Name, results, fixturesDir != "")
	if err := os.WriteFile(filepath.Join(stagingDir, "raw", spec.Name+"-summary.json"), summary, 0o600); err != nil {
		return err
	}
	probable := 0
	for _, r := range results {
		if r.result.Class == "probable" {
			probable++
		}
	}
	if err := writeProbeProvenance(spec, summary, stagingDir, stats.UserAgent, len(results), rowsKept, fixturesDir != "",
		fmt.Sprintf("targets=%d confirmed=%d probable=%d (diagnostics only) transport-failed=%d", len(results), rowsKept, probable, failed)); err != nil {
		return fmt.Errorf("provenance: %v", err)
	}
	return nil
}

func schemeOf(u string) string {
	if strings.HasPrefix(u, "http://") {
		return "http"
	}
	return "https"
}

// evidenceJSON renders the retained evidence document for one target.
func evidenceJSON(host, url string, status int, headers map[string]string, body []byte, shaHex string) []byte {
	doc := map[string]any{
		"host":        host,
		"url":         url,
		"status":      status,
		"headers":     headers,
		"body_sha256": shaHex,
		"body_size":   len(body),
		"body":        string(body),
		"retained_at": source.NowRFC3339(),
	}
	b, _ := json.MarshalIndent(doc, "", "  ")
	return b
}

// evidenceSummaryJSON renders the per-run probe summary (the provenance raw
// input: counts and hashes only — never record data).
func evidenceSummaryJSON(name string, results []probeResult, fixtureMode bool) []byte {
	type entry struct {
		Host   string `json:"host"`
		Status int    `json:"status,omitempty"`
		Sha256 string `json:"body_sha256,omitempty"`
		Size   int64  `json:"body_size,omitempty"`
		Class  string `json:"class,omitempty"`
		Error  string `json:"error,omitempty"`
		Mode   string `json:"mode"`
	}
	out := struct {
		Schema    string  `json:"schema"`
		Source    string  `json:"source"`
		Mode      string  `json:"mode"`
		Confirmed int     `json:"confirmed"`
		Probable  int     `json:"probable"`
		Failed    int     `json:"transport_failed"`
		Targets   []entry `json:"targets"`
	}{Schema: "gseer.dataset-probe-summary/v1", Source: name, Targets: []entry{}}
	out.Mode = "probe"
	if fixtureMode {
		out.Mode = "fixture"
	}
	for _, r := range results {
		e := entry{Host: r.host, Mode: out.Mode}
		if r.err != "" {
			e.Error = r.err
			out.Failed++
		} else {
			e.Status = r.status
			e.Sha256 = r.sha
			e.Size = r.size
			e.Class = r.result.Class
			switch r.result.Class {
			case "confirmed":
				out.Confirmed++
			case "probable":
				out.Probable++
			}
		}
		out.Targets = append(out.Targets, e)
	}
	b, _ := json.MarshalIndent(out, "", "  ")
	return b
}

// writeProbeProvenance mirrors writeProvenance and carries the probe
// summary in Notes (per-target counts, never record data).
func writeProbeProvenance(spec entitlement.Entry, raw []byte, stagingDir, ua string, rowsRead, rowsKept int, fixtureMode bool, notes string) error {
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
		doc.Notes = "FIXTURE data loaded from a local test fixture (NOT production data); " + notes
	} else {
		doc.Notes = notes
	}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(stagingDir, "provenance", spec.Name+".json"), append(b, '\n'), 0o600)
}
