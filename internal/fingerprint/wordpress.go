// Package fingerprint implements the GSEER web-fingerprint rule engine:
// it classifies captured HTTP response evidence into application
// fingerprints for the reserved observation attr keys (app / product /
// version / protocol per the dataset attr contract). Rules are conservative
// and evidence-based across every supported application (WordPress plus the
// rule sets in apps.go): a "confirmed" verdict requires a strong,
// application-distinctive marker (a declared generator version, an
// app-specific asset path/CDN or an app-specific server header); weaker
// traces are only "probable" and are recorded in diagnostics, never emitted
// as a search fingerprint. Everything is derived from the actual response
// bytes — nothing is fabricated.
package fingerprint

import (
	"regexp"
	"strings"
)

// Evidence is the captured response evidence of one target fetch (the raw
// body is capped by the collector; headers are the interesting subset).
type Evidence struct {
	Host    string            `json:"host"`
	URL     string            `json:"url"`
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers,omitempty"` // lowercased header names
	Body    string            `json:"body,omitempty"`
}

// Result is the fingerprint verdict for one target.
type Result struct {
	// Class is "confirmed" (strong marker), "probable" (weak marker only)
	// or "" (no signal — honestly absent).
	Class   string   `json:"class,omitempty"`
	App     string   `json:"app,omitempty"`     // application named by the winning rule set ("wordpress" for this rule set)
	Version string   `json:"version,omitempty"` // declared application version (only when the app itself declares it)
	Signals []string `json:"signals,omitempty"`
}

var (
	// <meta name="generator" content="WordPress 6.4.2"> — both attribute
	// orders, single or double quotes.
	reGeneratorNM = regexp.MustCompile(`(?i)<meta[^>]+name=["']generator["'][^>]+content=["']\s*WordPress\s*([0-9][^"']*)["']`)
	reGeneratorMN = regexp.MustCompile(`(?i)<meta[^>]+content=["']\s*WordPress\s*([0-9][^"']*)["'][^>]+name=["']generator["']`)
	rePingback    = regexp.MustCompile(`(?i)/xmlrpc\.php`)
	reRESTLink    = regexp.MustCompile(`(?i)<[^>]*rel=["']https://api\.w\.org/["']`)
	reWPMarker    = regexp.MustCompile(`(?i)(wp-content|wp-includes)/`)
	reWPJSONBody  = regexp.MustCompile(`(?i)/wp-json`)
)

// ClassifyWordPress runs the rule engine over one response's evidence.
// Confirmed rules (any one suffices): generator meta tag with the
// WordPress declaration, the XML-RPC pingback endpoint, the api.w.org
// REST link, and wp-content/wp-includes asset paths. A bare /wp-json link
// in the body is only a probable signal. The version is taken from the
// generator declaration when present.
func ClassifyWordPress(ev *Evidence) Result {
	var res Result
	mark := func(signal string) { res.Signals = append(res.Signals, signal) }

	if m := reGeneratorNM.FindStringSubmatch(ev.Body); m != nil {
		res.Version = strings.TrimSpace(m[1])
		mark("generator-meta")
	} else if m := reGeneratorMN.FindStringSubmatch(ev.Body); m != nil {
		res.Version = strings.TrimSpace(m[1])
		mark("generator-meta")
	}
	if v := ev.Headers["x-pingback"]; rePingback.MatchString(v) {
		mark("xmlrpc-pingback-header")
	}
	if v := ev.Headers["link"]; strings.Contains(v, "api.w.org") {
		mark("rest-link-header")
	}
	if reWPMarker.MatchString(ev.Body) {
		mark("wp-content-paths")
	}

	if len(res.Signals) > 0 {
		res.Class = "confirmed"
		res.App = "wordpress"
		return res
	}
	// weak signal only: a /wp-json body link without any strong marker
	if reWPJSONBody.MatchString(ev.Body) {
		res.Class = "probable"
		res.App = "wordpress"
		res.Signals = []string{"wp-json-body-link"}
	}
	return res
}

// Attrs builds the reserved observation attrs for a confirmed verdict per
// the dataset attr contract (lowercase by convention; version only when
// declared). A probable verdict must NOT produce search attrs — callers
// keep it in diagnostics only. The app name comes from the winning rule
// set (this rule set names wordpress).
func (r Result) Attrs(scheme string) map[string]any {
	if r.Class != "confirmed" {
		return nil
	}
	app := r.App
	if app == "" {
		app = "wordpress"
	}
	attrs := map[string]any{
		"app":      app,
		"protocol": scheme,
	}
	if r.Version != "" {
		attrs["version"] = r.Version
	}
	return attrs
}
