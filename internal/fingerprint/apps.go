// apps.go — the multi-app rule sets beyond WordPress and the Classify
// dispatcher. Every rule set follows the same conservative, evidence-based
// contract as the WordPress engine: a "confirmed" verdict requires a
// distinctive marker that ordinary non-app pages do not carry (a declared
// generator version, an app-specific asset CDN/path or an app-specific
// server header); weaker traces are "probable" (diagnostics only, never
// search attrs); no signal → an honest empty verdict. Nothing is fabricated.
package fingerprint

import "regexp"

// verdict is a rule set's raw verdict before it is wrapped in a Result.
type verdict struct {
	class   string
	version string
	signals []string
}

// ruleSet is one application's classifier (app name + rule function).
type ruleSet struct {
	app      string
	classify func(ev *Evidence) verdict
}

var (
	// Joomla: the generator tag declares "Joomla! X.Y.Z" (occasionally
	// "Joomla! 1.5 - Open Source Content Management" — version is the
	// first token); /media/jui/ ships only with Joomla 3+.
	reJoomlaGenNM = regexp.MustCompile(`(?i)<meta[^>]+name=["']generator["'][^>]+content=["']\s*Joomla!?\s*([0-9][^"']*)["']`)
	reJoomlaGenMN = regexp.MustCompile(`(?i)<meta[^>]+content=["']\s*Joomla!?\s*([0-9][^"']*)["'][^>]+name=["']generator["']`)
	reJoomlaUI    = regexp.MustCompile(`(?i)/media/jui/`)
	reJoomlaCom   = regexp.MustCompile(`(?i)/components/com_`)

	// Drupal: generator "Drupal X"; drupal.js / Drupal.settings ship only
	// with Drupal; x-drupal-cache is a Drupal server header. A
	// /sites/default/files/ path alone stays probable (it is a common
	// default that a migrated site may keep).
	reDrupalGenNM = regexp.MustCompile(`(?i)<meta[^>]+name=["']generator["'][^>]+content=["']\s*Drupal\s*([0-9][^"']*)["']`)
	reDrupalGenMN = regexp.MustCompile(`(?i)<meta[^>]+content=["']\s*Drupal\s*([0-9][^"']*)["'][^>]+name=["']generator["']`)
	reDrupalJS    = regexp.MustCompile(`(?i)drupal(\.min)?\.js|Drupal\.settings`)
	reDrupalFiles = regexp.MustCompile(`(?i)/sites/default/files/`)

	// Next.js: /_next/static/ assets and the __NEXT_DATA__ bootstrap
	// script are produced only by Next.js builds; x-nextjs-cache is its
	// server cache header. Next.js does not declare a public version.
	reNextAssets = regexp.MustCompile(`(?i)/_next/static/`)
	reNextData   = regexp.MustCompile(`(?i)__NEXT_DATA__`)

	// Squarespace: pages are served from static*.squarespace.com assets —
	// a script/stylesheet src reference is the distinctive marker. A
	// "Powered by Squarespace" text credit is only probable (it can sit
	// on a footer of a page moved off the platform).
	reSquarespaceAsset = regexp.MustCompile(`(?i)(src|href)=["'][^"']*static\d*\.squarespace\.com`)
	reSquarespaceText  = regexp.MustCompile(`(?i)powered by squarespace`)
)

// cleanVersion keeps the first whitespace token of a declared generator
// version ("6.4.2" → "6.4.2", "7.3-alpha-66027" → unchanged, "1.5 - Open
// Source Content Management" → "1.5").
func cleanVersion(v string) string {
	for i, r := range v {
		if r == ' ' || r == '\t' {
			return v[:i]
		}
	}
	return v
}

func genVersionNM(body string, nm, mn *regexp.Regexp) (string, string) {
	if m := nm.FindStringSubmatch(body); m != nil {
		return cleanVersion(m[1]), "generator-meta"
	}
	if m := mn.FindStringSubmatch(body); m != nil {
		return cleanVersion(m[1]), "generator-meta"
	}
	return "", ""
}

var appRules = []ruleSet{
	{app: "joomla", classify: func(ev *Evidence) verdict {
		var v verdict
		if ver, sig := genVersionNM(ev.Body, reJoomlaGenNM, reJoomlaGenMN); ver != "" || sig != "" {
			v.version = ver
			v.signals = append(v.signals, "generator-meta")
		}
		if reJoomlaUI.MatchString(ev.Body) {
			v.signals = append(v.signals, "jui-assets")
		}
		if len(v.signals) > 0 {
			v.class = "confirmed"
			return v
		}
		if reJoomlaCom.MatchString(ev.Body) {
			return verdict{class: "probable", signals: []string{"com-component-paths"}}
		}
		return v
	}},
	{app: "drupal", classify: func(ev *Evidence) verdict {
		var v verdict
		if ver, sig := genVersionNM(ev.Body, reDrupalGenNM, reDrupalGenMN); ver != "" || sig != "" {
			v.version = ver
			v.signals = append(v.signals, "generator-meta")
		}
		if reDrupalJS.MatchString(ev.Body) {
			v.signals = append(v.signals, "drupal-settings-js")
		}
		if _, ok := ev.Headers["x-drupal-cache"]; ok {
			v.signals = append(v.signals, "drupal-cache-header")
		}
		if len(v.signals) > 0 {
			v.class = "confirmed"
			return v
		}
		if reDrupalFiles.MatchString(ev.Body) {
			return verdict{class: "probable", signals: []string{"sites-default-files"}}
		}
		return v
	}},
	{app: "nextjs", classify: func(ev *Evidence) verdict {
		var v verdict
		if reNextAssets.MatchString(ev.Body) {
			v.signals = append(v.signals, "next-static-assets")
		}
		if reNextData.MatchString(ev.Body) {
			v.signals = append(v.signals, "next-data-bootstrap")
		}
		if _, ok := ev.Headers["x-nextjs-cache"]; ok {
			v.signals = append(v.signals, "nextjs-cache-header")
		}
		if len(v.signals) > 0 {
			v.class = "confirmed"
		}
		return v
	}},
	{app: "squarespace", classify: func(ev *Evidence) verdict {
		if reSquarespaceAsset.MatchString(ev.Body) {
			return verdict{class: "confirmed", signals: []string{"squarespace-cdn-assets"}}
		}
		if reSquarespaceText.MatchString(ev.Body) {
			return verdict{class: "probable", signals: []string{"powered-by-credit"}}
		}
		return verdict{}
	}},
}

// Classify runs every application rule set over one response's evidence
// and returns the strongest verdict: a confirmed beats a probable, more
// signals beat fewer, and an exact tie keeps the WordPress verdict (the
// rule sets are evaluated WordPress-first). Each verdict carries its App
// so the emitted attrs name the application honestly (app=joomla, ...).
// The version is set only when the application itself declares one.
func Classify(ev *Evidence) Result {
	best := ClassifyWordPress(ev) // WordPress-first: ties keep it
	for _, rs := range appRules {
		v := rs.classify(ev)
		if v.class == "" {
			continue
		}
		cand := Result{Class: v.class, Version: v.version, Signals: v.signals, App: rs.app}
		if classScore(cand.Class) > classScore(best.Class) ||
			(classScore(cand.Class) == classScore(best.Class) && len(cand.Signals) > len(best.Signals)) {
			best = cand
		}
	}
	return best
}

func classScore(class string) int {
	switch class {
	case "confirmed":
		return 2
	case "probable":
		return 1
	}
	return 0
}
