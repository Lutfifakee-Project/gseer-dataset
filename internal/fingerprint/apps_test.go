package fingerprint

// FP/FN regression tests for the multi-app rule sets (apps.go): every
// positive carries a real, distinctive marker shape of the application;
// every negative is a real page shape that must NOT be claimed (Hugo,
// plain static, WordPress pages). Classify must pick the strongest verdict
// deterministically and never fabricate (no signal → empty verdict).

import (
	"strings"
	"testing"
)

const joomlaGenPage = `<!doctype html><html><head><meta name="generator" content="Joomla! 5.0.3"></head><body>site</body></html>`
const joomlaGenVerbose = `<!doctype html><html><head><meta name="generator" content="Joomla! 1.5 - Open Source Content Management"></head><body>site</body></html>`
const joomlaReversed = `<meta content="Joomla! 4.4.2" name="generator">`
const joomlaUIPage = `<!doctype html><html><head><script src="/media/jui/js/jquery.min.js"></script></head><body>site</body></html>`
const joomlaComOnly = `<html><body><a href="/components/com_content/article.html">read</a></body></html>`

const drupalGenPage = `<!doctype html><html><head><meta name="generator" content="Drupal 10"></head><body>site</body></html>`
const drupalJSPage = `<!doctype html><html><head><script src="/core/assets/vendor/drupal/drupal.js"></script></head><body>site</body></html>`
const drupalHeaderOnly = `<!doctype html><html><head><title>site</title></head><body>text</body></html>`
const drupalFilesOnly = `<html><body><img src="/sites/default/files/hero.jpg"></body></html>`

const nextPage = `<!doctype html><html><head><script id="__NEXT_DATA__" type="application/json">{}</script></head><body><script src="/_next/static/chunks/main.js"></script></body></html>`
const nextHeaderOnly = `<!doctype html><html><head><title>site</title></head><body>text</body></html>`

const squarespaceAssetPage = `<!doctype html><html><head><script src="https://static1.squarespace.com/static/versioned-site-css/assets/site.css"></script></head><body>site</body></html>`
const squarespaceCreditOnly = `<html><body><footer>Powered by Squarespace</footer></body></html>`

func TestClassifyCorpusPerApp(t *testing.T) {
	cases := []struct {
		name        string
		ev          Evidence
		app         string
		class       string
		version     string
		wantSignals []string
	}{
		{"joomla generator", Evidence{Status: 200, Body: joomlaGenPage}, "joomla", "confirmed", "5.0.3", []string{"generator-meta"}},
		{"joomla verbose generator (1.5 legacy)", Evidence{Status: 200, Body: joomlaGenVerbose}, "joomla", "confirmed", "1.5", []string{"generator-meta"}},
		{"joomla reversed attrs", Evidence{Status: 200, Body: joomlaReversed}, "joomla", "confirmed", "4.4.2", []string{"generator-meta"}},
		{"joomla jui assets only", Evidence{Status: 200, Body: joomlaUIPage}, "joomla", "confirmed", "", []string{"jui-assets"}},
		{"joomla com_ paths only (weak)", Evidence{Status: 200, Body: joomlaComOnly}, "joomla", "probable", "", []string{"com-component-paths"}},
		{"drupal generator", Evidence{Status: 200, Body: drupalGenPage}, "drupal", "confirmed", "10", []string{"generator-meta"}},
		{"drupal settings js", Evidence{Status: 200, Body: drupalJSPage}, "drupal", "confirmed", "", []string{"drupal-settings-js"}},
		{"drupal cache header", Evidence{Status: 200, Headers: map[string]string{"x-drupal-cache": "HIT"}, Body: drupalHeaderOnly}, "drupal", "confirmed", "", []string{"drupal-cache-header"}},
		{"drupal files path only (weak)", Evidence{Status: 200, Body: drupalFilesOnly}, "drupal", "probable", "", []string{"sites-default-files"}},
		{"nextjs assets + bootstrap", Evidence{Status: 200, Body: nextPage}, "nextjs", "confirmed", "", nil},
		{"nextjs cache header", Evidence{Status: 200, Headers: map[string]string{"x-nextjs-cache": "HIT"}, Body: nextHeaderOnly}, "nextjs", "confirmed", "", []string{"nextjs-cache-header"}},
		{"squarespace cdn assets", Evidence{Status: 200, Body: squarespaceAssetPage}, "squarespace", "confirmed", "", []string{"squarespace-cdn-assets"}},
		{"squarespace credit only (weak)", Evidence{Status: 200, Body: squarespaceCreditOnly}, "squarespace", "probable", "", []string{"powered-by-credit"}},
		// negatives: no fabrication
		{"hugo page claimed by nobody", Evidence{Status: 200, Body: notWordPress}, "", "", "", nil},
		{"plain static page", Evidence{Status: 200, Body: plainStatic}, "", "", "", nil},
		{"wordpress page stays wordpress", Evidence{Status: 200, Body: wpGeneratorPage}, "wordpress", "confirmed", "6.4.2", []string{"generator-meta"}},
		{"empty body", Evidence{Status: 200}, "", "", "", nil},
		{"error status page", Evidence{Status: 500, Body: "<html>internal error</html>"}, "", "", "", nil},
	}
	for _, tc := range cases {
		res := Classify(&tc.ev)
		if res.Class != tc.class {
			t.Errorf("%s: class %q, want %q", tc.name, res.Class, tc.class)
		}
		if res.App != tc.app {
			t.Errorf("%s: app %q, want %q", tc.name, res.App, tc.app)
		}
		if res.Version != tc.version {
			t.Errorf("%s: version %q, want %q", tc.name, res.Version, tc.version)
		}
		if tc.class != "" && len(res.Signals) == 0 {
			t.Errorf("%s: no signals recorded for a %s verdict", tc.name, tc.class)
		}
		for _, want := range tc.wantSignals {
			if !strings.Contains(strings.Join(res.Signals, ","), want) {
				t.Errorf("%s: signals %v miss %q", tc.name, res.Signals, want)
			}
		}
	}
}

// TestClassifyDeterministicConflict: evidence carrying markers of two apps
// must resolve deterministically (more signals wins; exact ties keep the
// WordPress verdict — WordPress-first evaluation).
func TestClassifyDeterministicConflict(t *testing.T) {
	both := `<!doctype html><html><head>
<meta name="generator" content="WordPress 6.4.2">
<meta name="generator" content="Joomla! 5.0.3">
</head><body>weird but possible</body></html>`
	res := Classify(&Evidence{Status: 200, Body: both})
	if res.App != "wordpress" || res.Class != "confirmed" || res.Version != "6.4.2" {
		t.Fatalf("conflict must resolve deterministically to wordpress (tie), got %+v", res)
	}
	// two distinct drupal signals (2) beat the wordpress generator (1)
	conflict2 := `<!doctype html><html><head>
<meta name="generator" content="WordPress 6.4.2">
<script src="/core/assets/vendor/drupal/drupal.js"></script>
<script src="/core/assets/vendor/jquery/jquery.min.js"></script>
</head><body> Drupal.settings = {};</body></html>`
	res2 := Classify(&Evidence{Status: 200, Headers: map[string]string{"x-drupal-cache": "HIT"}, Body: conflict2})
	if res2.App != "drupal" || res2.Class != "confirmed" {
		t.Fatalf("stronger drupal evidence must win, got %+v", res2)
	}
}

// TestAttrsPerApp pins the attr contract for the new apps (probable → nil).
func TestAttrsPerApp(t *testing.T) {
	j := Classify(&Evidence{Status: 200, Body: joomlaGenPage})
	a := j.Attrs("https")
	if a["app"] != "joomla" || a["version"] != "5.0.3" || a["protocol"] != "https" {
		t.Fatalf("joomla attrs wrong: %v", a)
	}
	n := Classify(&Evidence{Status: 200, Body: nextPage})
	if a := n.Attrs("http"); a["app"] != "nextjs" || a["version"] != nil || a["protocol"] != "http" {
		t.Fatalf("nextjs attrs wrong (no fabricated version): %v", a)
	}
	weak := Classify(&Evidence{Status: 200, Body: joomlaComOnly})
	if a := weak.Attrs("https"); a != nil {
		t.Fatalf("probable verdict must not produce search attrs, got %v", a)
	}
}
