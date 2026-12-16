package fingerprint

// FP/FN regression tests on a labeled corpus: every positive carries a
// real WordPress marker shape; every negative is a real non-WordPress
// page shape. The engine must not fabricate (no signal → empty verdict).

import (
	"strings"
	"testing"
)

const wpGeneratorPage = `<!doctype html><html><head>
<meta charset="utf-8">
<meta name="generator" content="WordPress 6.4.2">
<link rel="stylesheet" href="https://ma.tt/wp-content/themes/ma/style.css">
</head><body><article>hello</article></body></html>`

const wpReversedAttrs = `<meta content="WordPress 6.3.1" name="generator">`

const wpNoGenerator = `<!doctype html><html><head><link rel="stylesheet" href="/wp-includes/css/dist/block-library/style.min.css"></head>
<body><div id="wpcontent">site</div></body></html>`

const wpPingbackOnly = `<!doctype html><html><head><title>blog</title></head><body>content</body></html>`

const wpRestHeaderOnly = `<!doctype html><html><head><title>site</title></head><body>text</body></html>`

const wpJSONLinkOnly = `<html><body><a href="/wp-json/wp/v2/posts">API</a></body></html>`

const notWordPress = `<!doctype html><html><head><meta name="generator" content="Hugo 0.120"><link href="/assets/main.css"></head><body>docs</body></html>`

const plainStatic = `<!doctype html><html><head><title>Example Domain</title></head><body><p>This domain is for use in illustrative examples.</p></body></html>`

func TestClassifyWordPressCorpus(t *testing.T) {
	cases := []struct {
		name        string
		ev          Evidence
		class       string
		version     string
		wantSignals []string
	}{
		{"generator with version", Evidence{Status: 200, Body: wpGeneratorPage}, "confirmed", "6.4.2", []string{"generator-meta"}},
		{"generator reversed attribute order", Evidence{Status: 200, Body: wpReversedAttrs}, "confirmed", "6.3.1", []string{"generator-meta"}},
		{"wp-includes path only", Evidence{Status: 200, Body: wpNoGenerator}, "confirmed", "", []string{"wp-content-paths"}},
		{"pingback header only", Evidence{Status: 200, Headers: map[string]string{"x-pingback": "https://blog.example.test/xmlrpc.php"}, Body: wpPingbackOnly}, "confirmed", "", []string{"xmlrpc-pingback-header"}},
		{"api.w.org link header only", Evidence{Status: 200, Headers: map[string]string{"link": `<https://site.example.test/wp-json/>; rel="https://api.w.org/"`}, Body: wpRestHeaderOnly}, "confirmed", "", []string{"rest-link-header"}},
		{"bare wp-json body link", Evidence{Status: 200, Body: wpJSONLinkOnly}, "probable", "", []string{"wp-json-body-link"}},
		{"non-WordPress page (Hugo)", Evidence{Status: 200, Body: notWordPress}, "", "", nil},
		{"plain static page", Evidence{Status: 200, Body: plainStatic}, "", "", nil},
		{"empty body", Evidence{Status: 200}, "", "", nil},
		{"error status page", Evidence{Status: 500, Body: "<html>internal error</html>"}, "", "", nil},
	}
	for _, tc := range cases {
		res := ClassifyWordPress(&tc.ev)
		if res.Class != tc.class {
			t.Errorf("%s: class %q, want %q", tc.name, res.Class, tc.class)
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

func TestAttrsConfirmedOnly(t *testing.T) {
	confirmed := ClassifyWordPress(&Evidence{Status: 200, Body: wpGeneratorPage})
	attrs := confirmed.Attrs("https")
	if attrs["app"] != "wordpress" || attrs["version"] != "6.4.2" || attrs["protocol"] != "https" {
		t.Fatalf("confirmed attrs wrong: %v", attrs)
	}
	probable := ClassifyWordPress(&Evidence{Status: 200, Body: wpJSONLinkOnly})
	if a := probable.Attrs("https"); a != nil {
		t.Fatalf("probable verdict must not produce search attrs, got %v", a)
	}
	empty := ClassifyWordPress(&Evidence{Status: 200, Body: notWordPress})
	if a := empty.Attrs("https"); a != nil {
		t.Fatalf("no-signal verdict must not produce search attrs, got %v", a)
	}
}
