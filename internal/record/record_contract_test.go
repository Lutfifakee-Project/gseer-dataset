package record

// Probe/class-A contract: consent_ref mandatory, identity unaffected by
// attrs (domain records), canonical values validated.

import "testing"

func TestProbeRecordValidation(t *testing.T) {
	o := Observation{
		AssetID:    AssetID(TypeDomain, "ma.tt"),
		Type:       TypeDomain,
		Value:      "ma.tt",
		ObservedAt: "2026-12-15T21:07:35Z",
		Source: Source{
			Kind: "probe", Name: "web-fingerprint", Class: "A",
			URL: "https://ma.tt/", FetchedAt: "2026-12-15T21:07:35Z",
			Ref:        "web-fingerprint probe of ma.tt (HTTP 200; body sha256 d624e87b)",
			License:    "GSEER observation policy (authorized scopes only)",
			ConsentRef: "fingerprint-targets:ma.tt",
		},
		Attrs: map[string]any{"app": "wordpress", "protocol": "https", "version": "7.3-alpha-66027"},
	}
	if err := ValidateObservation(&o); err != nil {
		t.Fatalf("probe record must validate: %v", err)
	}
	// class A without consent is refused
	o.Source.ConsentRef = ""
	if err := ValidateObservation(&o); err == nil || !contains(err.Error(), "consent_ref") {
		t.Fatalf("class A without consent_ref must be refused, got %v", err)
	}
	// domain identity ignores attrs (fingerprint attrs never change identity)
	id1 := AssetID(TypeDomain, Identity(TypeDomain, "ma.tt", o.Attrs))
	id2 := AssetID(TypeDomain, Identity(TypeDomain, "ma.tt", nil))
	if id1 != id2 || id1 != o.AssetID {
		t.Fatal("domain identity must be attrs-independent")
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (func() bool {
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
		return false
	})()
}
