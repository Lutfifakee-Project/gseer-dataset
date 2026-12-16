package entitlement

// Registry self-check + the web-fingerprint probe contract.

import "testing"

func TestRegistrySelfCheck(t *testing.T) {
	if err := Check(); err != nil {
		t.Fatalf("registry self-check: %v", err)
	}
}

func TestWebFingerprintEntry(t *testing.T) {
	e, err := Lookup("web-fingerprint")
	if err != nil {
		t.Fatal(err)
	}
	if e.Kind != "probe" || e.Class != "A" || !e.Internal ||
		e.Redistribution != RedistributionInternalOnly {
		t.Fatalf("web-fingerprint entitlement wrong: %+v", e)
	}
	if e.URL != "" {
		t.Fatalf("the entitlement registry carries no URLs by design: %q", e.URL)
	}
}

func TestLookupUnknown(t *testing.T) {
	if _, err := Lookup("not-a-source"); err == nil {
		t.Fatal("unknown source must error")
	}
}
