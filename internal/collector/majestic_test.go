package collector

// FP/FN regression tests for the majestic-million parser: the real file
// shape (verified live header) must parse to canonical domain observations
// with the list's rank attrs; malformed/empty rows are skipped honestly and
// a missing domain column keeps zero records (fail-closed via emitParsed).
// The entitlement entry must stay declared with its attribution license.

import (
	"testing"

	"gseer.dev/gseer-dataset/internal/config"
	"gseer.dev/gseer-dataset/internal/entitlement"
	"gseer.dev/gseer-dataset/internal/record"
)

const majesticFixture = `GlobalRank,TldRank,Domain,TLD,RefSubNets,RefIPs,IDN_Domain,IDN_TLD,PrevGlobalRank,PrevTldRank,PrevRefSubNets,PrevRefIPs
1,1,google.com,com,495865,2098479,google.com,com,1,1,496111,2100599
2,2,facebook.com,com,454422,2040524,facebook.com,com,2,2,454660,2042248
3,3,Example.org.,org,120000,900000,example.org,org,3,3,121000,901000
4,4,_dnssec.example,example,10,20,_dnssec.example,example,4,4,10,20
5,5,,com,1,2,,com,5,5,1,2
6,6,youtube.com,com,400000,1900000,youtube.com,com,6,6,401000,1910000
`

func TestParseMajesticMillionCorpus(t *testing.T) {
	var got []*record.Observation
	spec, err := entitlement.Lookup("majestic-million")
	if err != nil {
		t.Fatalf("entitlement lookup: %v", err)
	}
	if err := ParseForDebug(spec, []byte(majesticFixture), func(o *record.Observation, ref string) error {
		got = append(got, o)
		return nil
	}); err != nil {
		t.Fatalf("parse: %v", err)
	}

	if len(got) != 4 {
		t.Fatalf("kept %d observations, want 4 (2 valid + 1 trailing-dot + 1 rank attr check; underscore + empty skipped)", len(got))
	}
	if got[0].Value != "google.com" || got[0].Attrs["global_rank"] != "1" || got[0].Attrs["tld"] != "com" {
		t.Errorf("row 1 wrong: %+v", got[0])
	}
	if got[1].Value != "facebook.com" || got[1].Attrs["ref_ips"] != "2040524" {
		t.Errorf("row 2 wrong: %+v", got[1])
	}
	// the trailing-dot form must already arrive canonical (the parser
	// pre-normalizes; emitParsed re-normalizes to the same value)
	if got[2].Value != "example.org" {
		t.Errorf("trailing-dot row not canonicalized: %q", got[2].Value)
	}
	if got[3].Value != "youtube.com" || got[3].Attrs["global_rank"] != "6" {
		t.Errorf("last row wrong: %+v", got[3])
	}
	// the IDN display columns ride along as data, never become the value
	if _, ok := got[0].Attrs["idn_domain"]; ok {
		t.Errorf("idn display column must not be parsed as an attr, got %v", got[0].Attrs)
	}
}

func TestParseMajesticMillionNoDomainColumn(t *testing.T) {
	spec, err := entitlement.Lookup("majestic-million")
	if err != nil {
		t.Fatalf("entitlement lookup: %v", err)
	}
	kept := 0
	err = ParseForDebug(spec, []byte("Rank,Host\n1,google.com\n"), func(o *record.Observation, ref string) error {
		kept++
		return nil
	})
	if err != nil || kept != 0 {
		t.Fatalf("missing domain column must keep 0 records, got %d (err %v)", kept, err)
	}
}

func TestParseMajesticMillionRowCap(t *testing.T) {
	spec, err := entitlement.Lookup("majestic-million")
	if err != nil {
		t.Fatalf("entitlement lookup: %v", err)
	}
	// an operator cap of 2 keeps exactly the top-2 rows of the rank-ordered
	// file (deterministic top-N prefix), nothing more
	cfg := &config.Config{Sources: map[string]config.SourceCfg{
		"majestic-million": {Enabled: true, MaxRows: 2},
	}}
	var kept []string
	err = parseSource(spec, []byte(majesticFixture), &collectionContext{cfg: cfg}, func(o *record.Observation, ref string) error {
		kept = append(kept, o.Value)
		return nil
	})
	if err != nil {
		t.Fatalf("parse with cap: %v", err)
	}
	if len(kept) != 2 || kept[0] != "google.com" || kept[1] != "facebook.com" {
		t.Fatalf("row cap must keep the top-2 prefix, got %v", kept)
	}
	// nil config → no cap (full parse)
	kept = nil
	err = parseSource(spec, []byte(majesticFixture), &collectionContext{}, func(o *record.Observation, ref string) error {
		kept = append(kept, o.Value)
		return nil
	})
	if err != nil || len(kept) != 4 {
		t.Fatalf("no cap must keep all 4 valid rows, got %d (err %v)", len(kept), err)
	}
}

func TestEntitlementMajesticMillion(t *testing.T) {
	e, err := entitlement.Lookup("majestic-million")
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}
	if e.Kind != "registry" || e.Redistribution != entitlement.RedistributionAllowed {
		t.Fatalf("entry wrong: %+v", e)
	}
	if e.License == "" || e.Evidence == "" || e.Attribution == "" {
		t.Fatalf("attribution license/evidence missing: %+v", e)
	}
	if e.URL != "https://downloads.majestic.com/majestic_million.csv" {
		t.Fatalf("canonical URL wrong: %q", e.URL)
	}
}
