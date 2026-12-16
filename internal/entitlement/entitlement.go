// Package entitlement implements the OC-1 machine-enforced source
// entitlement boundary: the ratified registry of every collection source
// with its kind, class, license, redistribution marker and evidence. The
// pack builder consults this registry fail-closed — undeclared sources are
// refused, and internal-only sources are excluded from public packs.
package entitlement

import (
	"fmt"
	"sort"
	"strings"

	"gseer.dev/gseer-dataset/internal/record"
)

// Redistribution markers of the entitlement boundary.
const (
	RedistributionAllowed      = "allowed"
	RedistributionInternalOnly = "internal-only"
)

// Entry is one entitled source.
type Entry struct {
	Name           string // canonical source name (also the provenance file stem)
	Kind           string // record.Source kind
	Class          string // explicit class ("" = derivable from kind)
	URL            string // canonical collection URL
	License        string
	Redistribution string
	Attribution    string
	Evidence       string // how the entitlement is proven
	Internal       bool   // internal-only: excluded from public packs
}

// registry is the ratified OC-1 registry: 15 public sources + 3
// internal-only sources (the default-deny observation probes and the CT
// integration, gated pending operator review of their terms). Order is
// irrelevant; lookups are by canonical name.
var registry = map[string]Entry{
	// --- public registries (P-R, derived from kind) -------------------------
	"iana-ipv4-registry": {
		Kind: "registry", URL: "https://www.iana.org/assignments/ipv4-address-space/ipv4-address-space.csv",
		License: "IANA Data Terms of Use", Redistribution: RedistributionAllowed,
		Evidence: "IANA public registry download (data.iana.org / iana.org assignments)",
	},
	"iana-ipv4-special-registry": {
		Kind: "registry", URL: "https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry-1.csv",
		License: "IANA Data Terms of Use", Redistribution: RedistributionAllowed,
		Evidence: "IANA public registry download",
	},
	"iana-ipv6-special-registry": {
		Kind: "registry", URL: "https://www.iana.org/assignments/iana-ipv6-special-registry/iana-ipv6-special-registry-1.csv",
		License: "IANA Data Terms of Use", Redistribution: RedistributionAllowed,
		Evidence: "IANA public registry download",
	},
	"iana-service-names-port-numbers": {
		Kind: "registry", URL: "https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.csv",
		License: "IANA Data Terms of Use", Redistribution: RedistributionAllowed,
		Evidence: "IANA public registry download",
	},
	"iana-root-zone": {
		Kind: "zonefile", URL: "https://www.internic.net/zones/root.zone",
		License: "IANA Data Terms of Use", Redistribution: RedistributionAllowed,
		Evidence: "InterNIC root zone mirror (public delegation data)",
	},
	"publicsuffix-list": {
		Kind: "registry", URL: "https://publicsuffix.org/list/public_suffix_list.dat",
		License: "MPL-2.0", Redistribution: RedistributionAllowed,
		Evidence: "canonical PSL origin (publicsuffix.org) — mirrors prohibited (OI-6)",
	},
	// --- public observation / derived data (P-O) ----------------------------
	"dns-resolution": {
		Kind: "dns", URL: "https://www.internic.net/zones/root.zone",
		License:        "Collected by the GSEER Dataset collector (DNS queries of public nameserver hostnames)",
		Redistribution: RedistributionAllowed,
		Evidence:       "live A/AAAA resolution of root-zone nameserver hostnames against public resolvers",
	},
	"dbip-country-lite": {
		Kind: "derived", URL: "https://download.db-ip.com/free/dbip-country-lite-2026-12.csv.gz",
		License: "CC BY 4.0", Redistribution: RedistributionAllowed,
		Attribution: "Contains data from DB-IP.com",
		Evidence:    "DB-IP Country Lite free download, licensed CC BY 4.0 for redistribution with attribution",
	},
	// --- delegated / routing data (explicit class: public registry data) ----
	"ripe-ncc-delegated-extended": {
		Kind: "asn-delegated", Class: "P-R",
		URL:     "https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-extended-latest",
		License: "RIPE NCC public statistics", Redistribution: RedistributionAllowed,
		Evidence: "RIPE NCC delegated-extended statistics (public FTP, redistribution permitted)",
	},
	"arin-delegated-extended": {
		Kind: "asn-delegated", Class: "P-R",
		URL:     "https://ftp.arin.net/pub/stats/arin/delegated-arin-extended-latest",
		License: "ARIN public statistics", Redistribution: RedistributionAllowed,
		Evidence: "ARIN delegated-extended statistics (public FTP, redistribution permitted)",
	},
	"apnic-delegated-extended": {
		Kind: "asn-delegated", Class: "P-R",
		URL:     "https://ftp.apnic.net/stats/apnic/delegated-apnic-extended-latest",
		License: "APNIC public statistics", Redistribution: RedistributionAllowed,
		Evidence: "APNIC delegated-extended statistics (public FTP, redistribution permitted)",
	},
	"lacnic-delegated-extended": {
		Kind: "asn-delegated", Class: "P-R",
		URL:     "https://ftp.lacnic.net/pub/stats/lacnic/delegated-extended-latest",
		License: "LACNIC public statistics", Redistribution: RedistributionAllowed,
		Evidence: "LACNIC delegated-extended statistics (public FTP, redistribution permitted)",
	},
	"iptoasn-tsv": {
		Kind: "asn-delegated", Class: "P-R",
		URL:     "https://iptoasn.com/data/ip2asn-v4-u32.tsv.gz",
		License: "iptoasn.com data (free, with attribution)", Redistribution: RedistributionAllowed,
		Attribution: "Data from iptoasn.com",
		Evidence:    "iptoasn.com publishes the IP-to-ASN mapping for unrestricted use with attribution",
	},
	"majestic-million": {
		Kind: "registry", Class: "P-R",
		URL:            "https://downloads.majestic.com/majestic_million.csv",
		License:        "Majestic Million — free download, attribution required (majestic.com)",
		Redistribution: RedistributionAllowed,
		Attribution:    "Data from Majestic Million (majestic.com)",
		Evidence:       "Majestic publishes the Majestic Million top-domain list as a free public CSV download; redistribution with attribution",
	},
	"ripe-ris-route-origins": {
		Kind: "bgp-origin", Class: "P-R",
		URL:     "https://data.ris.ripe.net/route-origins/",
		License: "RIPE RIS public data", Redistribution: RedistributionAllowed,
		Evidence: "RIPE RIS route-origin dumps (public BGP origin observations)",
	},
	// --- internal-only sources (excluded from public packs; OC-1) -----------
	"scan-http": {
		Kind: "probe", Class: "A",
		License:        "GSEER observation policy (authorized scopes only)",
		Redistribution: RedistributionInternalOnly, Internal: true,
		Evidence: "default-deny observation gateway (gseer core internal/observe); requires explicit scope + consent per target",
	},
	"scan-tls": {
		Kind: "probe", Class: "A",
		License:        "GSEER observation policy (authorized scopes only)",
		Redistribution: RedistributionInternalOnly, Internal: true,
		Evidence: "default-deny observation gateway (gseer core internal/observe); requires explicit scope + consent per target",
	},
	"web-fingerprint": {
		Kind: "probe", Class: "A",
		License:        "GSEER observation policy (authorized scopes only)",
		Redistribution: RedistributionInternalOnly, Internal: true,
		Evidence: "owner-curated authorized target list (config/fingerprint-targets.toml, one authorization basis per target); one rate-limited request per target per run with an honest user agent; raw response retained as evidence",
	},
	"ct-logs": {
		Kind: "ct-log", Class: "P-R",
		License:        "CT log operator terms (under review)",
		Redistribution: RedistributionInternalOnly, Internal: true,
		Evidence: "pending operator terms review (gated integration, OI backlog) — no collector emits this source yet",
	},
}

// Entries returns the registry in stable (name-sorted) order.
func Entries() []Entry {
	names := make([]string, 0, len(registry))
	for n := range registry {
		names = append(names, n)
	}
	sort.Strings(names)
	out := make([]Entry, 0, len(names))
	for _, n := range names {
		e := registry[n]
		e.Name = n // the canonical name IS the registry key
		out = append(out, e)
	}
	return out
}

// Lookup returns the entitled entry for a source name.
func Lookup(name string) (Entry, error) {
	e, ok := registry[name]
	if !ok {
		return Entry{}, fmt.Errorf("source %q is not declared in the entitlement registry (OC-1) — undeclared sources are refused", name)
	}
	e.Name = name // the canonical name IS the registry key
	return e, nil
}

// Check verifies the registry invariants itself (used by tests): every entry
// must carry a valid kind, a legal redistribution marker, a license, and a
// class that satisfies the record class contract (fail-closed).
func Check() error {
	if len(registry) == 0 {
		return fmt.Errorf("entitlement registry is empty")
	}
	for _, e := range Entries() {
		if strings.TrimSpace(e.Name) == "" || strings.TrimSpace(e.License) == "" || strings.TrimSpace(e.Evidence) == "" {
			return fmt.Errorf("entitlement entry %q lacks name/license/evidence", e.Name)
		}
		if e.Redistribution != RedistributionAllowed && e.Redistribution != RedistributionInternalOnly {
			return fmt.Errorf("entitlement entry %q: unknown redistribution %q", e.Name, e.Redistribution)
		}
		if e.Internal && e.Redistribution != RedistributionInternalOnly {
			return fmt.Errorf("entitlement entry %q: internal flag inconsistent with redistribution marker", e.Name)
		}
		if !record.ValidateKindForRegistry(e.Kind) {
			return fmt.Errorf("entitlement entry %q: kind %q invalid", e.Name, e.Kind)
		}
		consent := ""
		if e.Class == "A" {
			consent = "registry-anchored"
		}
		if err := record.ValidateClass(e.Kind, e.Class, consent); err != nil {
			return fmt.Errorf("entitlement entry %q: %v", e.Name, err)
		}
	}
	return nil
}
