// Package record defines the gseer.dataset/asset/v1|v2 record model: the
// canonical observation and asset-projection records of the GSEER dataset
// contract, their identity rules, canonical normalization and validation.
//
// The rules below mirror the consumer side (gseer core packloader) exactly
// and fail closed on both sides; a record that cannot be validated here can
// never reach a published pack.
package record

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

// Source is the provenance block carried by every observation.
type Source struct {
	Kind       string `json:"kind"`
	Name       string `json:"name"`
	URL        string `json:"url,omitempty"`
	FetchedAt  string `json:"fetched_at"`
	Ref        string `json:"ref"`
	License    string `json:"license"`
	Class      string `json:"class,omitempty"`
	ConsentRef string `json:"consent_ref,omitempty"`
	BudgetID   string `json:"budget_id,omitempty"`
}

// Geo carries the optional country enrichment of an observation.
type Geo struct {
	Country string `json:"country"`
}

// Observation is one append-only historical record of what a collector saw.
type Observation struct {
	AssetID    string         `json:"asset_id"`
	Type       string         `json:"type"`
	Value      string         `json:"value"`
	ObservedAt string         `json:"observed_at"`
	Source     Source         `json:"source"`
	Attrs      map[string]any `json:"attrs,omitempty"`
	Geo        *Geo           `json:"geo,omitempty"`
}

// Asset is one projected asset row (current condition by latest valid
// observation).
type Asset struct {
	AssetID          string         `json:"asset_id"`
	Type             string         `json:"type"`
	Value            string         `json:"value"`
	FirstSeen        string         `json:"first_seen"`
	LastSeen         string         `json:"last_seen"`
	ObservationCount int            `json:"observation_count"`
	Active           bool           `json:"active"`
	Sources          []string       `json:"sources"`
	Country          string         `json:"country,omitempty"`
	LatestAttrs      map[string]any `json:"latest_attrs,omitempty"`
}

// Asset types of the dataset contract.
const (
	TypeIP      = "ip"
	TypeCIDR    = "cidr"
	TypeDomain  = "domain"
	TypeService = "service"
)

// KindFixture labels synthetic test data; fixture records are never shipped
// as production data and carry no source class.
const KindFixture = "fixture"

// KindDNS labels live DNS resolution observations — self-collected via
// ordinary rate-limited lookups (OC-1 D-5: no third-party entitlement).
const KindDNS = "dns"

// KindProbe labels authorized active-probing observations — consent-gated
// (class A), internal-only unless explicitly registered.
const KindProbe = "probe"

var assetTypes = map[string]bool{
	TypeIP: true, TypeCIDR: true, TypeDomain: true, TypeService: true,
}

// SourceKinds is the v2 kind enum: the five v1 kinds plus the reserved v2
// kinds (Phase 1 ratification) which cannot be classified by derivation and
// demand an explicit class.
var sourceKinds = map[string]bool{
	"registry": true, "zonefile": true, "dns": true, "derived": true, KindFixture: true,
	"asn-delegated": true, "bgp-origin": true, "ct-log": true,
	"pdns": true, "feed": true, "probe": true,
}

// ValidateKindForRegistry reports whether kind is a legal source kind
// (exported for the entitlement registry self-check).
func ValidateKindForRegistry(kind string) bool {
	return sourceKinds[kind]
}

// sourceClasses is the closed class enum (D-2): public registry data (P-R),
// public observation data (P-O) and authorized/consented collection (A).
var sourceClasses = map[string]bool{"P-R": true, "P-O": true, "A": true}

var (
	reAssetID   = regexp.MustCompile(`^[0-9a-f]{32}$`)
	reCountry   = regexp.MustCompile(`^[A-Z]{2}$`)
	reAttrKey   = regexp.MustCompile(`^[a-z0-9_]{1,32}$`)
	reLabelCore = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
)

// ClassOfKind returns the class derivable from a source kind (v1 mapping):
// registry/zonefile → P-R, dns/derived → P-O; "" = not derivable.
func ClassOfKind(kind string) string {
	switch kind {
	case "registry", "zonefile":
		return "P-R"
	case "dns", "derived":
		return "P-O"
	}
	return ""
}

// classRequiredForKind mirrors the consumer rule: reserved v2 kinds demand
// an explicit class (fail-closed — no silent classification).
func classRequiredForKind(kind string) bool {
	switch kind {
	case "asn-delegated", "bgp-origin", "ct-log", "pdns", "feed", "probe":
		return true
	}
	return false
}

// ValidateClass mirrors the consumer class/consent contract fail-closed:
// an empty class is only legal for v1 shapes and fixtures; a present class
// must be a valid class consistent with the kind; consent_ref exactly for
// class A.
func ValidateClass(kind, class, consentRef string) error {
	if class == "" {
		if classRequiredForKind(kind) {
			return fmt.Errorf("source kind %q requires class (fail-closed: class not derivable)", kind)
		}
		return nil
	}
	if !sourceClasses[class] {
		return fmt.Errorf("source class %q invalid", class)
	}
	if kind == KindFixture {
		return fmt.Errorf("fixture records carry no source class")
	}
	if d := ClassOfKind(kind); d != "" && d != class {
		return fmt.Errorf("source class %q inconsistent with kind %q", class, kind)
	}
	if class == "A" {
		if strings.TrimSpace(consentRef) == "" {
			return fmt.Errorf("class A requires consent_ref")
		}
	} else if consentRef != "" {
		return fmt.Errorf("consent_ref must be absent for class %q", class)
	}
	return nil
}

// Identity mirrors the canonical identity rule: services are identified by
// protocol/port/name, everything else by its canonical value.
func Identity(typ, value string, attrs map[string]any) string {
	if typ == TypeService {
		proto, _ := attrs["protocol"].(string)
		port := -1
		switch p := attrs["port"].(type) {
		case int64:
			port = int(p)
		case int:
			port = p
		case float64:
			port = int(p)
		case json.Number:
			n, _ := p.Int64()
			port = int(n)
		}
		return fmt.Sprintf("%s/%d/%s", proto, port, value)
	}
	return value
}

// AssetID derives the 32-hex asset id from type and canonical identity.
func AssetID(typ, identity string) string {
	h := sha256.Sum256([]byte(typ + "\x1f" + identity))
	return hex.EncodeToString(h[:])[:32]
}

// Normalize canonicalizes a value for the given asset type. A record is
// only valid when its stored value already equals the canonical form.
func Normalize(typ, value string) (string, error) {
	v := strings.TrimSpace(value)
	switch typ {
	case TypeIP:
		addr, err := netip.ParseAddr(v)
		if err != nil {
			return "", fmt.Errorf("invalid ip %q", value)
		}
		return addr.String(), nil
	case TypeCIDR:
		p, err := netip.ParsePrefix(v)
		if err != nil {
			return "", fmt.Errorf("invalid cidr %q", value)
		}
		return p.Masked().String(), nil
	case TypeDomain:
		v = strings.TrimSuffix(strings.ToLower(v), ".")
		if v == "" || len(v) > 253 {
			return "", fmt.Errorf("invalid domain %q", value)
		}
		labels := strings.Split(v, ".")
		for _, l := range labels {
			if !reLabelCore.MatchString(l) {
				return "", fmt.Errorf("invalid domain %q", value)
			}
		}
		return v, nil
	case TypeService:
		return strings.ToLower(v), nil
	}
	return "", fmt.Errorf("unknown type %q", typ)
}

// RFC3339 reports whether s is a plausible RFC3339 timestamp.
func RFC3339(s string) bool {
	t, err := time.Parse(time.RFC3339, s)
	return err == nil && t.Year() >= 2000 && t.Year() <= 2100
}

func validateServiceAttrs(attrs map[string]any) error {
	proto, _ := attrs["protocol"].(string)
	if !map[string]bool{"tcp": true, "udp": true, "sctp": true, "dccp": true}[proto] {
		return fmt.Errorf("service protocol %q invalid", proto)
	}
	switch p := attrs["port"].(type) {
	case int64:
		if p < 0 || p > 65535 {
			return fmt.Errorf("service port %d invalid", p)
		}
	case int:
		if p < 0 || p > 65535 {
			return fmt.Errorf("service port %d invalid", p)
		}
	case float64:
		if p < 0 || p > 65535 {
			return fmt.Errorf("service port %v invalid", p)
		}
	case json.Number:
		n, _ := p.Int64()
		if n < 0 || n > 65535 {
			return fmt.Errorf("service port %v invalid", p)
		}
	default:
		return fmt.Errorf("service port missing")
	}
	return nil
}

// ValidateObservation enforces the full record contract fail-closed: shape,
// canonical value, service attrs, timestamps, source kind/class rules,
// provenance completeness, geo/attr key shape and asset_id self-consistency.
func ValidateObservation(o *Observation) error {
	if !reAssetID.MatchString(o.AssetID) {
		return fmt.Errorf("observation asset_id invalid")
	}
	if !assetTypes[o.Type] {
		return fmt.Errorf("observation type %q invalid", o.Type)
	}
	norm, err := Normalize(o.Type, o.Value)
	if err != nil {
		return err
	}
	if norm != o.Value {
		return fmt.Errorf("observation value %q not canonical", o.Value)
	}
	if o.Type == TypeService {
		if err := validateServiceAttrs(o.Attrs); err != nil {
			return err
		}
	}
	if !RFC3339(o.ObservedAt) || !RFC3339(o.Source.FetchedAt) {
		return fmt.Errorf("observation timestamps not RFC3339")
	}
	if !sourceKinds[o.Source.Kind] {
		return fmt.Errorf("source kind %q invalid", o.Source.Kind)
	}
	if err := ValidateClass(o.Source.Kind, o.Source.Class, o.Source.ConsentRef); err != nil {
		return err
	}
	if o.Source.Name == "" || o.Source.License == "" {
		return fmt.Errorf("source name/license empty")
	}
	if o.Geo != nil && !reCountry.MatchString(o.Geo.Country) {
		return fmt.Errorf("geo country invalid")
	}
	for k := range o.Attrs {
		if !reAttrKey.MatchString(k) {
			return fmt.Errorf("attr key %q invalid", k)
		}
	}
	if want := AssetID(o.Type, Identity(o.Type, o.Value, o.Attrs)); want != o.AssetID {
		return fmt.Errorf("asset_id mismatch for %s %q", o.Type, o.Value)
	}
	return nil
}

// ValidateAsset enforces the projection-row contract fail-closed.
func ValidateAsset(a *Asset) error {
	if !reAssetID.MatchString(a.AssetID) {
		return fmt.Errorf("asset asset_id invalid")
	}
	if !assetTypes[a.Type] {
		return fmt.Errorf("asset type %q invalid", a.Type)
	}
	norm, err := Normalize(a.Type, a.Value)
	if err != nil {
		return err
	}
	if norm != a.Value {
		return fmt.Errorf("asset value %q not canonical", a.Value)
	}
	if !RFC3339(a.FirstSeen) || !RFC3339(a.LastSeen) || a.FirstSeen > a.LastSeen {
		return fmt.Errorf("asset %s first/last seen invalid", a.Value)
	}
	return nil
}

// Exported class enum (closed set, D-2): P-R = passive registry data,
// P-O = passive observation data, A = active (authorization-gated).
const (
	ClassPassiveRegistry    = "P-R"
	ClassPassiveObservation = "P-O"
	ClassActive             = "A"
)

// Exported kind constants for the remaining reserved v2 kinds.
const (
	KindASNDelegated = "asn-delegated"
	KindBGPOrigin    = "bgp-origin"
	KindCTLog        = "ct-log"
	KindPDNS         = "pdns"
	KindFeed         = "feed"
)
