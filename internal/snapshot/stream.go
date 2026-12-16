// stream.go — streaming projection for pack builds: a filtered observation
// stream (the pack's entitlement filter) is projected to assets in one
// pass, keeping the active flags consistent with the snapshot boundary.
package snapshot

import (
	"sort"

	"gseer.dev/gseer-dataset/internal/record"
)

// ProjectStream reads observations from dec (a record.Decoder over a
// canonical observations.jsonl), keeps the records the caller accepts, and
// emits one projected asset per asset_id (sorted by asset_id) through emit.
// The returned kept count is the number of records the keep filter accepted.
//
// The projection runs in one pass over the stream plus one in-memory
// aggregation (per asset, bounded by the asset count — not the observation
// count), so operator-scale observation sets stream through without
// materializing the full record list. Decoder.Next() validates every
// record and returns (nil, nil) at clean EOF.
func ProjectStream(dec *record.Decoder, boundary string, keep func(o *record.Observation) bool, emit func(a *Asset) error) (kept int, err error) {
	type agg struct {
		asset Asset
		last  string // observed_at of the latest attrs-carrying record
	}
	byID := map[string]*agg{}
	order := []string{}
	for {
		o, derr := dec.Next()
		if derr != nil {
			return kept, derr
		}
		if o == nil { // clean EOF (Next validates every record)
			break
		}
		if keep != nil && !keep(o) {
			continue
		}
		kept++
		g, ok := byID[o.AssetID]
		if !ok {
			g = &agg{asset: Asset{
				AssetID: o.AssetID, Type: o.Type, Value: o.Value,
				FirstSeen: o.ObservedAt, LastSeen: o.ObservedAt,
				Sources: []string{},
			}}
			byID[o.AssetID] = g
			order = append(order, o.AssetID)
		}
		a := &g.asset
		a.ObservationCount++
		if o.ObservedAt < a.FirstSeen {
			a.FirstSeen = o.ObservedAt
		}
		if o.ObservedAt > a.LastSeen {
			a.LastSeen = o.ObservedAt
		}
		if !containsStr(a.Sources, o.Source.Name) {
			a.Sources = append(a.Sources, o.Source.Name)
		}
		if o.Geo != nil && o.Geo.Country != "" {
			a.Country = o.Geo.Country
		}
		if o.Attrs != nil && o.ObservedAt >= g.last {
			g.last = o.ObservedAt
			a.LatestAttrs = o.Attrs
		}
	}
	// sorted emission by asset_id
	sort.Strings(order)
	for _, id := range order {
		a := byID[id].asset
		a.Active = a.LastSeen >= boundary
		if err := emit(&a); err != nil {
			return kept, err
		}
	}
	return kept, nil
}
