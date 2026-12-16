// part_merger.go — the k-way merge behind mergeParts: each per-source part
// file is loaded as a run, sorted by the canonical merge key (asset_id,
// observed_at, source, ref — tie-broken by the raw line for full
// determinism), and the runs are merged line by line into the canonical
// staging observations.jsonl.
//
// Reconstruction note (2026-12-16): the previous copy was lost in a
// workspace recycle; this file was rebuilt against the surviving mergeParts
// contract (run order, dedup behavior and the merge-order evidence in the
// R2/R3 release tests: the merged staging file is sorted by asset_id and
// byte-identical re-merges are deterministic).
package collector

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"sort"

	"gseer.dev/gseer-dataset/internal/record"
)

// mergeKey is the canonical sort key of one observation record.
func mergeKey(o *record.Observation) string {
	return o.AssetID + "\x1f" + o.ObservedAt + "\x1f" + o.Source.Name + "\x1f" + o.Source.Ref
}

type partLine struct {
	key  string
	line string
}

// partHead is one part file loaded as a sorted run.
type partHead struct {
	lines []partLine
	pos   int
}

type partMerger struct {
	heads []*partHead
	errp  error

	curKey  string
	curLine string
}

// newPartMerger loads every part file as a sorted run. A malformed line or
// an unreadable file surfaces through err() (mergeParts refuses the run).
func newPartMerger(files []string) (*partMerger, error) {
	m := &partMerger{}
	for _, f := range files {
		h, ferr := loadPartRun(f)
		if ferr != nil {
			return nil, ferr
		}
		m.heads = append(m.heads, h)
	}
	return m, nil
}

func loadPartRun(path string) (*partHead, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	h := &partHead{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<22)
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			continue
		}
		var o record.Observation
		if err := json.Unmarshal([]byte(line), &o); err != nil {
			return nil, fmt.Errorf("%s: %v", path, err)
		}
		h.lines = append(h.lines, partLine{key: mergeKey(&o), line: line})
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("%s: %v", path, err)
	}
	sort.SliceStable(h.lines, func(i, j int) bool {
		if h.lines[i].key != h.lines[j].key {
			return h.lines[i].key < h.lines[j].key
		}
		return h.lines[i].line < h.lines[j].line
	})
	return h, nil
}

// next advances the merge cursor to the smallest head line (key first,
// raw line as the deterministic tie-break) and reports whether one exists.
func (m *partMerger) next() bool {
	if m.errp != nil {
		return false
	}
	best := -1
	for i, h := range m.heads {
		if h.pos >= len(h.lines) {
			continue
		}
		if best == -1 || lessPartLine(h.lines[h.pos], m.heads[best].lines[m.heads[best].pos]) {
			best = i
		}
	}
	if best == -1 {
		return false
	}
	h := m.heads[best]
	m.curKey = h.lines[h.pos].key
	m.curLine = h.lines[h.pos].line
	h.pos++
	return true
}

func lessPartLine(a, b partLine) bool {
	if a.key != b.key {
		return a.key < b.key
	}
	return a.line < b.line
}

// line returns the current record line (canonical JSON, one line).
func (m *partMerger) line() string { return m.curLine }

// key returns the canonical merge key of the current record.
func (m *partMerger) key() string { return m.curKey }

// err returns the first error encountered while loading or merging runs.
func (m *partMerger) err() error { return m.errp }
