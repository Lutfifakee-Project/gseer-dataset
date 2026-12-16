// parsers.go — per-source parsers: each parser reads the raw source content
// and emits canonical observation records into the staging part files.
// Parsers must never fabricate: a row that cannot be parsed honestly is
// counted (rows_read) but not emitted; a row that parses but fails record
// validation is a fail-closed error.
package collector

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gseer.dev/gseer-dataset/internal/config"
	"gseer.dev/gseer-dataset/internal/entitlement"
	"gseer.dev/gseer-dataset/internal/record"
	"gseer.dev/gseer-dataset/internal/source"
)

// runVersion is stamped by Run for user-agent provenance.
var runVersion string

// parserName maps a canonical source name to its parser identifier.
func parserName(src string) string {
	switch src {
	case "iana-ipv4-special-registry", "iana-ipv6-special-registry":
		return "iana-special-registry"
	case "iana-service-names-port-numbers":
		return "iana-service-names"
	case "ripe-ncc-delegated-extended", "arin-delegated-extended",
		"apnic-delegated-extended", "lacnic-delegated-extended":
		return "rir-delegated-extended"
	default:
		return src
	}
}

// errSkipRow marks a parsed-but-not-emitted row (counted, not fabricated).
var errSkipRow = fmt.Errorf("skip")

// emitParsed parses the raw content of one source with its parser and writes
// the emitted canonical observations into the staging part file. In fixture
// mode the emitted records are relabeled honestly as fixture data.
func emitParsed(spec entitlement.Entry, raw []byte, stagingDir string, ctx *collectionContext, fixtureMode bool) (int, int, error) {
	fetchedAt := sourceNow()
	if fixtureMode {
		fetchedAt = fixtureFetchedAt
	}
	f, err := os.Create(filepath.Join(stagingDir, "obs-parts", spec.Name+".jsonl"))
	if err != nil {
		return 0, 0, err
	}
	w := bufio.NewWriter(f)
	var rowsRead, rowsKept int
	perr := parseSource(spec, raw, ctx, func(o *record.Observation, ref string) error {
		rowsRead++
		o.Source.Kind = spec.Kind
		o.Source.Name = spec.Name
		o.Source.URL = spec.URL
		o.Source.FetchedAt = fetchedAt
		o.Source.Ref = ref
		o.Source.License = spec.License
		o.Source.Class = spec.Class
		if fixtureMode {
			o.Source.Kind = record.KindFixture
			o.Source.URL = "fixture://" + spec.Name
			o.Source.License = fixtureLicense
			o.Source.FetchedAt = fixtureFetchedAt
			o.Source.Class = ""
		}
		norm, nerr := record.Normalize(o.Type, o.Value)
		if nerr != nil {
			return fmt.Errorf("row %d: %v", rowsRead, nerr)
		}
		o.Value = norm
		o.AssetID = record.AssetID(o.Type, record.Identity(o.Type, o.Value, o.Attrs))
		if verr := record.ValidateObservation(o); verr != nil {
			return fmt.Errorf("row %d: %v", rowsRead, verr)
		}
		b, merr := json.Marshal(o)
		if merr != nil {
			return merr
		}
		if _, werr := w.Write(append(b, '\n')); werr != nil {
			return werr
		}
		rowsKept++
		return nil
	})
	flushErr := w.Flush()
	cErr := f.Close()
	switch {
	case perr != nil:
		return rowsRead, rowsKept, perr
	case flushErr != nil:
		return rowsRead, rowsKept, flushErr
	case cErr != nil:
		return rowsRead, rowsKept, cErr
	}
	// fail-closed: a source whose content parses but yields zero records is
	// refused — a silent format change must never publish an empty source
	if rowsKept == 0 {
		return rowsRead, rowsKept, fmt.Errorf("source %s parsed %d rows and kept 0 records — refusing (fail-closed: possible format change)", spec.Name, rowsRead)
	}
	return rowsRead, rowsKept, nil
}

// ParseForDebug exposes the parser dispatch for isolated debugging.
func ParseForDebug(spec entitlement.Entry, raw []byte, emit func(*record.Observation, string) error) error {
	return parseSource(spec, raw, &collectionContext{}, emit)
}

// parseSource dispatches to the per-source parser. emit receives each
// candidate record plus its provenance reference string.
func parseSource(spec entitlement.Entry, raw []byte, ctx *collectionContext, emit func(*record.Observation, string) error) error {
	switch parserName(spec.Name) {
	case "iana-ipv4-registry":
		return parseIANAIPv4Registry(raw, emit)
	case "iana-special-registry":
		return parseIANASpecialRegistry(raw, emit)
	case "iana-service-names":
		return parseIANAServices(raw, emit)
	case "iana-root-zone":
		return parseRootZone(raw, ctx, emit)
	case "publicsuffix-list":
		return parsePSL(raw, emit)
	case "rir-delegated-extended":
		return parseRIRDelegated(raw, emit)
	case "iptoasn-tsv":
		return parseIPTOASN(raw, emit)
	case "majestic-million":
		return parseMajesticMillion(raw, sourceRowCap(ctx, spec.Name), emit)
	case "ripe-ris-route-origins":
		return parseRISRoutes(raw, emit)
	case "dbip-country-lite":
		idx, err := buildCountryIndex(raw)
		if err != nil {
			return err
		}
		if ctx != nil {
			ctx.country = idx
		}
		return nil
	default:
		return fmt.Errorf("no parser for source %q", spec.Name)
	}
}

// sourceNow is a var seam for deterministic tests.
var sourceNow = func() string {
	return time.Now().UTC().Truncate(time.Second).Format(time.RFC3339)
}

// maybeGzip opens raw as gzip when it carries the gzip magic; otherwise the
// reader passes through unchanged.
func maybeGzip(raw []byte) (io.ReadCloser, error) {
	if len(raw) > 2 && raw[0] == 0x1f && raw[1] == 0x8b {
		gz, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, err
		}
		return gz, nil
	}
	return io.NopCloser(bytes.NewReader(raw)), nil
}

// csvHeaderIndex builds a lowercase header → column map with normalized
// attr keys ([a-z0-9_]{1,32}).
func csvHeaderIndex(header []string) map[string]int {
	m := map[string]int{}
	for i, h := range header {
		key := attrKey(strings.ToLower(strings.TrimSpace(h)))
		if key != "" {
			m[key] = i
		}
	}
	return m
}

func attrKey(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == ' ' || r == '-' || r == '.' || r == '/':
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), "_")
	if len(out) > 32 {
		out = out[:32]
	}
	return out
}

// parseCSV streams the CSV content and calls fn for every data row; rows
// skipped by the parser (errSkipRow) are counted by the caller, any other
// error is fatal (fail-closed).
func parseCSV(raw []byte, fn func(header map[string]int, row []string, rowNo int) error) error {
	r, err := maybeGzip(raw)
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	cr := csv.NewReader(bufio.NewReader(r))
	cr.FieldsPerRecord = -1
	cr.LazyQuotes = true
	header, err := cr.Read()
	if err != nil {
		return fmt.Errorf("csv header: %v", err)
	}
	headerMap := csvHeaderIndex(header)
	rowNo := 1
	for {
		row, err := cr.Read()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("csv row %d: %v", rowNo+1, err)
		}
		rowNo++
		if ferr := fn(headerMap, row, rowNo); ferr != nil && ferr != errSkipRow {
			return ferr
		}
	}
}

// parseIANAIPv4Registry parses the IANA IPv4 address space registry CSV
// (header: Prefix,Designation,Date,WHOIS,RDAP,Status,...). The registry
// zero-pads its prefix field ("000/8") — the parser normalizes it.
func parseIANAIPv4Registry(raw []byte, emit func(*record.Observation, string) error) error {
	return parseCSV(raw, func(header map[string]int, row []string, rowNo int) error {
		col, ok := header["prefix"]
		if !ok || col >= len(row) {
			return errSkipRow
		}
		base, bits, ok := splitPrefixField(normalizeV4Octets(row[col]))
		if !ok {
			return errSkipRow
		}
		count := uint64(1) << (32 - bits)
		return emitV4Set(base, count, rowAttrs(header, row, col), rowNo, row[col], emit)
	})
}

// normalizeV4Octets expands and strips leading zeros from a registry
// prefix field ("000/8" → "0.0.0.0/8", "001.002/16" → "1.2.0.0/16"): the
// IANA registry writes /8 blocks as a single zero-padded octet.
func normalizeV4Octets(s string) string {
	parts := strings.SplitN(strings.TrimSpace(s), "/", 2)
	if len(parts) != 2 {
		return s
	}
	octets := strings.Split(parts[0], ".")
	for i, o := range octets {
		octets[i] = strings.TrimLeft(o, "0")
		if octets[i] == "" {
			octets[i] = "0"
		}
	}
	for len(octets) < 4 {
		octets = append(octets, "0")
	}
	return strings.Join(octets[:4], ".") + "/" + parts[1]
}

// parseIANASpecialRegistry parses the IANA special-purpose registry CSVs:
// the IPv4 variant uses "Address" ranges ("0.0.0.0 - 0.255.255.255"), the
// IPv6 variant uses prefix notation; both carry descriptive attributes.
func parseIANASpecialRegistry(raw []byte, emit func(*record.Observation, string) error) error {
	return parseCSV(raw, func(header map[string]int, row []string, rowNo int) error {
		col, ok := header["address"]
		if !ok {
			col, ok = header["address_block"]
		}
		if !ok {
			col, ok = header["prefix"]
		}
		if !ok || col >= len(row) {
			return errSkipRow
		}
		v := strings.TrimSpace(row[col])
		if v == "" {
			return errSkipRow
		}
		attrs := rowAttrs(header, row, col)
		if strings.Contains(v, " - ") {
			parts := strings.SplitN(v, " - ", 2)
			s, ok1 := parseV4(parts[0])
			e, ok2 := parseV4(parts[1])
			if !ok1 || !ok2 || e < s {
				return errSkipRow
			}
			ref := v
			return emitV4Set(s, uint64(e)-uint64(s)+1, attrs, rowNo, ref, emit)
		}
		p, perr := netip.ParsePrefix(v)
		if perr != nil {
			return errSkipRow
		}
		o := &record.Observation{
			Type:       record.TypeCIDR,
			Value:      p.Masked().String(),
			ObservedAt: sourceNow(),
			Attrs:      attrs,
		}
		return emit(o, fmt.Sprintf("csv row %d (%s)", rowNo, p.String()))
	})
}

// rowAttrs collects every non-key column of a CSV row into an attrs map.
func rowAttrs(header map[string]int, row []string, skipCol int) map[string]any {
	attrs := map[string]any{}
	for k, col := range header {
		if col == skipCol || col >= len(row) {
			continue
		}
		v := strings.TrimSpace(row[col])
		if v == "" {
			continue
		}
		attrs[k] = v
	}
	return attrs
}

func splitPrefixField(s string) (uint32, int, bool) {
	parts := strings.SplitN(strings.TrimSpace(s), "/", 2)
	if len(parts) != 2 {
		return 0, 0, false
	}
	base, ok := parseV4(parts[0])
	if !ok {
		return 0, 0, false
	}
	bits, err := strconv.Atoi(strings.TrimSpace(parts[1]))
	if err != nil || bits < 0 || bits > 32 {
		return 0, 0, false
	}
	return base, bits, true
}

func parseV4(s string) (uint32, bool) {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil || !a.Is4() {
		return 0, false
	}
	b := a.As4()
	return binary.BigEndian.Uint32(b[:]), true
}

func u32Addr(u uint32) netip.Addr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], u)
	return netip.AddrFrom4(b)
}

// emitV4Set emits the minimal prefix set covering a v4 range.
func emitV4Set(start uint32, count uint64, attrs map[string]any, rowNo int, refBase string, emit func(*record.Observation, string) error) error {
	prefixes, err := coverRangeV4(start, count)
	if err != nil {
		return err
	}
	for _, p := range prefixes {
		ref := fmt.Sprintf("csv row %d (%s)", rowNo, refBase)
		if len(prefixes) > 1 {
			ref = fmt.Sprintf("csv row %d (%s [%s])", rowNo, refBase, p.String())
		}
		o := &record.Observation{
			Type:       record.TypeCIDR,
			Value:      p.String(),
			ObservedAt: sourceNow(),
			Attrs:      attrs,
		}
		if err := emit(o, ref); err != nil {
			return err
		}
	}
	return nil
}

// coverRangeV4 covers [start, start+count) with the minimal set of aligned
// IPv4 prefixes (delegated ranges split into their minimal CIDR set).
func coverRangeV4(start uint32, count uint64) ([]netip.Prefix, error) {
	if count == 0 {
		return nil, nil
	}
	end := start + uint32(count) - 1
	if end < start {
		return nil, fmt.Errorf("range overflow %d+%d", start, count)
	}
	if start == 0 && count == 1<<32 {
		return []netip.Prefix{netip.PrefixFrom(u32Addr(0), 0)}, nil
	}
	var out []netip.Prefix
	cur := start
	for cur <= end {
		remaining := uint64(end) - uint64(cur) + 1
		// largest aligned power-of-two block at cur that fits the range;
		// sizes stay ≤ 1<<31 so the uint32 modulo is safe
		size := uint64(1)
		for s := uint64(1) << 31; s >= 2; s >>= 1 {
			if s <= remaining && cur%uint32(s) == 0 {
				size = s
				break
			}
		}
		bits := 0
		for (uint64(1) << bits) < size {
			bits++
		}
		out = append(out, netip.PrefixFrom(u32Addr(cur), 32-bits))
		cur += uint32(size)
		if cur == 0 {
			// wrapped past 255.255.255.255 — the range reached the end of
			// the IPv4 address space; without this guard the loop restarts
			// at 0.0.0.0 forever (infinite CPU loop, observed as a hard
			// kill during the 255/8 registry row)
			break
		}
	}
	return out, nil
}

// parseIANAServices parses the IANA service name and transport protocol
// port number registry: every row with a service name, port and protocol
// becomes one service observation.
func parseIANAServices(raw []byte, emit func(*record.Observation, string) error) error {
	return parseCSV(raw, func(header map[string]int, row []string, rowNo int) error {
		nameCol, ok := header["service_name"]
		portCol, ok2 := header["port_number"]
		protoCol, ok3 := header["transport_protocol"]
		if !ok || !ok2 || !ok3 || nameCol >= len(row) || portCol >= len(row) || protoCol >= len(row) {
			return errSkipRow
		}
		name := strings.ToLower(strings.TrimSpace(row[nameCol]))
		portS := strings.TrimSpace(row[portCol])
		proto := strings.ToLower(strings.TrimSpace(row[protoCol]))
		if name == "" || portS == "" || proto == "" {
			return errSkipRow
		}
		port, err := strconv.Atoi(portS)
		if err != nil || port < 0 || port > 65535 {
			return errSkipRow
		}
		o := &record.Observation{
			Type:       record.TypeService,
			Value:      name,
			ObservedAt: sourceNow(),
			Attrs:      map[string]any{"protocol": proto, "port": port},
		}
		if c, ok := header["description"]; ok && c < len(row) && strings.TrimSpace(row[c]) != "" {
			o.Attrs["description"] = strings.TrimSpace(row[c])
		}
		return emit(o, fmt.Sprintf("csv row %d (%s/%d)", rowNo, proto, port))
	})
}

// parseRootZone parses the IANA root zone (InterNIC mirror): delegated TLDs
// and the nameserver hostnames serving them become domain observations; the
// nameserver hostnames are collected for the dns-resolution source.
func parseRootZone(raw []byte, ctx *collectionContext, emit func(*record.Observation, string) error) error {
	r, err := maybeGzip(raw)
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	sc := bufio.NewScanner(bufio.NewReader(r))
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	rowNo := 0
	nsHostnames := map[string]bool{}
	tldNames := map[string]bool{}
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		rowNo++
		if line == "" || strings.HasPrefix(line, ";") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		name := strings.ToLower(strings.TrimSuffix(fields[0], "."))
		typ := strings.ToUpper(fields[3])
		switch typ {
		case "NS":
			if len(fields) < 5 {
				continue
			}
			ns := strings.ToLower(strings.TrimSuffix(fields[4], "."))
			if name != "" {
				tldNames[name] = true
			}
			if ns != "" {
				nsHostnames[ns] = true
			}
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	nsList := make([]string, 0, len(nsHostnames))
	for n := range nsHostnames {
		nsList = append(nsList, n)
	}
	sort.Strings(nsList)
	for _, ns := range nsList {
		o := &record.Observation{
			Type:       record.TypeDomain,
			Value:      ns,
			ObservedAt: sourceNow(),
			Attrs:      map[string]any{"role": "tld_nameserver"},
		}
		if err := emit(o, "zone NS hostname "+ns); err != nil {
			return err
		}
	}
	tldList := make([]string, 0, len(tldNames))
	for t := range tldNames {
		tldList = append(tldList, t)
	}
	sort.Strings(tldList)
	for _, t := range tldList {
		o := &record.Observation{
			Type:       record.TypeDomain,
			Value:      t,
			ObservedAt: sourceNow(),
			Attrs:      map[string]any{"role": "tld_delegation"},
		}
		if err := emit(o, "zone delegation "+t); err != nil {
			return err
		}
	}
	if ctx != nil {
		ctx.nsHostnames = nsList
	}
	return nil
}

// parsePSL parses the Public Suffix List: plain suffix entries become
// domain observations. Wildcard/exception entries are counted but not
// emitted (their values are not canonical domain labels).
func parsePSL(raw []byte, emit func(*record.Observation, string) error) error {
	r, err := maybeGzip(raw)
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	sc := bufio.NewScanner(bufio.NewReader(r))
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	rowNo := 0
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		rowNo++
		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}
		if strings.HasPrefix(line, "!") || strings.HasPrefix(line, "*") {
			continue
		}
		d, nerr := record.Normalize(record.TypeDomain, line)
		if nerr != nil {
			continue
		}
		o := &record.Observation{
			Type:       record.TypeDomain,
			Value:      d,
			ObservedAt: sourceNow(),
			Attrs:      map[string]any{"role": "public_suffix"},
		}
		if err := emit(o, fmt.Sprintf("psl line %d (%s)", rowNo, d)); err != nil {
			return err
		}
	}
	return sc.Err()
}

// parseRIRDelegated parses an RIR delegated-extended statistics file:
// ipv4/ipv6 allocations become cidr observations (ranges split into their
// minimal CIDR set); asn rows are counted but not emitted (an AS number is
// not an asset type of this schema).
func parseRIRDelegated(raw []byte, emit func(*record.Observation, string) error) error {
	r, err := maybeGzip(raw)
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	sc := bufio.NewScanner(bufio.NewReader(r))
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	rowNo := 0
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		rowNo++
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "2|") {
			continue
		}
		f := strings.Split(line, "|")
		if len(f) < 7 {
			continue
		}
		typ, start, val, status := f[2], f[3], f[4], f[6]
		cc := f[1]
		switch typ {
		case "ipv4":
			base, ok := parseV4(start)
			if !ok {
				continue
			}
			n, perr := strconv.ParseUint(val, 10, 32)
			if perr != nil || n == 0 {
				continue
			}
			attrs := map[string]any{}
			if cc != "" && cc != "*" {
				attrs["country"] = strings.ToUpper(cc)
			}
			if status != "" && status != "*" {
				attrs["status"] = status
			}
			if err := emitV4Set(base, n, attrs, rowNo, start+"+"+val, emit); err != nil {
				return err
			}
		case "ipv6":
			p, perr := netip.ParsePrefix(start + "/" + val)
			if perr != nil {
				continue
			}
			attrs := map[string]any{}
			if cc != "" && cc != "*" {
				attrs["country"] = strings.ToUpper(cc)
			}
			if status != "" && status != "*" {
				attrs["status"] = status
			}
			o := &record.Observation{
				Type:       record.TypeCIDR,
				Value:      p.Masked().String(),
				ObservedAt: sourceNow(),
				Attrs:      attrs,
			}
			if err := emit(o, fmt.Sprintf("row %d (%s)", rowNo, p.String())); err != nil {
				return err
			}
		}
	}
	return sc.Err()
}

// parseIPTOASN parses the iptoasn.com IP-to-ASN TSV (ip2asn-v4-u32.tsv.gz):
// "range_start  range_end  AS_number  country  AS_name". Ranges become cidr
// observations carrying the asn attribute — the accelerator the gseer core
// asn:/prefix: queries are built on.
func parseIPTOASN(raw []byte, emit func(*record.Observation, string) error) error {
	r, err := maybeGzip(raw)
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	sc := bufio.NewScanner(bufio.NewReader(r))
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	rowNo := 0
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		rowNo++
		if line == "" {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) < 5 {
			continue
		}
		// iptoasn publishes raw u32 integers, not dotted quads
		startU, errS := strconv.ParseUint(strings.TrimSpace(f[0]), 10, 32)
		endU, errE := strconv.ParseUint(strings.TrimSpace(f[1]), 10, 32)
		asn, aerr := strconv.Atoi(strings.TrimSpace(f[2]))
		if errS != nil || errE != nil || aerr != nil || asn <= 0 || endU < startU {
			continue
		}
		start, end := uint32(startU), uint32(endU)
		attrs := map[string]any{"asn": asn}
		if cc := strings.TrimSpace(f[3]); len(cc) == 2 {
			attrs["country"] = strings.ToUpper(cc)
		}
		if org := strings.TrimSpace(f[4]); org != "" {
			attrs["org"] = org
		}
		refBase := f[0] + "-" + f[1]
		if err := emitV4Set(start, uint64(end)-uint64(start)+1, attrs, rowNo, refBase, emit); err != nil {
			return err
		}
	}
	return sc.Err()
}

// parseRISRoutes parses a RIPE RIS route-origin dump: whitespace-separated
// "prefix origin_as" lines become cidr observations carrying the origin ASN.
func parseRISRoutes(raw []byte, emit func(*record.Observation, string) error) error {
	r, err := maybeGzip(raw)
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	sc := bufio.NewScanner(bufio.NewReader(r))
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	rowNo := 0
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		rowNo++
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		p, perr := netip.ParsePrefix(f[0])
		if perr != nil {
			continue
		}
		asn, aerr := strconv.Atoi(strings.TrimPrefix(strings.ToUpper(f[1]), "AS"))
		if aerr != nil || asn <= 0 {
			continue
		}
		o := &record.Observation{
			Type:       record.TypeCIDR,
			Value:      p.Masked().String(),
			ObservedAt: sourceNow(),
			Attrs:      map[string]any{"asn": asn},
		}
		if err := emit(o, fmt.Sprintf("row %d (%s %s)", rowNo, p.String(), f[1])); err != nil {
			return err
		}
	}
	return sc.Err()
}

// countryIndex maps IPv4 ranges to ISO country codes (DB-IP Country Lite).
type countryIndex struct {
	ranges []ipRange
}

type ipRange struct {
	start, end uint32
	cc         string
}

// buildCountryIndex parses the DB-IP Country Lite CSV (unheadered:
// "start,end,country") into a sorted, searchable index.
func buildCountryIndex(raw []byte) (*countryIndex, error) {
	r, err := maybeGzip(raw)
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }()
	sc := bufio.NewScanner(bufio.NewReader(r))
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	var idx countryIndex
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		f := strings.Split(line, ",")
		if len(f) < 3 {
			continue
		}
		start, ok1 := parseV4(f[0])
		end, ok2 := parseV4(f[1])
		cc := strings.ToUpper(strings.TrimSpace(f[2]))
		if !ok1 || !ok2 || end < start || len(cc) != 2 {
			continue
		}
		idx.ranges = append(idx.ranges, ipRange{start, end, cc})
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	sort.Slice(idx.ranges, func(i, j int) bool {
		if idx.ranges[i].start != idx.ranges[j].start {
			return idx.ranges[i].start < idx.ranges[j].start
		}
		return idx.ranges[i].end < idx.ranges[j].end
	})
	return &idx, nil
}

// lookup resolves the country for an IPv4 address (binary search).
func (c *countryIndex) lookup(a uint32) string {
	if c == nil {
		return ""
	}
	lo, hi := 0, len(c.ranges)
	for lo < hi {
		mid := (lo + hi) / 2
		if c.ranges[mid].start <= a {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	for i := lo - 1; i >= 0; i-- {
		rg := c.ranges[i]
		if rg.end < a {
			break
		}
		if rg.start <= a {
			return rg.cc
		}
	}
	return ""
}

// parseMajesticMillion parses the Majestic Million top-domain list CSV
// (header: GlobalRank,TldRank,Domain,TLD,RefSubNets,RefIPs,IDN_Domain,
// IDN_TLD,Prev*). Each row emits one domain observation carrying the list's
// public rank attrs (global_rank, tld_rank, ref_subnets, ref_ips). The
// ASCII Domain column is the parsed value — the IDN display columns are
// carried as data, never parsed. Rows whose domain fails canonical
// normalization (e.g. an underscore label or an empty cell) are skipped
// honestly: counted in rowsRead, never fabricated. rowCap (operator
// setting, 0 = unlimited) stops after the first N kept rows — the file is
// rank-ordered, so the cap selects the deterministic top-N prefix.
func parseMajesticMillion(raw []byte, rowCap int, emit func(*record.Observation, string) error) error {
	kept := 0
	return parseCSV(raw, func(header map[string]int, row []string, rowNo int) error {
		if rowCap > 0 && kept >= rowCap {
			return errSkipRow // cap reached: the top-N prefix is complete
		}
		dcol, ok := header["domain"]
		if !ok || dcol >= len(row) {
			return errSkipRow
		}
		domain := strings.TrimSpace(row[dcol])
		if domain == "" {
			return errSkipRow
		}
		norm, nerr := record.Normalize(record.TypeDomain, domain)
		if nerr != nil {
			return errSkipRow
		}
		// the raw header normalizes to compact keys (globalrank, tldrank,
		// refsubnets, refips) — map them to readable attr names once
		pick := map[string]string{
			"globalrank": "global_rank",
			"tldrank":    "tld_rank",
			"refsubnets": "ref_subnets",
			"refips":     "ref_ips",
			"tld":        "tld",
		}
		attrs := map[string]any{}
		for k, col := range header {
			out, ok := pick[k]
			if !ok || col >= len(row) {
				continue
			}
			if v := strings.TrimSpace(row[col]); v != "" {
				attrs[out] = v
			}
		}
		o := &record.Observation{
			Type:       record.TypeDomain,
			Value:      norm,
			ObservedAt: sourceNow(),
			Attrs:      attrs,
		}
		ref := fmt.Sprintf("majestic-million row %d: %s (global rank %s)", rowNo, norm, attrs["global_rank"])
		if err := emit(o, ref); err != nil {
			return err
		}
		kept++
		return nil
	})
}

// sourceRowCap returns the operator row cap for a source (0 = unlimited).
func sourceRowCap(ctx *collectionContext, name string) int {
	if ctx == nil || ctx.cfg == nil {
		return 0
	}
	if sc, ok := ctx.cfg.Sources[name]; ok {
		return sc.MaxRows
	}
	return 0
}

// collectCountryIndex fetches the enrichment source and builds the index.
func collectCountryIndex(spec entitlement.Entry, cfg *config.Config, stagingDir, fixturesDir, rawCache string, ctx *collectionContext) error {
	raw, skipped, err := loadSource(spec, cfg, stagingDir, fixturesDir, rawCache, source.UserAgent(runVersion))
	if err != nil {
		return err
	}
	if skipped {
		return nil
	}
	rowsRead := bytes.Count(raw, []byte("\n"))
	if err := parseSource(spec, raw, ctx, func(*record.Observation, string) error { return nil }); err != nil {
		return err
	}
	return writeProvenance(spec, raw, stagingDir, source.UserAgent(runVersion), rowsRead, 0, fixturesDir != "")
}

// collectDNS runs the dns-resolution source: real mode resolves the root
// zone nameserver hostnames against the configured resolver; fixture mode
// loads a labeled hostname fixture instead.
func collectDNS(spec entitlement.Entry, cfg *config.Config, stagingDir, fixturesDir string, ctx *collectionContext, stats *Stats) error {
	if fixturesDir != "" {
		raw, skipped, err := loadSource(spec, cfg, stagingDir, fixturesDir, "", stats.UserAgent)
		if err != nil {
			return err
		}
		if skipped {
			return nil
		}
		rowsRead, rowsKept, perr := parseDNSResolutionFixture(spec, raw, stagingDir)
		if perr != nil {
			return perr
		}
		if rowsKept == 0 {
			return fmt.Errorf("dns-resolution fixture parsed %d rows and kept 0 records — refusing (fail-closed: RC-4 aggregate guard)", rowsRead)
		}
		return writeProvenance(spec, raw, stagingDir, stats.UserAgent, rowsRead, rowsKept, true)
	}

	// real mode: resolve the collected nameserver hostnames. Queries run
	// through a bounded worker pool with an overall budget so a slow resolver
	// cannot stall a collection run indefinitely; unresolved hostnames are
	// honestly absent (never fabricated).
	const dnsWorkers = 12
	const dnsBudget = 180 * time.Second
	budget, cancel := context.WithTimeout(context.Background(), dnsBudget)
	defer cancel()

	type dnsAnswer struct {
		host    string
		answers []string
	}
	results := make(chan dnsAnswer, dnsWorkers)
	var wg sync.WaitGroup
	hosts := ctx.nsHostnames
	hostCh := make(chan string)
	// attempted-count lives in a local atomic: the 12 workers raced on the
	// shared Stats field (found by -race once a real-mode DNS test
	// exercised this pool); stats is written back single-threaded below.
	var attempted int64
	go func() {
		defer close(hostCh)
		for _, h := range hosts {
			hostCh <- h
		}
	}()
	for i := 0; i < dnsWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resolver := newResolver(cfg.DNSTimeout(), cfg.Settings.DNSResolver)
			for host := range hostCh {
				select {
				case <-budget.Done():
					return
				default:
				}
				atomic.AddInt64(&attempted, 1)
				answers, aerr := resolver.LookupHost(budget, host)
				if aerr != nil || len(answers) == 0 {
					continue
				}
				results <- dnsAnswer{host: host, answers: answers}
			}
		}()
	}
	go func() {
		wg.Wait()
		close(results)
	}()

	f, err := os.Create(filepath.Join(stagingDir, "obs-parts", spec.Name+".jsonl"))
	if err != nil {
		cancel()
		return err
	}
	w := bufio.NewWriter(f)
	rowsKept := 0
	answersByHost := map[string][]string{}
	for r := range results {
		answersByHost[r.host] = r.answers
		stats.DNSHostsResolved++
	}
	stats.DNSHostsRequested = int(atomic.LoadInt64(&attempted))
	// RC-4 aggregate guard (absolute): resolutions were attempted but not a
	// single one produced an answer — a dead or blackholing resolver, never
	// honest sparsity (per-record failures stay honest; this is the
	// aggregate sanity check the audit required).
	if len(answersByHost) == 0 && len(hosts) > 0 {
		return fmt.Errorf("dns-resolution: 0 of %d requested hostnames resolved — dead resolver? (RC-4 aggregate guard; fail-closed)", len(hosts))
	}
	for _, host := range hosts { // sorted emission: deterministic pack content
		answers := answersByHost[host]
		if len(answers) == 0 {
			continue
		}
		o := &record.Observation{
			Type:       record.TypeDomain,
			Value:      host,
			ObservedAt: sourceNow(),
			Attrs:      map[string]any{"dns_answer": strings.Join(answers, ",")},
		}
		o.Source.Kind = spec.Kind
		o.Source.Name = spec.Name
		o.Source.URL = spec.URL
		o.Source.FetchedAt = sourceNow()
		o.Source.Ref = "resolver answer for " + host
		o.Source.License = spec.License
		if err := emitRecord(o, w, &rowsKept); err != nil {
			_ = f.Close()
			return err
		}
	}
	if err := w.Flush(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	rawList := strings.Join(ctx.nsHostnames, "\n")
	return writeProvenance(spec, []byte(rawList), stagingDir, stats.UserAgent, stats.DNSHostsRequested, rowsKept, false)
}

// parseDNSResolutionFixture parses the labeled dns-resolution fixture: one
// "hostname answers" pair per line, answers being the comma-separated
// A/AAAA values the resolver would have returned. Fixture mode only — the
// real source is resolved live by collectDNS and never parsed from raw
// bytes. Records are relabeled honestly as fixture data (same contract as
// emitParsed).
func parseDNSResolutionFixture(spec entitlement.Entry, raw []byte, stagingDir string) (int, int, error) {
	f, err := os.Create(filepath.Join(stagingDir, "obs-parts", spec.Name+".jsonl"))
	if err != nil {
		return 0, 0, err
	}
	w := bufio.NewWriter(f)
	var rowsRead, rowsKept int
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		rowsRead++
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		host := strings.TrimSuffix(strings.ToLower(fields[0]), ".")
		o := &record.Observation{
			Type:       record.TypeDomain,
			Value:      host,
			ObservedAt: fixtureFetchedAt,
			Attrs:      map[string]any{"dns_answer": fields[1], "role": "resolver_answer"},
		}
		o.Source.Kind = record.KindFixture
		o.Source.Name = spec.Name
		o.Source.URL = "fixture://" + spec.Name
		o.Source.FetchedAt = fixtureFetchedAt
		o.Source.Ref = "resolver answer for " + host
		o.Source.License = fixtureLicense
		norm, nerr := record.Normalize(o.Type, o.Value)
		if nerr != nil {
			_ = f.Close()
			return rowsRead, rowsKept, fmt.Errorf("row %d: %v", rowsRead, nerr)
		}
		o.Value = norm
		o.AssetID = record.AssetID(o.Type, record.Identity(o.Type, o.Value, o.Attrs))
		if verr := record.ValidateObservation(o); verr != nil {
			_ = f.Close()
			return rowsRead, rowsKept, fmt.Errorf("row %d: %v", rowsRead, verr)
		}
		b, merr := json.Marshal(o)
		if merr != nil {
			_ = f.Close()
			return rowsRead, rowsKept, merr
		}
		if _, werr := w.Write(append(b, '\n')); werr != nil {
			_ = f.Close()
			return rowsRead, rowsKept, werr
		}
		rowsKept++
	}
	if serr := sc.Err(); serr != nil {
		_ = f.Close()
		return rowsRead, rowsKept, serr
	}
	if ferr := w.Flush(); ferr != nil {
		_ = f.Close()
		return rowsRead, rowsKept, ferr
	}
	return rowsRead, rowsKept, f.Close()
}

// emitRecord validates + canonical-marshals one record into the part writer.
func emitRecord(o *record.Observation, w *bufio.Writer, kept *int) error {
	norm, err := record.Normalize(o.Type, o.Value)
	if err != nil {
		return err
	}
	o.Value = norm
	o.AssetID = record.AssetID(o.Type, record.Identity(o.Type, o.Value, o.Attrs))
	if err := record.ValidateObservation(o); err != nil {
		return err
	}
	b, err := json.Marshal(o)
	if err != nil {
		return err
	}
	if _, err := w.Write(append(b, '\n')); err != nil {
		return err
	}
	*kept++
	return nil
}

// newResolver builds a UDP resolver against the configured server.
func newResolver(timeout time.Duration, server string) *net.Resolver {
	if server == "" {
		return net.DefaultResolver
	}
	dialer := &net.Dialer{Timeout: timeout}
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "udp", server)
		},
	}
}

// enrichWithCountry rewrites the collected ip observations in the part
// files with the DB-IP country enrichment (geo block).
func enrichWithCountry(stagingDir string, idx *countryIndex, stats *Stats) error {
	partsDir := filepath.Join(stagingDir, "obs-parts")
	entries, err := os.ReadDir(partsDir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if err := enrichPart(filepath.Join(partsDir, e.Name()), idx, stats); err != nil {
			return err
		}
	}
	return nil
}

// enrichPart streams one part file, rewriting ip observations with the
// country enrichment (geo block) via a temp-file swap — never holding the
// whole file in memory.
func enrichPart(path string, idx *countryIndex, stats *Stats) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	tmp := path + ".enriched"
	outF, err := os.Create(tmp)
	if err != nil {
		_ = f.Close()
		return err
	}
	w := bufio.NewWriter(outF)
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<22)
	changed := false
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var o record.Observation
		if err := json.Unmarshal([]byte(line), &o); err != nil {
			_ = f.Close()
			_ = outF.Close()
			return fmt.Errorf("%s: %v", filepath.Base(path), err)
		}
		if o.Type == record.TypeIP && o.Geo == nil {
			if a, ok := parseV4(o.Value); ok {
				if cc := idx.lookup(a); cc != "" {
					o.Geo = &record.Geo{Country: cc}
					stats.EnrichedWithCountry++
					changed = true
				}
			}
		}
		nb, err := json.Marshal(&o)
		if err != nil {
			_ = f.Close()
			_ = outF.Close()
			return err
		}
		if _, err := w.Write(nb); err != nil {
			_ = f.Close()
			_ = outF.Close()
			return err
		}
		if err := w.WriteByte('\n'); err != nil {
			_ = f.Close()
			_ = outF.Close()
			return err
		}
	}
	sErr := sc.Err()
	fErr := f.Close()
	wErr := w.Flush()
	cErr := outF.Close()
	if sErr != nil {
		return sErr
	}
	if fErr != nil {
		return fErr
	}
	if wErr != nil {
		return wErr
	}
	if cErr != nil {
		return cErr
	}
	if !changed {
		_ = os.Remove(tmp)
		return nil
	}
	return os.Rename(tmp, path)
}
