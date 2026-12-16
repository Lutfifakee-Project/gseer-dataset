package record

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
)

// JSONL decoding primitives shared by the collector and the snapshot
// builder (P2-4 streaming pipeline). Decoding matches the writer settings
// (json.Encoder with SetEscapeHTML(false)); UseNumber preserves numeric
// attr values byte-exactly across a read→write round-trip.

// Decoder is a streaming JSONL reader over one file.
type Decoder struct {
	f    *os.File
	dec  *json.Decoder
	n    int
	path string
}

// NewDecoder opens path for streaming reads.
func NewDecoder(path string) (*Decoder, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	d := &Decoder{f: f, path: path}
	d.dec = json.NewDecoder(bufio.NewReader(f))
	d.dec.UseNumber()
	return d, nil
}

// Next returns the next observation, or (nil, nil) at clean EOF.
func (d *Decoder) Next() (*Observation, error) {
	var o Observation
	if err := d.dec.Decode(&o); err != nil {
		if err == io.EOF {
			return nil, nil
		}
		return nil, fmt.Errorf("%s: record %d: %v", d.path, d.n+1, err)
	}
	d.n++
	if err := ValidateObservation(&o); err != nil {
		return nil, fmt.Errorf("%s: record %d: %v", d.path, d.n, err)
	}
	return &o, nil
}

// Count returns the number of records decoded so far.
func (d *Decoder) Count() int { return d.n }

// Close releases the file handle.
func (d *Decoder) Close() error { return d.f.Close() }

// Iterate streams every observation in path through fn in file order,
// validating each record. fn may return an error to abort.
func Iterate(path string, fn func(o *Observation) error) error {
	d, err := NewDecoder(path)
	if err != nil {
		return err
	}
	defer d.Close()
	for {
		o, err := d.Next()
		if err != nil {
			return err
		}
		if o == nil {
			return nil
		}
		if err := fn(o); err != nil {
			return err
		}
	}
}
