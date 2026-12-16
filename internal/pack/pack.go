// Package pack builds and extracts the distributable dataset pack
// (manifest.json + observations.jsonl + assets.jsonl + provenance/ +
// SHA256SUMS). Archives are canonical (zero modtimes, relative regular-file
// entries only) and extraction is fail-closed against unsafe entries —
// the same contract the core consumer enforces (a pack that carries "./",
// absolute paths or ".." is refused on both sides).
//
// Reconstruction note (2026-12-16): the previous copy was lost in a
// workspace recycle; rebuilt against the surviving manifest contract, the
// core packloader consumer contract and the release evidence.
package pack

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// maxEntryBytes caps any single archive entry read at extraction time
// (2 GiB — the pack file ceiling).
const maxEntryBytes int64 = 2 << 30

func parseManifestBytes(b []byte, target any) error { return json.Unmarshal(b, target) }

// TarGz writes the canonical .tar.gz of packDir to outPath: relative
// regular-file entries only, zero modtimes, deterministic order and gzip
// header — the same staging content produces byte-identical archives. The
// archive is written to a temp file and renamed only when fully written,
// synced and closed (atomic publication).
func TarGz(packDir, outPath string) error {
	manifest, err := os.ReadFile(filepath.Join(packDir, "manifest.json"))
	if err != nil {
		return fmt.Errorf("archive: %v", err)
	}
	m, err := loadManifestForTar(manifest)
	if err != nil {
		return fmt.Errorf("archive: %v", err)
	}
	names := tarFileOrder(packDir, m)

	tmp := outPath + ".tmp-" + fmt.Sprint(os.Getpid())
	_ = os.RemoveAll(tmp)
	f, err := os.Create(tmp)
	if err != nil {
		return fmt.Errorf("archive: %v", err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	writeErr := func() error {
		for _, name := range names {
			p := filepath.Join(packDir, filepath.FromSlash(name))
			info, serr := os.Lstat(p)
			if serr != nil {
				return serr
			}
			if !info.Mode().IsRegular() {
				return fmt.Errorf("archive: %s is not a regular file", name)
			}
			hdr, err := tar.FileInfoHeader(info, "")
			if err != nil {
				return err
			}
			hdr.Name = name
			hdr.Mode = 0o600
			hdr.ModTime = zeroTime()
			hdr.AccessTime = zeroTime()
			hdr.ChangeTime = zeroTime()
			if err := tw.WriteHeader(hdr); err != nil {
				return err
			}
			src, oerr := os.Open(p)
			if oerr != nil {
				return oerr
			}
			_, cerr := io.Copy(tw, src)
			_ = src.Close()
			if cerr != nil {
				return cerr
			}
		}
		if err := tw.Close(); err != nil {
			return err
		}
		if err := gz.Close(); err != nil {
			return err
		}
		if err := f.Sync(); err != nil {
			return err
		}
		return f.Close()
	}()
	if writeErr != nil {
		_ = f.Close()
		_ = os.RemoveAll(tmp)
		return writeErr
	}
	if err := os.Rename(tmp, outPath); err != nil {
		_ = os.RemoveAll(tmp)
		return fmt.Errorf("archive: %v", err)
	}
	return nil
}

// tarFileOrder returns the canonical archive order: manifest.json,
// SHA256SUMS, then the manifest-listed files sorted (provenance docs
// included).
func tarFileOrder(packDir string, m *manifestForTar) []string {
	names := []string{"manifest.json", "SHA256SUMS"}
	for name := range m.Files {
		names = append(names, name)
	}
	sort.Strings(names[2:])
	return names
}

// loadManifestForTar is a minimal manifest read for the archive writer
// (the full verification happens in build/validate).
type manifestForTar struct {
	Files map[string]struct {
		SHA256  string `json:"sha256"`
		Size    int64  `json:"size"`
		Records int64  `json:"records,omitempty"`
	} `json:"files"`
}

func loadManifestForTar(b []byte) (*manifestForTar, error) {
	var m manifestForTar
	if err := parseManifestBytes(b, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

// ExtractTarGz extracts a dataset pack archive into dst — fail-closed:
// only relative regular-file entries inside dst are accepted; absolute
// paths, ".." traversal, "./"-prefixed names, links and devices are
// refused, and per-entry size caps prevent decompression bombs.
func ExtractTarGz(archivePath, dst string) error {
	f, err := os.Open(archivePath)
	if err != nil {
		return fmt.Errorf("extract: %v", err)
	}
	defer func() { _ = f.Close() }()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("extract: %v", err)
	}
	defer func() { _ = gz.Close() }()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("extract: %v", err)
		}
		name := hdr.Name
		if hdr.Typeflag != tar.TypeReg {
			return fmt.Errorf("unsafe archive entry %q (only regular files are accepted)", name)
		}
		if strings.HasPrefix(name, "/") || strings.HasPrefix(name, "./") ||
			strings.Contains(name, "../") || name == ".." ||
			filepath.Clean(name) != name || strings.Contains(name, "\\") {
			return fmt.Errorf("unsafe archive entry %q", name)
		}
		if hdr.Size > maxEntryBytes {
			return fmt.Errorf("archive entry %q is %d bytes, exceeding the %d byte extraction cap", name, hdr.Size, maxEntryBytes)
		}
		dstPath := filepath.Join(dst, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(dstPath), 0o750); err != nil {
			return err
		}
		if err := extractEntry(tr, dstPath, hdr.Size); err != nil {
			return err
		}
	}
	return nil
}

// extractEntry copies exactly size bytes from r into out.
func extractEntry(r io.Reader, out string, size int64) error {
	f, err := os.OpenFile(out, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.CopyN(f, r, size); err != nil {
		_ = f.Close()
		_ = os.Remove(out)
		return fmt.Errorf("extract %s: %v", filepath.Base(out), err)
	}
	if err := f.Close(); err != nil {
		return err
	}
	return nil
}

// copyFile copies one file (used by the pack builder for provenance docs).
func copyFile(src, dst string) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, b, 0o600)
}

// copyDir copies a directory tree.
func copyDir(src, dst string) error {
	entries, err := os.ReadDir(src)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if err := os.MkdirAll(dst, 0o750); err != nil {
		return err
	}
	for _, e := range entries {
		sp := filepath.Join(src, e.Name())
		dp := filepath.Join(dst, e.Name())
		if e.IsDir() {
			if err := copyDir(sp, dp); err != nil {
				return err
			}
			continue
		}
		if err := copyFile(sp, dp); err != nil {
			return err
		}
	}
	return nil
}

// zeroTime is the deterministic tar timestamp (no wall-clock leakage into
// archives — repacking the same content is byte-identical).
func zeroTime() time.Time { return time.Time{} }

// ExtractArchive extracts a .tar.gz/.tgz dataset pack archive into dst —
// the canonical archive entry used by the CLI (directories are verified
// in place and never reach this path).
func ExtractArchive(archivePath, dst string) error {
	return ExtractTarGz(archivePath, dst)
}
