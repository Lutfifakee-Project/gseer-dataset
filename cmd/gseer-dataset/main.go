// gseer-dataset is the producer CLI of the GSEER dataset: collect, apply,
// pack, build, validate and stats — fail-closed end to end, with atomic
// artifact replacement (a failed run never damages the previous outputs).
//
// The tool version and commit are build-stamped via ldflags
// (make build); an unstamped build honestly reports commit "unknown" and
// is refused for production collection unless --allow-unstamped is passed.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gseer.dev/gseer-dataset/internal/collector"
	"gseer.dev/gseer-dataset/internal/config"
	"gseer.dev/gseer-dataset/internal/manifest"
	"gseer.dev/gseer-dataset/internal/pack"
	"gseer.dev/gseer-dataset/internal/snapshot"
	"gseer.dev/gseer-dataset/internal/source"
)

// Build identity (ldflags: -X main.version=... -X main.commit=...).
var (
	version = "1.1.0"
	commit  = "unknown"
)

// maxValidateRecords is the validate-command record ceiling.
const maxValidateRecords int64 = 10_000_000

var err error

func main() {
	argv := os.Args[1:]
	if len(argv) == 0 {
		usage(os.Stderr)
		os.Exit(2)
	}
	switch argv[0] {
	case "-v", "--version", "version":
		fmt.Printf("gseer-dataset %s (commit %s, staging schema %s, manifest schema %s)\n",
			version, commit, source.StagingSchema, source.ManifestSchemaV3)
		os.Exit(0)
	case "-h", "--help", "help":
		usage(os.Stdout)
		os.Exit(0)
	case "collect":
		err = runCollect(argv[1:])
	case "apply":
		err = runApply(argv[1:])
	case "pack":
		err = runPack(argv[1:])
	case "build":
		err = runBuild(argv[1:])
	case "validate":
		err = runValidate(argv[1:])
	case "stats":
		err = runStats(argv[1:])
	default:
		fmt.Fprintf(os.Stderr, "gseer-dataset: unknown command %q\n", argv[0])
		usage(os.Stderr)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "gseer-dataset:", err)
		os.Exit(1)
	}
}

func usage(w *os.File) {
	fmt.Fprint(w, `gseer-dataset — the GSEER dataset producer

Usage:
  gseer-dataset -v | --version | version        show tool version + commit + manifest schema
  gseer-dataset -h | --help | help              show help (stdout, exit 0)
  gseer-dataset collect --config F --out DIR [--fixtures DIR] [--raw-cache DIR] [--allow-unstamped]
                                                fetch + parse sources → staging
  gseer-dataset apply   --prev DIR --staging DIR --out DIR [--dataset-version V]
                                                merge staging onto a snapshot
  gseer-dataset pack    --snapshot DIR --out DIR [--dataset-version V] [--archive FILE]
                                                [--internal]
                                                build distributable pack
  gseer-dataset build   --config F --work DIR --out DIR [--prev DIR] [--dataset-version V]
                                                [--archive FILE] [--internal] [--fixtures DIR]
                                                [--raw-cache DIR] [--allow-unstamped]
                                                collect + apply + pack, one run
  gseer-dataset validate --pack DIR             full pack verification
  gseer-dataset stats   --pack DIR              pack statistics

Exit codes: 0 success, 1 operational or validation failure, 2 invalid
invocation.

Fail-closed contract: collect refuses on any source error (staging and
diagnostics stay on disk); apply refuses staging runs that recorded errors
(or cannot prove an error-free run); packs are self-verified with the
consumer-identical verifier before they are published; outputs replace
previous artifacts atomically.
`)
}

func printJSON(v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(b))
	return nil
}

// stampTool propagates the build identity into every runtime artifact
// (ISS-024): staging.json, snapshot.json and the pack manifest tool.commit.
func stampTool() {
	collector.Tool = source.Tool{Name: "gseer-dataset", Version: version, Commit: commit}
	collector.Producer = source.Producer{Commit: commit, BuildInfo: source.CaptureBuildInfo()}
}

// guardUnstamped refuses production collection from an unstamped build:
// a pack whose provenance cannot name the producing commit breaks the
// chain of custody. --allow-unstamped is the explicit operator override.
func guardUnstamped(allow bool) error {
	if !allow && commit == "unknown" {
		return fmt.Errorf("collection from an unstamped build is refused (commit unknown); build with commit stamping or pass --allow-unstamped explicitly")
	}
	return nil
}

func runCollect(argv []string) error {
	fs := flag.NewFlagSet("collect", flag.ExitOnError)
	cfgPath := fs.String("config", "config/sources.toml", "sources.toml path")
	out := fs.String("out", "staging", "staging output dir")
	fixtures := fs.String("fixtures", "", "use labeled local fixtures instead of network (tests only)")
	rawCache := fs.String("raw-cache", "", "use real fetched bytes from DIR/<source> (restricted-environment fetch bridge; provenance stays real)")
	allowUnstamped := fs.Bool("allow-unstamped", false, "explicitly allow collection from an unstamped build (records commit=unknown honestly)")
	_ = fs.Parse(argv)
	if err := guardUnstamped(*allowUnstamped); err != nil {
		return err
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	stampTool()
	var stats *collector.Stats
	if *rawCache != "" {
		stats, err = collector.RunWithRawCache(version, cfg, *out, *fixtures, *rawCache)
	} else {
		stats, err = collector.Run(version, cfg, *out, *fixtures)
	}
	if err != nil {
		return err
	}
	return printJSON(map[string]any{
		"staging":       *out,
		"observations":  stats.Observations,
		"by_source":     stats.BySource,
		"duplicates":    stats.DuplicatesWithinRun,
		"dns_requested": stats.DNSHostsRequested,
		"dns_resolved":  stats.DNSHostsResolved,
		"errors":        stats.Errors,
	})
}

func runApply(argv []string) error {
	fs := flag.NewFlagSet("apply", flag.ExitOnError)
	prev := fs.String("prev", "", "previous snapshot dir (empty = fresh)")
	staging := fs.String("staging", "staging", "staging dir from collect")
	out := fs.String("out", "snapshot", "new snapshot dir")
	// Deliberate default (see usage()): the dataset CONTENT version is never
	// bumped automatically — an operator must declare it explicitly.
	version := fs.String("dataset-version", "1.0.0", "dataset version stamped into the snapshot (defaults to 1.0.0; set explicitly when the content version changes)")
	_ = fs.Parse(argv)
	info, err := snapshot.Apply(*prev, *staging, *out, *version)
	if err != nil {
		return err
	}
	return printJSON(map[string]any{
		"snapshot":         *out,
		"snapshot_id":      info.SnapshotID,
		"previous":         info.PreviousSnapshotID,
		"dataset_version":  info.DatasetVersion,
		"observations":     info.Observations,
		"new_observations": info.NewObservations,
		"assets":           info.Assets,
		"active":           info.ActiveAssets,
		"inactive":         info.InactiveAssets,
	})
}

func runPack(argv []string) error {
	fs := flag.NewFlagSet("pack", flag.ExitOnError)
	snap := fs.String("snapshot", "snapshot", "snapshot dir")
	out := fs.String("out", "pack", "pack output dir")
	archive := fs.String("archive", "", "also write .tar.gz to this path")
	version := fs.String("dataset-version", "1.0.0", "dataset version stamped into the pack manifest (defaults to 1.0.0; set explicitly when the content version changes)")
	internal := fs.Bool("internal", false, "build the owner's own full-distribution pack (includes internal-only records; NEVER publish)")
	_ = fs.Parse(argv)
	p, err := pack.PackDir(*snap, *out, *version, *internal)
	if err != nil {
		return err
	}
	if *archive != "" {
		if err := pack.TarGz(p, *archive); err != nil {
			return fmt.Errorf("archive: %v", err)
		}
	}
	return printJSON(map[string]any{
		"pack":     p,
		"archive":  *archive,
		"internal": *internal,
		"verified": true,
	})
}

func runBuild(argv []string) error {
	fs := flag.NewFlagSet("build", flag.ExitOnError)
	cfgPath := fs.String("config", "config/sources.toml", "sources.toml path")
	work := fs.String("work", "work", "work dir (staging + snapshot live here)")
	prev := fs.String("prev", "", "previous snapshot dir (empty = fresh)")
	out := fs.String("out", "pack", "pack output dir")
	archive := fs.String("archive", "", "also write .tar.gz to this path")
	datasetVersion := fs.String("dataset-version", "1.0.0", "dataset version stamped into the pack manifest (defaults to 1.0.0; set explicitly when the content version changes)")
	fixtures := fs.String("fixtures", "", "use labeled local fixtures instead of network (tests only)")
	internal := fs.Bool("internal", false, "build the owner's own full-distribution pack (includes internal-only records; NEVER publish)")
	allowUnstamped := fs.Bool("allow-unstamped", false, "explicitly allow collection from an unstamped build (records commit=unknown honestly)")
	rawCache := fs.String("raw-cache", "", "use real fetched bytes from DIR/<source> (restricted-environment fetch bridge; provenance stays real)")
	_ = fs.Parse(argv)
	if err := guardUnstamped(*allowUnstamped); err != nil {
		return err
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	stagingDir := filepath.Join(*work, "staging")
	snapDir := filepath.Join(*work, "snapshot")
	_ = os.RemoveAll(stagingDir)
	_ = os.RemoveAll(snapDir)

	stampTool()
	var stats *collector.Stats
	if *rawCache != "" {
		stats, err = collector.RunWithRawCache(version, cfg, stagingDir, *fixtures, *rawCache)
	} else {
		stats, err = collector.Run(version, cfg, stagingDir, *fixtures)
	}
	if err != nil {
		// fail-closed: the staging diagnostics stay on disk; nothing is
		// applied or packed, and the previous outputs are untouched
		return fmt.Errorf("collection failed: %v (staging diagnostics: %s)", err, stagingDir)
	}
	info, err := snapshot.Apply(*prev, stagingDir, snapDir, *datasetVersion)
	if err != nil {
		return err
	}
	p, err := pack.PackDir(snapDir, *out, *datasetVersion, *internal)
	if err != nil {
		return err
	}
	if *archive != "" {
		if err := pack.TarGz(p, *archive); err != nil {
			return fmt.Errorf("archive: %v", err)
		}
	}
	return printJSON(map[string]any{
		"pack":             p,
		"archive":          *archive,
		"internal":         *internal,
		"verified":         true,
		"snapshot_id":      info.SnapshotID,
		"previous":         info.PreviousSnapshotID,
		"dataset_version":  info.DatasetVersion,
		"observations":     stats.Observations,
		"new_observations": info.NewObservations,
		"assets":           info.Assets,
		"active":           info.ActiveAssets,
		"inactive":         info.InactiveAssets,
	})
}

func runValidate(argv []string) error {
	fs := flag.NewFlagSet("validate", flag.ExitOnError)
	packPath := fs.String("pack", "pack", "pack dir or .tar.gz archive")
	_ = fs.Parse(argv)
	fi, err := os.Stat(*packPath)
	if err == nil && !fi.IsDir() {
		if !strings.HasSuffix(strings.ToLower(*packPath), ".tar.gz") &&
			!strings.HasSuffix(strings.ToLower(*packPath), ".tgz") {
			return fmt.Errorf("unsupported pack source %q (directory or .tar.gz expected)", *packPath)
		}
		tmp, err := os.MkdirTemp("", "gseer-dataset-pack-")
		if err != nil {
			return err
		}
		defer func() { _ = os.RemoveAll(tmp) }()
		if err := pack.ExtractArchive(*packPath, tmp); err != nil {
			return err
		}
		res, err := manifest.VerifyDir(tmp, maxValidateRecords)
		if err != nil {
			return err
		}
		return printJSON(res)
	}
	res, err := manifest.VerifyDir(*packPath, maxValidateRecords)
	if err != nil {
		return err
	}
	return printJSON(res)
}

func runStats(argv []string) error {
	fs := flag.NewFlagSet("stats", flag.ExitOnError)
	packPath := fs.String("pack", "pack", "pack dir")
	_ = fs.Parse(argv)
	m, err := manifest.LoadManifest(*packPath)
	if err != nil {
		return err
	}
	return printJSON(map[string]any{
		"pack":            *packPath,
		"schema":          m.Schema,
		"dataset_version": m.DatasetVersion,
		"snapshot_id":     m.SnapshotID,
		"counts":          m.Counts,
		"freshness":       m.Freshness,
		"distribution":    m.Distribution,
		"sources":         len(m.Sources),
	})
}
