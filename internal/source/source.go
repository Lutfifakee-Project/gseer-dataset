// Package source holds the shared identity, timestamp and schema constants
// of the gseer-dataset producer: the tool/producer blocks stamped into
// staging.json, snapshot.json and every provenance document, the honest
// user agent, and the schema IDs of the runtime artifacts.
//
// Reconstruction note (2026-12-16): this file was rebuilt after a workspace
// recycle lost the previous copy. The exported surface is pinned by the
// surviving compiler references (collector, manifest, pack, cmd) and the
// documented JSON shapes in the release evidence; behavior is verified by
// the battery and the acceptance pipeline.
package source

import (
	"fmt"
	"os"
	"runtime/debug"
	"strings"
	"time"
)

// Schema IDs of the runtime artifacts (staging, provenance, pack manifests).
const (
	StagingSchema    = "gseer.dataset-staging/v2"
	ProvenanceSchema = "gseer.dataset-provenance/asset/v2"
	// ManifestSchema history: v1 = counts+files, v2 = per-record source
	// classes, v3 = per-source entitlement block (current).
	ManifestSchemaV1 = "gseer.dataset-manifest/v1"
	ManifestSchemaV2 = "gseer.dataset-manifest/v2"
	ManifestSchemaV3 = "gseer.dataset-manifest/v3"
)

// BuildInfo is the supplementary build identity captured from
// debug.ReadBuildInfo(). vcs.revision / vcs.modified surface as dedicated
// fields; the rest of the interesting settings are recorded verbatim.
type BuildInfo struct {
	GoVersion     string            `json:"go_version"`
	VCSRevision   string            `json:"vcs_revision"`
	VCSModified   bool              `json:"vcs_modified"`
	BuildSettings map[string]string `json:"build_settings,omitempty"`
}

// CaptureBuildInfo reads the Go build info of the running binary. A binary
// built without VCS stamping honestly records empty/unknown values — never
// guesses.
func CaptureBuildInfo() BuildInfo {
	info := BuildInfo{BuildSettings: map[string]string{}}
	if bi, ok := debug.ReadBuildInfo(); ok {
		info.GoVersion = bi.GoVersion
		for _, s := range bi.Settings {
			switch s.Key {
			case "-buildmode", "-compiler", "-trimpath", "CGO_ENABLED",
				"GOAMD64", "GOARCH", "GOOS", "vcs", "vcs.revision",
				"vcs.time", "vcs.modified", "DefaultGODEBUG":
				info.BuildSettings[s.Key] = s.Value
			}
			if s.Key == "vcs.revision" {
				info.VCSRevision = s.Value
			}
			if s.Key == "vcs.modified" {
				info.VCSModified = s.Value == "true"
			}
		}
	}
	return info
}

// Producer is the recorded producing identity of every runtime artifact.
type Producer struct {
	Commit    string    `json:"commit"`
	BuildInfo BuildInfo `json:"build_info"`
}

// Tool is the recorded tool identity (name/version/commit) inside
// snapshot.json, staging.json and the pack manifest.
type Tool struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Commit  string `json:"commit"`
}

// NowRFC3339 returns the current time as a second-resolution UTC RFC3339
// timestamp (all dataset timestamps are second-resolution UTC).
func NowRFC3339() string {
	return time.Now().UTC().Truncate(time.Second).Format(time.RFC3339)
}

// NowRFC3339Compact returns the current time as a compact UTC timestamp
// (snapshot IDs: snap-20261215T210737Z-<hex>).
func NowRFC3339Compact() string {
	return time.Now().UTC().Truncate(time.Second).Format("20060102T150405Z")
}

// UserAgent returns the honest collection user agent. GSEER_DATASET_USER_AGENT
// overrides it for restricted-environment fetch bridges (the operator MUST
// then use the same UA out-of-band so provenance stays true).
func UserAgent(version string) string {
	if ua := strings.TrimSpace(os.Getenv("GSEER_DATASET_USER_AGENT")); ua != "" {
		return ua
	}
	return fmt.Sprintf("gseer-dataset/%s (+https://github.com/Lutfifakee-Project/gseer-dataset)", version)
}
