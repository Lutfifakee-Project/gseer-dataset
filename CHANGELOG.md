# Changelog — gseer-dataset

## v1.2.2 — the living dataset (GitHub Actions heartbeat) (2026-12-16)

### Added
- `dataset-update.yml` scheduled workflow: rebuilds the full dataset every
  6 hours from the real public sources and publishes a timestamped GitHub
  release with `pack.tar.gz` (full, majestic-million uncapped → up to 1M
  domains) and `pack-lite.tar.gz` (top-100k). Publish is gated on the
  producer's own `verified=true`; the 30 newest dataset releases are kept.
- `config/sources-ci-lite.toml`: the CI lite build (max_rows=100000 on
  majestic-million).
- Marker commit `last-run.json` per successful run — keeps scheduled runs
  alive past GitHub's 60-day inactivity rule (and gives a visible run log
  in git history).
- README: living-dataset contract + user quickstart
  (install → `gseer setup --pack <latest URL>` → `gseer search` / `gseer update`).

## v1.2.1 — majestic-million global domain coverage (2026-12-16)

### Added
- `majestic-million` source (entitlement: registry / P-R / redistribution
  allowed): the Majestic Million top-domain list as a free public CSV
  download (live-verified 200 OK, no key/account) — up to 1,000,000
  canonical domain observations per run with rank attrs
  (global_rank / tld_rank / ref_subnets / ref_ips / tld). Attribution
  carried on every record and provenance.
- Per-source `max_rows` operator cap (`[sources.<name>] max_rows = N`):
  rank-ordered sources yield the deterministic top-N prefix; the applied
  cap is recorded in the source's provenance notes (honest subset builds).
- Live scale verification: 100,000 real domains collected → packed →
  indexed → searched (`source=majestic-million` → 100,000 results in ~0.13 s).

## Unreleased — P2 search-intelligence (2026-12-16)

### Added
- `web-fingerprint` probe source (entitlement: probe / class A /
  internal-only): one rate-limited GET per target in the owner-curated
  authorized list (`config/fingerprint-targets.toml`, authorization basis
  per target), honest user agent, 30 s per-request cap, raw response
  retained as evidence, probe summary in provenance notes.
- WordPress rule engine (`internal/fingerprint`): conservative confirmed /
  probable / no-signal classification over generator meta, XML-RPC
  pingback, api.w.org REST link header and wp-content/wp-includes asset
  paths; probable-only signals stay in diagnostics and never enter search
  coverage. FP/FN regression corpus included.
- `config.LoadFingerprintTargets` (fail-closed: host + http(s) URL +
  authorization basis mandatory) and the `[fingerprint]` settings block.

### Fixed
- RC-4 aggregate guards: a fetched source that parses to zero records is
  refused (`emitParsed`, now regression-pinned); `dns-resolution` with
  zero answers out of N requested fails the run; a resolver resolving
  <10% of a meaningful batch (≥50 hosts) fails the run (`dnsRatioGuard`).
  The dead-resolver scenario (Phase 1 audit) now exits non-zero with
  `staging.json.errors` filled and publishes nothing.
- Data race on the DNS worker pool counters (`stats.DNSHostsRequested`
  incremented from 12 goroutines) — replaced by a local atomic counter
  (found by -race once a real-mode DNS test exercised the pool).
- Post-R3 stderr `MARK:` debug instrumentation removed.

### Infrastructure
- The lost `internal/snapshot` + `internal/pack` packages were restored
  from the audit reference and adapted to the R3-era entitlement API
  (compiler- and test-driven); the v1.0.0 golden-pack parity test is
  green again; pack tests ported to the R3 vocabulary (`scan-http`).

## v1.1.0 — 2026-12-10

Release of the v2-phase1 line: dataset schema v2 (source classes), the OC-1
machine-enforced entitlement boundary, four RIR delegated-statistics
sources, and the fully streaming collection/apply/pack pipeline.

### Added
- Dataset schema v2: source classes, manifest `by_class` + producer
  provenance, staging/snapshot v2, gates R-1..R-3 (c4a992e).
- Entitlement registry (OC-1, 17 entries) and the pack v3 boundary: the
  pack builder refuses undeclared sources and excludes internal-only
  sources from public packs; `pack --internal` produces the owner's
  full-distribution pack (2eb2f26, 049e5b6).
- Network source parsers: RIR delegated-extended statistics (RIPE NCC,
  ARIN, APNIC, LACNIC), iptoasn TSV, RIPE RIS route-origin dump
  (2eb2f26, 96e917c, 5ccfeeb).
- Delegated ranges split into their minimal CIDR set (42cd0a6).
- Fully streaming pipeline: collect part files, k-way merge, merge-join
  apply, asset group-by, streaming pack builder with streaming hash
  (41d0814, 8ab3c2d) — 2.89M observations without OOM (apply peak 141 MB).
- Producing commit recorded in every artifact (ISS-024, 29f4283).
- Fail-closed collection: never publish from errored staging (aad7d78).

### Security
- HTTPS-only redirect guard on source fetches (S2-2, 73a6590).
- Gzip decompression cap on feeds (S2-3, 73a6590).
- Canonical PSL origin mandate (OI-6, 73a6590).
- Fail-closed tar extraction under size caps (S2-16, 0768d53).

### Compatibility
- Manifest schema v3 emitted by the pack builder; core v0.4.0 is the
  matching consumer. v1 pack parity is regression-tested (A-2).

### Hardening (pre-release remediation, 2026-12-14)
- Release workflow: single token name (`GITHUB_TOKEN`) across guard and
  release creation, explicit empty-token stop before any request, actions
  SHA-pinned (checkout v4.2.2, setup-go v5.5.0). Guard semantics unchanged
  and re-proven by an 18-scenario harness (single verified 404 only).
- Pack publication is atomic: built into a temp sibling directory,
  pre-publication verified, then swapped — a failed build leaves the
  previous pack byte-identical; snapshots use the same hardened swap.
- Pack verification refuses unlisted files (stale leftovers/foreign
  payloads) and oversized files (2 GiB per-file cap, refused before read).
- CLI contract: `--help` added (exit 0, stdout); `-v` now reports the
  manifest schema this build emits (v3); exit codes documented (0/1/2);
  tool version vs dataset version distinction documented in help/README.
- Removed dead `BuildFromSnapshot` (legacy v2 manifest writer).
