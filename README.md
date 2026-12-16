# GSEER Dataset

GSEER Dataset is a real, reproducible asset-intelligence dataset product. It
collects observations of Internet infrastructure assets (IP addresses, CIDR
blocks, domain names, and protocol services) from legitimate public sources,
preserves full observation history, and packages the result as a verified
dataset pack that the [gseer](../gseer) core product searches.

- **Product:** GSEER Dataset
- **Version:** 1.2.2
- **Schema:** `gseer.dataset/asset/v1` (records), `gseer.dataset-manifest/v3` (pack manifest emitted by this build; the verifier still accepts v1/v2 packs — backward compatibility)
- **License:** MIT (code) — data licenses per source, see [NOTICE.md](NOTICE.md)

## Living dataset — the GitHub Actions heartbeat (v1.2.2)

This repo is not a static product: `.github/workflows/dataset-update.yml`
rebuilds the FULL dataset from the real public sources every 6 hours
(schedule + manual trigger) and publishes it as a timestamped GitHub
release (`dataset-YYYYMMDDTHHMMSS`) with two assets:

- `pack.tar.gz` — FULL dataset (majestic-million uncapped: up to
  1,000,000 real domains, plus the other enabled sources)
- `pack-lite.tar.gz` — LITE dataset (majestic-million top-100k)

A run publishes only if the producer itself verified the pack
(`verified=true`); provenance records the operator row cap whenever one
applied. The 30 newest dataset releases are kept, older ones pruned.
Honest limits: this is near-real-time (hours), not real-time streaming —
GitHub scheduled runs start on best effort; the marker commit
(`last-run.json`) keeps the schedule alive past GitHub's 60-day
inactivity rule.

## Quickstart (users: install → setup → siap digunakan)

```bash
# 1) install the gseer core binary (from the gseer repo's Releases)
# 2) point setup at the living dataset (the URL always resolves to the newest):
gseer setup --pack https://github.com/Lutfifakee-Project/gseer-dataset/releases/latest/download/pack.tar.gz
# 3) use it — and stay fresh anytime:
gseer search 'tld=id'
gseer update
```

## Data sources (all real, all attributed)

| Source | Kind | Content |
|---|---|---|
| IANA IPv4 address space registry | registry | 256 `/8` allocation blocks |
| IANA IPv4/IPv6 special-purpose registries | registry | reserved address blocks |
| IANA service name & port number registry | registry | service ↔ protocol ↔ port assignments |
| IANA root zone (InterNIC mirror) | zonefile | TLD delegations and nameserver hostnames |
| Public Suffix List | registry | public-suffix domain entries |
| DNS resolution (collector queries) | dns | live A/AAAA observations of root-zone nameserver hostnames |
| DB-IP Country Lite | derived | country enrichment of ip observations (CC BY 4.0) |
| RIR delegated-extended (ARIN/RIPE/APNIC/LACNIC) | asn-delegated | global IP allocation + ASN delegations (production-scale; disabled in the acceptance build) |
| iptoasn.com | asn-delegated | IP→ASN mapping (production-scale; disabled in the acceptance build) |
| RIPE RIS route-origins | bgp-origin | announced BGP origins (disabled pending a compact dump endpoint) |
| Majestic Million | registry | top-domain list, up to 1,000,000 canonical domains per run with rank attrs (free download, attribution required) |
| web-fingerprint (authorized targets only) | probe / internal-only | conservative app fingerprinting of the owner-curated target list |

Every observation record carries its full provenance: source name, URL,
fetch timestamp, row/record reference and license. Raw fetched bytes are
retained in the collection staging area (and hashed into per-source
provenance documents). Nothing is fabricated; fixture data used by tests is
labeled `fixture` and never shipped as production data.

## Observation history and retention (permanent data-integrity contract)

1. New observations are **appended**; existing observations are never
   rewritten or deleted by normal updates.
2. The asset projection (`assets.jsonl`) carries `first_seen`, `last_seen`,
   `observation_count` and `active`.
3. Assets not observed in the latest collection run are marked
   `active=false` (stale) but are retained with their full history.
4. Normal updates never delete unseen assets.
5. **Permanent deletion is not implemented** in v1.1.0: no retention policy
   has been approved for data removal, so no record is ever removed.
   This policy statement is embedded in every pack manifest.

## CLI

```
gseer-dataset -v | --version | version        show tool version + commit + manifest schema
gseer-dataset -h | --help | help              show help (stdout, exit 0)
gseer-dataset collect --config F --out DIR [--fixtures DIR] [--allow-unstamped]
                                              fetch + parse sources → staging
gseer-dataset apply   --prev DIR --staging DIR --out DIR [--dataset-version V]
                                              merge staging onto a snapshot
gseer-dataset pack    --snapshot DIR --out DIR [--dataset-version V] [--archive FILE]
                                              [--internal]
                                              build distributable pack
gseer-dataset build   --config F --work DIR --out DIR [--prev DIR] [--dataset-version V]
                                              [--archive FILE] [--internal] [--allow-unstamped]
                                              collect + apply + pack, one run
gseer-dataset validate --pack DIR             full pack verification
gseer-dataset stats   --pack DIR              pack statistics
```

Exit codes: `0` success (and explicit `-h/--help/help`), `1` operational or
validation failure, `2` invalid invocation (unknown command, missing
arguments).

### Version identities (distinct by design)

- **Tool version** (`gseer-dataset -v`, build-stamped, e.g. `1.1.0`) is the
  release version of this binary.
- **Dataset version** (`manifest.json → dataset_version`, per-pack) is the
  version of the pack CONTENT. `apply`, `pack` and `build` default to
  `1.0.0` — a deliberate, conservative default: the content version is never
  bumped automatically. Pass `--dataset-version V` explicitly when the
  dataset content version changes.
- **Manifest schema** (`-v` output and `manifest.json → schema`) is the pack
  manifest format this build emits (`gseer.dataset-manifest/v3`).

`build` is the normal entry point: it runs the three-phase pipeline
(registry fetches → DNS resolution → country enrichment), applies the
staging run onto the previous snapshot, and emits a verified pack.

### Fail-closed collection

Collection errors stop the build — fail-closed, by contract:

1. `collect` exits non-zero when any source fails; the staging directory
   and full diagnostics remain on disk for inspection.
2. `build` refuses to apply or pack a staging run that recorded source
   errors — nothing is published, and the previous snapshot and existing
   pack remain byte-identical.
3. `apply` (and therefore `build`) refuses any staging whose `staging.json`
   records errors, or whose `staging.json` is missing (an unverifiable run
   cannot prove it was error-free).

A staging run with errors is never silently downgraded to a partial
dataset: no partial snapshot or pack can be published. Fixture-based test
runs are labeled honestly at the record level (`kind=fixture`,
`fixture://` source URL, fixture license) so they can never be mistaken
for production data.

### Atomic replacement and recovery

Snapshot and pack outputs replace existing artifacts **atomically**: the new
artifact is built into a temp sibling directory, verified in place with the
same verifier a consumer runs (`validate`), and only then swapped into the
output path. A failed or interrupted run leaves the previous snapshot and
pack **byte-identical** — nothing partial is ever visible at the output path,
and no temp/backup residue is left behind. `.tar.gz` archives are likewise
written to a temp file and renamed only when fully written, synced and
closed.

Recovery from a failed build is therefore simply: fix the cause (see the
fail-closed diagnostics above), and re-run — the previous artifacts were
never damaged, so no repair step exists or is needed.

## Web-fingerprint probe source (internal-only, authorized targets)

`web-fingerprint` (entitlement: kind `probe`, class `A`, internal-only) is
the collection engine behind the search-intelligence fields: it performs
ONE rate-limited GET per target in the owner-curated authorized list
(`config/fingerprint-targets.toml` — every entry carries its authorization
basis; the list is the consent artifact), with an honest user agent and a
30-second per-request cap, and retains the raw response under
`staging/raw/web-fingerprint-<host>.json` as evidence.

The WordPress rule engine (`internal/fingerprint`) classifies each
response conservatively:

| Verdict | Marker (any one suffices) | Search attrs |
| --- | --- | --- |
| confirmed | `generator` meta tag (with version), XML-RPC pingback endpoint, `api.w.org` REST link header, `wp-content/`/`wp-includes/` asset paths | `app=wordpress`, `protocol`, `version` (when declared) |
| probable | bare `/wp-json` body link only | none — diagnostics only |
| no signal | — | none — the target is honestly absent |

Confirmed verdicts emit one `domain` observation with full provenance
(target URL, response hash, consent reference to the target list);
probable verdicts never enter search coverage. The raw-cache and
`--fixtures` bridges work as for every source; the labeled fixture format
is one JSON line per response (`host`, `url`, `status`, `headers`, `body`).
The RC-4 aggregate guard applies: probes whose fetches ALL fail at the
transport level fail the run; HTTP error statuses are honest responses
(retained, no signal).

## Application fingerprint attribute contract (search intelligence)

Fingerprint sources record application evidence on `domain`/`ip` asset
records through the generic observation `attrs` map with these reserved
keys (validated by the attr-key rule; identity is unaffected because
`Identity` folds attrs only for `service` records):

| attr key | meaning | example |
| --- | --- | --- |
| `app` | application fingerprint observed on the asset | `wordpress` |
| `product` | product fingerprint (server/framework) | `nginx` |
| `version` | product version string | `1.24.0` |
| `protocol` | observed protocol for the asset | `tcp` |

Values are normalized lowercase by convention; Core matches them
case-insensitively (`app=`, `product=`, `product_version=`/`version=`,
`protocol=`). Every such observation still carries full provenance
(source name, URL, license, class, fetched-at, content hash) — a
fingerprint without provenance is refused by validation like any other
record.

**Coverage status (honest, 2026-12-15):** the v1.0.0 production pack
contains registry/zone/DNS evidence only — it has **zero** application
fingerprint observations, so `gseer search 'app=wordpress'` correctly
returns zero on it. Reaching thousands of confirmed WordPress assets
requires an authorized fingerprint source; candidates evaluated on
2026-12-15: Common Crawl index API (unreachable from the acceptance
sandbox), wordpress.org showcase (HTTP 403 bot protection), commercial
technology-intelligence providers (require a license/decision by the
owner), and owner-authorized active observation (`probe` kind with
explicit consent — schema support exists, default-deny). **BLOCKED**, not
fabricated; no synthetic fingerprint is ever mixed into a production pack.

## Pack layout

```
pack/
  manifest.json        # gseer.dataset-manifest/v1: counts, freshness, file hashes
  observations.jsonl   # full observation history (append-only)
  assets.jsonl         # current asset projection (first/last seen, active flag)
  provenance/<source>.json   # per-source provenance incl. content sha256
  SHA256SUMS           # checksums of every pack file
```

`gseer-dataset validate` re-verifies every hash, re-parses and re-validates
every record (identity self-consistency, canonical normalization, provenance
fields) and cross-checks manifest counts against contents.

## Producer state and pack continuation (contract)

The **snapshot directory** (`snapshot.json` + `observations.jsonl` +
`assets.jsonl` + `provenance/`) is the producer's internal continuation
state. `apply --prev DIR` and `build --prev DIR` merge a new staging run
onto **that internal snapshot**, which the producer retains across runs.
The **pack** is the distributable artifact for consumers (`gseer` core
ingests packs directly); it records the full lineage
(`snapshot_id`, `previous_snapshot_id`) and freshness metadata, but
pack-to-snapshot restore is **not** part of the v1.1.0 product contract
and no importer is provided.

Operational consequence (documented limitation): if a producer loses its
internal snapshot directory, the append-only lineage cannot be continued
from a shipped pack; the producer starts a new, honestly-labeled lineage
(empty `previous_snapshot_id`). Nothing is fabricated to reconstruct a
lineage. Consumers are unaffected: their installed history is retained by
the core product regardless of producer state.

## Build and test

```
make build      # CGO_ENABLED=0 static binary
make test       # go test ./...
make vet
```

Tests use labeled local fixtures; no network is required for the test suite.
The production pack is built with real network collection as documented in
the release evidence.

### Producer build identity (provenance)

`make build` (and the CI workflow) embed the producing commit into the
binary via `-ldflags "-X main.version=1.1.0 -X main.commit=$(git rev-parse
--short HEAD)"`. The binary propagates this commit into every runtime
artifact it writes — `staging.json`, `snapshot.json`, and the pack manifest
`tool.commit` — so the commit that generated a pack is provable for any
release or CI build. A binary built without the injection honestly reports
`unknown` and never guesses. (`gseer-dataset -v` prints the embedded
identity; `go version -m` shows the build metadata.)

Field semantics in the pack manifest `producer.build_info` block (v3):

- `vcs_revision` records the git state of the build/collection ENVIRONMENT
  as captured by the Go toolchain (VCS stamping walks up to the enclosing
  repository). For the v1.0.0 release pack this is the agent workspace
  wrapper-repository state at collection time, **not** a `gseer-dataset`
  commit — this repository had no commits at collection time (it is staged
  from a verified working tree for the owner's initial push), so
  `tool.commit`/`producer.commit` honestly read `unknown`. The recorded
  workspace hash was not preserved (the wrapper workspace was recycled
  after collection); it is kept verbatim as the historical record of what
  produced the data, never as a dataset-repository claim.
- `vcs_modified=true` means that tree had uncommitted changes at build time.
- Release/CI builds after the owner's initial commit will stamp
  `tool.commit` with the real `gseer-dataset` commit (short hash), making
  the chain binary → manifest fully anchored.

The v1.0.0 release pack shipped in `releases/v1.0.0/pack` predates this
mechanism and honestly records `tool.commit = "unknown"`; the producer
forensics are documented in the release evidence
(`PRODUCER-COMMIT-INVESTIGATION.md`).
