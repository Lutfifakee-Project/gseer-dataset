#!/usr/bin/env bash
# gseer-run-loop.sh — one GSEER dataset run (collect → apply → pack → archive)
# designed for a cron/systemd timer. Each run is INCREMENTAL: the new staging
# is applied onto the previous snapshot (append-only), so every run grows the
# dataset instead of replacing it. Archives are dated and pruned to --keep.
#
# Usage:
#   gseer-run-loop.sh --config config/sources.toml --root /var/lib/gseer-run \
#       --out-pack /var/www/packs [--keep 14] [--internal] [--allow-unstamped]
#
# Exit codes follow the CLI contract: 0 ok, 1 operational/validation failure
# (the previous pack and snapshot stay byte-identical on failure — fail-closed).
set -euo pipefail

ROOT=/var/lib/gseer-run
CONFIG=config/sources.toml
KEEP=14
INTERNAL=0
ALLOW_UNSTAMPED=0
OUT_PACK=""
FIXTURES=""
VERSION="1.0.0"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --root) ROOT="$2"; shift 2 ;;
    --config) CONFIG="$2"; shift 2 ;;
    --keep) KEEP="$2"; shift 2 ;;
    --internal) INTERNAL=1; shift ;;
    --allow-unstamped) ALLOW_UNSTAMPED=1; shift ;;
    --out-pack) OUT_PACK="$2"; shift 2 ;;
    --fixtures) FIXTURES="$2"; shift 2 ;;
    --dataset-version) VERSION="$2"; shift 2 ;;
    *) echo "unknown flag: $1" >&2; exit 2 ;;
  esac
done

DATASET_BIN=${DATASET_BIN:-gseer-dataset}
CORE_BIN=${CORE_BIN:-gseer}

mkdir -p "$ROOT/packs" "$ROOT/home"
cd "$ROOT"

STAMP=$(date -u +%Y%m%dT%H%M%SZ)
# prev = the inner snapshot dir of the last run's work copy
PREV_SNAPSHOT=$(ls -1d snapshot-*/snapshot 2>/dev/null | sort | tail -1 || true)

PREV_ARGS=()
[[ -n "$PREV_SNAPSHOT" ]] && PREV_ARGS=(--prev "$PREV_SNAPSHOT")
UNSTAMPED_ARGS=()
[[ "$ALLOW_UNSTAMPED" == 1 ]] && UNSTAMPED_ARGS=(--allow-unstamped)
INT_ARGS=()
[[ "$INTERNAL" == 1 ]] && INT_ARGS=(--internal)
FIX_ARGS=()
[[ -n "$FIXTURES" ]] && FIX_ARGS=(--fixtures "$FIXTURES")

echo "[gseer-run $STAMP] collecting + applying + packing (incremental onto ${PREV_SNAPSHOT:-fresh start})"
"$DATASET_BIN" build \
  --config "$CONFIG" \
  --work work \
  "${PREV_ARGS[@]}" \
  --out pack \
  --archive "packs/pack-$STAMP.tar.gz" \
  --dataset-version "$VERSION" \
  "${INT_ARGS[@]}" \
  "${UNSTAMPED_ARGS[@]}" \
  "${FIX_ARGS[@]}"

# archive the snapshot for lineage (cheap, verified inside the pack already)
cp -r work "snapshot-$STAMP"
rm -rf "snapshot-$STAMP/pack"

# prune old archives and snapshot copies (keep the last $KEEP)
ls -1t packs/pack-*.tar.gz 2>/dev/null | tail -n +$((KEEP + 1)) | xargs -r rm -f
ls -1dt snapshot-* 2>/dev/null | tail -n +$((KEEP + 1)) | xargs -r rm -rf

# health + a sample query against the live index
export GSEER_HOME="$ROOT/home"
"$CORE_BIN" setup --pack "packs/pack-$STAMP.tar.gz" >/dev/null
"$CORE_BIN" doctor
"$CORE_BIN" search "app=wordpress" | head -4 || true

echo "[gseer-run $STAMP] done: packs/pack-$STAMP.tar.gz"
