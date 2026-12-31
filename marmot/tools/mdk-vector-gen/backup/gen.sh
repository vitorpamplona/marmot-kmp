#!/usr/bin/env bash
# Regenerates the MDK backup vectors (see README.md in this directory).
#
#   MDK_SRC      an MDK checkout to clone from (default: https://github.com/marmot-protocol/mdk)
#   MDK_TAG      the release to build (default: marmotc-v0.24.0)
#   WORK         scratch directory for the clone and its target dir (default: ./build/mdk-backup-gen)
#   SKIP_OURS    set to 1 to keep the committed ours-backup.json instead of writing a new one
#
# 1. marmot-kmp's writer writes ours-backup.json (OursBackupVectorWriter, -PbackupVectorsOut).
# 2. A throwaway clone of MDK at MDK_TAG gets one test module (backup_vectors.rs) that writes
#    mdk-<version>-backups.json and reads ours-backup.json into ours-read-by-mdk-<version>.json.
# The clone lives under WORK; MDK_SRC is never touched.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../../../.." && pwd)"
vectors="$repo/marmot/src/commonTest/resources/marmot/backups"
MDK_SRC="${MDK_SRC:-https://github.com/marmot-protocol/mdk}"
MDK_TAG="${MDK_TAG:-marmotc-v0.24.0}"
WORK="${WORK:-$repo/build/mdk-backup-gen}"
OURS_IN="$vectors/ours-backup.json"
version="${MDK_TAG##*-v}"

mkdir -p "$WORK" "$vectors"
if [ "${SKIP_OURS:-0}" != 1 ]; then
  (cd "$repo" && ./gradlew --quiet -PbackupVectorsOut="$OURS_IN" ${GRADLE_ARGS:-} \
    :marmot:jvmTest --tests '*OursBackupVectorWriter*' --rerun)
fi

if [ ! -d "$WORK/mdk/.git" ]; then
  git clone --quiet --no-checkout "$MDK_SRC" "$WORK/mdk"
fi
git -C "$WORK/mdk" fetch --quiet --tags origin 2>/dev/null || true
git -C "$WORK/mdk" checkout --quiet --force "$MDK_TAG"
git -C "$WORK/mdk" clean --quiet -fd crates/marmot-app/src/client/backup_restore

restore="$WORK/mdk/crates/marmot-app/src/client/backup_restore.rs"
mkdir -p "$WORK/mdk/crates/marmot-app/src/client/backup_restore"
cp "$here/backup_vectors.rs" "$WORK/mdk/crates/marmot-app/src/client/backup_restore/vector_gen.rs"
printf '\n#[cfg(test)]\nmod vector_gen;\n' >> "$restore"

cd "$WORK/mdk"
export CARGO_TARGET_DIR="$WORK/target"
MARMOT_BACKUP_THEIRS_OUT="$vectors/mdk-$version-backups.json" \
MARMOT_BACKUP_OURS_IN="$OURS_IN" \
MARMOT_BACKUP_OURS_OUT="$vectors/ours-read-by-mdk-$version.json" \
  cargo test --quiet -p marmot-app --lib client::backup_restore::vector_gen -- --test-threads=1

git checkout --quiet -- "$restore"
echo "wrote $vectors/mdk-$version-backups.json and $vectors/ours-read-by-mdk-$version.json"
