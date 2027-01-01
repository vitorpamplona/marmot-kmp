# MDK backup vectors

Regenerates `marmot/src/commonTest/resources/marmot/backups/`, which `MdkBackupVectorsTest` checks
on every build:

- `mdk-<version>-backups.json` (THEIRS → US): backups MDK itself wrote, with the recovery words,
  every Blossom blob (heads, bundle blobs, small-state blobs), the backup pointer event's `d` tag
  and sealed content, and what MDK reads out of them: the pointer, each backup's index, bundles and
  small state, and what MDK's restore imports for a reader that belongs to some of the chats.
  Two cases: 24 v2 words with two backups, the newer one a `v: 2` index whose `lineage` carries an
  MLS `ReInit` (the reader holds only the successor), a blob whose every event expired, a chat the
  reader is not in; and 12 legacy v1 words with one backup and no small state.
- `ours-backup.json` (OURS → THEM): backups marmot-kmp's own writer (`MarmotBackups.writeIfDue`)
  wrote for the same chats, `ReInit` and reader, with what marmot-kmp reads out of them.
- `ours-read-by-mdk-<version>.json`: what MDK read out of `ours-backup.json`. The test checks it
  matches marmot-kmp's own reading byte for byte.

## Why a test module inside MDK

MDK's archive code (`crates/marmot-app/src/backup_archive.rs`) and its restore planner
(`client/backup_restore.rs`: `plan_blobs`, `lineage_to_member`) are `pub(crate)`, and no MDK
binary writes or opens a backup without a full account, relay and Blossom. So `gen.sh` clones MDK
at the pinned tag into a scratch directory, drops `backup_vectors.rs` in as a test module of
`client::backup_restore`, and runs it: the vectors come from MDK's own writer and reader, not a
re-implementation. The checkout you point `MDK_SRC` at is never modified.

## Running it

```bash
MDK_SRC=/path/to/mdk \           # or the GitHub URL (default)
WORK=/tmp/mdk-backup-gen \       # the clone and its cargo target dir
GRADLE_ARGS='-PmlsKmpDir=../mls-kmp' \
marmot/tools/mdk-vector-gen/backup/gen.sh
./gradlew :marmot:jvmTest --tests '*MdkBackupVectorsTest*'
```

MDK 0.24.0 pins Rust 1.100.1 in its `rust-toolchain.toml`; `rustup` installs it on first use. A
first build of `marmot-app`'s tests takes about 15 minutes. Every run uses fresh randomness (words
of the OURS case, archive keys, ids, nonces), so the files change on each regeneration; the tests
compare readings, not fixed bytes.
