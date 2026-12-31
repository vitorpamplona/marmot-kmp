//! Backup vectors from MDK itself (marmot-kmp `marmot/tools/mdk-vector-gen/backup`).
//!
//! `gen.sh` copies this file to `crates/marmot-app/src/client/backup_restore/vector_gen.rs` in a
//! scratch checkout of MDK at the pinned tag and declares it as a test module of
//! `client::backup_restore`, so it reaches MDK's own archive writer and reader
//! (`backup_archive.rs`, all `pub(crate)`) and the restore's own planning (`plan_blobs`,
//! `lineage_to_member`). Nothing here re-implements a format.
//!
//! - `theirs`: MDK writes real backups (recovery words, Blossom blobs, heads, the sealed pointer
//!   content and its `d` tag) and records what they hold and what MDK's restore imports for a
//!   reader that belongs to some of the chats. Written to `$MARMOT_BACKUP_THEIRS_OUT`.
//! - `ours`: reads `$MARMOT_BACKUP_OURS_IN` (an archive marmot-kmp wrote) with MDK's reader and
//!   writes what MDK made of it to `$MARMOT_BACKUP_OURS_OUT`.

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use bip39::{Language, Mnemonic};
use cgka_engine::recovery_key::{
    RecoveryKeyHpkeSuite, derive_recovery_key_pair_v1, open_with_recovery_key_v1,
    open_with_recovery_key_v2, recovery_v2_tagged_public_key,
};
use cgka_traits::MarmotAppEvent;
use cgka_traits::app_event::{
    MARMOT_APP_EVENT_KIND_CHAT, MARMOT_APP_EVENT_KIND_REACTION, MARMOT_APP_EVENT_KIND_REMOVE,
};
use marmot_session::RecoveryKeyVersion;
use openmls_rust_crypto::RustCrypto;
use serde_json::{Value, json};
use storage_sqlite::{MuteSetting, ReadPosition, SmallStateItem, SmallStateValue, SmallStateVersion};

use super::*;
use crate::backup_archive::{
    ArchiveKey, BackupHead, BackupIndex, BackupPointer, BlobLocator, IndexBlob, PointerEntry,
    backup_address, new_backup_id, open_backup_bundle, open_backup_small_state, seal_backup_bundle,
    seal_backup_small_state,
};
use crate::history_bundle::{BundledEvent, ChatPosition, HistoryBundle};
use crate::small_state::encode_small_state_items;

/// As Blossom servers are named in a backup: WHATWG-normalized, so a bare host ends in `/`.
const SERVER: &str = "https://blossom.example/";
const WRITER: [u8; 32] = [0x33; 32];
const ALICE: &str = "aa";
const BOB: &str = "bb";
/// When the reader restores: after the 60-second message expired, before the day-long one does.
const NOW: u64 = 1_700_100_000;

const BOOK_CLUB: [u8; 16] = [0x5a; 16];
const FAMILY: [u8; 16] = [0x6b; 16];
/// A chat an MLS `ReInit` replaced with [`SUCCESSOR`] at epoch 4.
const PREDECESSOR: [u8; 32] = [0x7c; 32];
const SUCCESSOR: [u8; 32] = [0x7d; 32];
const REINIT_EPOCH: u64 = 4;
const REINIT_SUITE: u16 = 0x0020;

fn event(pubkey: &str, at: u64, kind: u64, tags: Vec<Vec<String>>, content: &str) -> MarmotAppEvent {
    MarmotAppEvent::new(pubkey.repeat(32), at, kind, tags, content)
}

fn item(event: MarmotAppEvent, epoch: u64, retention: Option<u64>, grant: Option<bool>) -> BundledEvent {
    BundledEvent { event, epoch, retention, grant, keys: None }
}

/// `events` as consecutive bundles of `chat`, `per` events each: each bundle's `from` is the
/// previous one's `to`, as MDK's splitter writes them.
fn bundles(chat: &[u8], events: Vec<BundledEvent>, per: usize) -> Vec<HistoryBundle> {
    let mut out: Vec<HistoryBundle> = Vec::new();
    for chunk in events.chunks(per) {
        let to = ChatPosition::of(&chunk.last().unwrap().event, chunk.last().unwrap().epoch);
        let from = match out.last() {
            Some(previous) => previous.to.clone(),
            None => ChatPosition::of(&chunk[0].event, chunk[0].epoch),
        };
        let mut bundle = HistoryBundle::new(chat, &[], from, to);
        bundle.events = chunk.to_vec();
        out.push(bundle);
    }
    out
}

fn versioned(chat: &[u8], value: SmallStateValue, version: u64, change: u8) -> SmallStateItem {
    SmallStateItem {
        group_id_hex: hex::encode(chat),
        value,
        version: Some(SmallStateVersion { version, change_id: [change; 16] }),
    }
}

fn small_state() -> Vec<SmallStateItem> {
    vec![
        versioned(&BOOK_CLUB, SmallStateValue::Pin(true), 3, 0x01),
        versioned(&BOOK_CLUB, SmallStateValue::Mute(MuteSetting::MutedUntil(1_800_000_000)), 1, 0x02),
        versioned(&FAMILY, SmallStateValue::Archive(true), 2, 0x03),
        versioned(&FAMILY, SmallStateValue::Mute(MuteSetting::Muted), 5, 0x04),
        versioned(&SUCCESSOR, SmallStateValue::Pin(false), 1, 0x05),
        SmallStateItem {
            group_id_hex: hex::encode(BOOK_CLUB),
            value: SmallStateValue::Read(ReadPosition {
                epoch: 1,
                at: 1_699_990_011,
                message_id_hex: "cc".repeat(32),
            }),
            version: None,
        },
    ]
}

struct Words {
    version: RecoveryKeyVersion,
    entropy: Vec<u8>,
    public: Vec<u8>,
}

impl Words {
    fn new(version: RecoveryKeyVersion, entropy: Vec<u8>) -> Self {
        let public = match version {
            RecoveryKeyVersion::V1 => derive_recovery_key_pair_v1(&RustCrypto::default(), &entropy.clone().try_into().unwrap())
                .unwrap()
                .public,
            RecoveryKeyVersion::V2 => recovery_v2_tagged_public_key(
                &RustCrypto::default(),
                &entropy.clone().try_into().unwrap(),
                RecoveryKeyHpkeSuite::DEFAULT_V2,
            )
            .unwrap(),
        };
        Self { version, entropy, public }
    }

    fn phrase(&self) -> String {
        Mnemonic::from_entropy_in(Language::English, &self.entropy).unwrap().to_string()
    }

    fn open(&self, head: &BackupHead) -> Option<ArchiveKey> {
        let (context, sealed) = head.sealed_archive_key();
        let opened = match self.version {
            RecoveryKeyVersion::V1 => open_with_recovery_key_v1(
                &RustCrypto::default(),
                &self.entropy.clone().try_into().unwrap(),
                &context,
                sealed,
            ),
            RecoveryKeyVersion::V2 => open_with_recovery_key_v2(
                &RustCrypto::default(),
                &self.entropy.clone().try_into().unwrap(),
                RecoveryKeyHpkeSuite::DEFAULT_V2,
                &context,
                sealed,
            ),
        }
        .unwrap()?;
        ArchiveKey::from_opened(head.version, &opened)
    }
}

/// One backup MDK writes: `chats`' bundles, `items`, and `lineage`, as `BackupPass` assembles them.
fn write(
    words: &Words,
    written_at: u64,
    chats: &[(&[u8], Vec<HistoryBundle>)],
    items: &[SmallStateItem],
    lineage: Vec<ReInitLink>,
    blobs: &mut BTreeMap<String, Vec<u8>>,
) -> PointerEntry {
    let archive_key = ArchiveKey::generate(words.version);
    let mut index = BackupIndex::new(written_at, &WRITER);
    for (chat, bundles) in chats {
        for bundle in bundles {
            let number = index.next_blob_number().unwrap();
            let sealed = seal_backup_bundle(&archive_key, number, bundle).unwrap();
            index.push_blob(chat, IndexBlob::new(bundle, &sealed, SERVER.into())).unwrap();
            blobs.insert(hex::encode(sealed.sha256), sealed.ciphertext);
        }
    }
    if !items.is_empty() {
        let sealed = seal_backup_small_state(&archive_key, items).unwrap();
        index.small_state = Some(BlobLocator::new(&sealed, SERVER.into()));
        blobs.insert(hex::encode(sealed.sha256), sealed.ciphertext);
    }
    index.set_lineage(lineage);
    let id = new_backup_id();
    let head = BackupHead::seal(id, &archive_key, &words.public, &index).unwrap().encode();
    let locator = BlobLocator {
        sha256: hex::encode(sha2::Sha256::digest(&head)),
        size: head.len() as u64,
        server: SERVER.into(),
    };
    blobs.insert(locator.sha256.clone(), head);
    PointerEntry::new(&id, written_at, locator)
}

use sha2::Digest as _;

/// Everything MDK reads out of the backups `pointer` lists, and what its restore imports for a
/// reader that belongs to `members` and holds no `ReInit` link of its own.
fn read(
    words: &Words,
    content: &str,
    blobs: &BTreeMap<String, Vec<u8>>,
    members: &BTreeSet<String>,
) -> Value {
    let pointer = BackupPointer::open(content, &words.public).expect("the pointer opens");
    let mut backups = Vec::new();
    let mut restore = Vec::new();
    for entry in &pointer.backups {
        let head = BackupHead::decode(&blobs[&entry.head.sha256]).unwrap();
        let index = head.open_index(&words.public).unwrap();
        let archive_key = words.open(&head).expect("the archive key opens");
        let mut opened = Vec::new();
        for (number, chat, blob) in index.blobs() {
            let bundle = open_backup_bundle(&archive_key, number, chat, blob, &blobs[&blob.sha256]).unwrap();
            opened.push(json!({
                "number": number,
                "chat": chat.chat,
                "plaintext": String::from_utf8(bundle.encode().unwrap()).unwrap(),
            }));
        }
        let items = index.small_state.as_ref().map(|locator| {
            let items = open_backup_small_state(&archive_key, locator, &blobs[&locator.sha256]).unwrap();
            encode_small_state_items(&items)
        });

        // `accept_restore_head`: a chat the reader belongs to restores into itself, another one
        // through the index's lineage to the first chat after it the reader belongs to.
        let lineage = index.lineage().to_vec();
        let mut targets = BTreeMap::new();
        for chat in &index.chats {
            if members.contains(&chat.chat) {
                targets.insert(chat.chat.clone(), (GroupId::new(hex::decode(&chat.chat).unwrap()), Vec::new()));
            } else if let Some(target) = lineage_to_member(&lineage, &chat.chat, |group| {
                members.contains(&hex::encode(group.as_slice()))
            }) {
                targets.insert(chat.chat.clone(), target);
            }
        }
        for planned in plan_blobs(&index, &targets, NOW) {
            let chat = index.chats.iter().find(|c| c.chat == planned.chat_hex).unwrap();
            let bundle = open_backup_bundle(&archive_key, planned.number, chat, &planned.blob, &blobs[&planned.blob.sha256]).unwrap();
            let events = bundle
                .events
                .iter()
                .filter(|event| event.in_stretch(&bundle))
                .map(|event| event.event.id.clone())
                .collect::<Vec<_>>();
            restore.push(json!({
                "backup": entry.id,
                "number": planned.number,
                "from_chat": planned.chat_hex,
                "into_chat": hex::encode(planned.chat.as_slice()),
                "lineage": serde_json::to_value(&planned.lineage).unwrap(),
                "events": events,
            }));
        }
        backups.push(json!({
            "id": entry.id,
            "written_at": entry.written_at,
            "head": serde_json::to_value(&entry.head).unwrap(),
            "index": String::from_utf8(serde_json::to_vec(&index).unwrap()).unwrap(),
            "bundles": opened,
            "small_state": items,
        }));
    }
    json!({
        "pointer": String::from_utf8(serde_json::to_vec(&pointer).unwrap()).unwrap(),
        "backups": backups,
        "restore": restore,
    })
}

fn blobs_json(blobs: &BTreeMap<String, Vec<u8>>) -> Value {
    Value::Object(blobs.iter().map(|(sha, bytes)| (sha.clone(), Value::String(B64.encode(bytes)))).collect())
}

fn case(name: &str, words: &Words, entries: Vec<PointerEntry>, blobs: BTreeMap<String, Vec<u8>>, members: &[&[u8]]) -> Value {
    let content = BackupPointer::new(words.version, entries).seal(&words.public).unwrap();
    let members = members.iter().map(hex::encode).collect::<BTreeSet<_>>();
    let expected = read(words, &content, &blobs, &members);
    json!({
        "name": name,
        "words": words.phrase(),
        "recovery_public_key": hex::encode(&words.public),
        "pointer_event": {
            "kind": 30078,
            "tags": [["d", backup_address(&words.public).unwrap()]],
            "content": content,
        },
        "blobs": blobs_json(&blobs),
        "reader_members": members,
        "expected": expected,
    })
}

#[test]
fn theirs() {
    let Ok(out) = std::env::var("MARMOT_BACKUP_THEIRS_OUT") else {
        return;
    };

    // v2 words: two backups, the newer one a v2 index whose lineage carries a ReInit.
    let v2 = Words::new(RecoveryKeyVersion::V2, (0..32).map(|i| (i * 7 + 3) as u8).collect());
    let mut blobs = BTreeMap::new();
    let older = {
        let book_club = vec![
            item(event(ALICE, 1_699_990_010, MARMOT_APP_EVENT_KIND_CHAT, vec![], "first in the book club"), 1, None, None),
            item(event(BOB, 1_699_990_011, MARMOT_APP_EVENT_KIND_CHAT, vec![], "second"), 1, None, None),
            item(event(ALICE, 1_699_990_012, MARMOT_APP_EVENT_KIND_CHAT, vec![], "gone in a minute"), 2, Some(60), None),
        ];
        let book_club_bundles = bundles(&BOOK_CLUB, book_club, 2);
        write(&v2, 1_700_000_000, &[(&BOOK_CLUB, book_club_bundles)], &small_state(), Vec::new(), &mut blobs)
    };
    let newer = {
        let liked = event(BOB, 1_700_050_000, MARMOT_APP_EVENT_KIND_CHAT, vec![], "family news");
        let family = vec![
            item(liked.clone(), 3, Some(86_400 * 30), None),
            item(
                event(ALICE, 1_700_050_001, MARMOT_APP_EVENT_KIND_REACTION, vec![vec!["e".into(), liked.id.clone()]], "+"),
                3,
                Some(86_400 * 30),
                None,
            ),
            item(
                event(ALICE, 1_700_050_002, MARMOT_APP_EVENT_KIND_REMOVE, vec![vec!["e".into(), liked.id.clone()]], ""),
                3,
                None,
                Some(true),
            ),
        ];
        let predecessor = vec![
            item(event(ALICE, 1_700_040_000, MARMOT_APP_EVENT_KIND_CHAT, vec![], "before the reinit"), 2, None, None),
            item(event(BOB, 1_700_040_001, MARMOT_APP_EVENT_KIND_CHAT, vec![], "still before"), 4, None, None),
        ];
        let successor = vec![item(event(BOB, 1_700_060_000, MARMOT_APP_EVENT_KIND_CHAT, vec![], "after the reinit"), 0, None, None)];
        let book_club = vec![item(event(BOB, 1_700_070_000, MARMOT_APP_EVENT_KIND_CHAT, vec![], "the newer book club"), 3, None, None)];
        let lineage = vec![ReInitLink {
            predecessor: hex::encode(PREDECESSOR),
            successor: hex::encode(SUCCESSOR),
            old_epoch: REINIT_EPOCH,
            ciphersuite: REINIT_SUITE,
        }];
        write(
            &v2,
            1_700_086_400,
            &[
                (&BOOK_CLUB, bundles(&BOOK_CLUB, book_club, 8)),
                (&FAMILY, bundles(&FAMILY, family, 8)),
                (&PREDECESSOR, bundles(&PREDECESSOR, predecessor, 8)),
                (&SUCCESSOR, bundles(&SUCCESSOR, successor, 8)),
            ],
            &small_state(),
            lineage,
            &mut blobs,
        )
    };
    let v2_case = case("v2-two-backups-with-reinit", &v2, vec![older, newer], blobs, &[&BOOK_CLUB, &SUCCESSOR]);

    // Legacy v1 words: one backup, one chat, no small state.
    let v1 = Words::new(RecoveryKeyVersion::V1, (0..16).map(|i| (0xf0 - i * 5) as u8).collect());
    let mut blobs = BTreeMap::new();
    let only = write(
        &v1,
        1_700_000_000,
        &[(&FAMILY, bundles(&FAMILY, vec![item(event(BOB, 1_699_999_000, MARMOT_APP_EVENT_KIND_CHAT, vec![], "under v1 words"), 0, None, None)], 8))],
        &[],
        Vec::new(),
        &mut blobs,
    );
    let v1_case = case("v1-one-backup", &v1, vec![only], blobs, &[&FAMILY]);

    let vectors = json!({
        "mdk_version": env!("CARGO_PKG_VERSION"),
        "now": NOW,
        "cases": [v2_case, v1_case],
    });
    std::fs::write(out, serde_json::to_string_pretty(&vectors).unwrap()).unwrap();
}

#[test]
fn ours() {
    let (Ok(input), Ok(out)) = (std::env::var("MARMOT_BACKUP_OURS_IN"), std::env::var("MARMOT_BACKUP_OURS_OUT")) else {
        return;
    };
    if !std::path::Path::new(&input).exists() {
        return;
    }
    let ours: Value = serde_json::from_str(&std::fs::read_to_string(input).unwrap()).unwrap();
    let mut read_cases = Vec::new();
    for case in ours["cases"].as_array().unwrap() {
        let mnemonic = Mnemonic::parse_in_normalized(Language::English, case["words"].as_str().unwrap()).unwrap();
        let entropy = mnemonic.to_entropy();
        let version = if entropy.len() == 32 { RecoveryKeyVersion::V2 } else { RecoveryKeyVersion::V1 };
        let words = Words::new(version, entropy);
        assert_eq!(hex::encode(&words.public), case["recovery_public_key"].as_str().unwrap(), "{}: the words derive another key", case["name"]);
        let address = case["pointer_event"]["tags"][0][1].as_str().unwrap();
        let blobs = case["blobs"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(sha, b64)| (sha.clone(), B64.decode(b64.as_str().unwrap()).unwrap()))
            .collect::<BTreeMap<_, _>>();
        let members = case["reader_members"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m.as_str().unwrap().to_owned())
            .collect::<BTreeSet<_>>();
        let read = read(&words, case["pointer_event"]["content"].as_str().unwrap(), &blobs, &members);
        read_cases.push(json!({
            "name": case["name"],
            "address_matches": backup_address(&words.public).unwrap() == address,
            "read": read,
        }));
    }
    let result = json!({ "mdk_version": env!("CARGO_PKG_VERSION"), "now": NOW, "cases": read_cases });
    std::fs::write(out, serde_json::to_string_pretty(&result).unwrap()).unwrap();
}
