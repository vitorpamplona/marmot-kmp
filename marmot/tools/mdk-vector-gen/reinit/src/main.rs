// An MDK-run group ReInit (`0x8010`, `features/group-reinit.md`), as a vector for marmot-kmp.
//
// Three MDK 0.24.0 clients (the conformance simulator's harness, the real engine over a
// transport bus, real Nostr peeling) run the whole upgrade the way the simulator's own
// `run_multi_client_reinit` does: Alice, the admin, sends the kind 462, Bob and Carol answer
// with kind 463 offers, Alice commits the pathless ReInit, every client settles it, and Alice
// creates the `0x0020` successor; Bob and Carol join it. The vector holds what a member can
// check without MDK's secrets:
//
// - the predecessor's GroupContext extensions and ratchet tree, its id, epoch and suite;
// - the kind 462 content Bob decrypted, and its sender;
// - each offer Alice recorded (the KeyPackage Bob or Carol sent), re-encoded as the kind 463
//   content with MDK's own codec;
// - the ReInit proposal's fields (MDK's tombstone: new group id, version, suite, extensions);
// - the successor's id, epoch, GroupContext extensions and Epoch-1 ratchet tree, as Alice holds it.
//
// Prints the JSON on stdout:
//   cargo run --release --bin mdk-reinit-gen > ../../../src/jvmTest/resources/marmot/mdk-reinit.json

use cgka_conformance_simulator::{ClientBuilder, HarnessClient, HarnessStorageMode, TransportBus};
use cgka_engine::provider::{EngineOpenMlsProvider, new_crypto};
use cgka_engine::reinit::{KIND_REINIT_KEY_PACKAGE_REQUEST, ReInitKeyPackageOfferV1};
use cgka_engine::{Ciphersuite, DEFAULT_CIPHERSUITE};
use cgka_traits::app_event::MarmotAppEvent;
use cgka_traits::engine::{CgkaEngine as _, GroupEvent, SendResult};
use cgka_traits::group::ProtocolProfile;
use cgka_traits::maintenance::WallClock as _;
use cgka_traits::types::{EpochId, GroupId};
use openmls::prelude::MlsGroup;
use openmls_traits::OpenMlsProvider as _;
use serde_json::json;
use storage_sqlite::SqliteAccountStorage;
use cgka_traits::StorageProvider;

const PQ_SUITE: Ciphersuite = Ciphersuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44;

fn pad32(name: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; 32];
    let n = name.len().min(32);
    out[..n].copy_from_slice(&name[..n]);
    out
}

fn client(seed: &[u8], bus: &TransportBus) -> HarnessClient {
    ClientBuilder::new(pad32(seed))
        .storage_mode(HarnessStorageMode::TempFileBackedSqlite)
        .protocol_profile(ProtocolProfile::Current)
        .reinit_supported(true)
        .supported_ciphersuites(vec![DEFAULT_CIPHERSUITE, PQ_SUITE])
        .attach(bus)
}

/// The OpenMLS group MDK holds for `group_id`, read from its storage.
fn mls_group(storage: &SqliteAccountStorage, group_id: &GroupId) -> MlsGroup {
    let crypto = new_crypto();
    let provider: EngineOpenMlsProvider<'_, SqliteAccountStorage> =
        EngineOpenMlsProvider::new(&crypto, storage.mls_storage());
    MlsGroup::load(
        provider.storage(),
        &openmls::group::GroupId::from_slice(group_id.as_slice()),
    )
    .expect("load MlsGroup")
    .expect("MlsGroup exists")
}

fn tls_hex<T: tls_codec::Serialize>(value: &T) -> String {
    hex::encode(value.tls_serialize_detached().expect("tls serialize"))
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let bus = TransportBus::ordered();
    let mut alice = client(b"mdk-reinit-vector-alice", &bus);
    let mut bob = client(b"mdk-reinit-vector-bob", &bus);
    let mut carol = client(b"mdk-reinit-vector-carol", &bus);
    let generated_at = cgka_traits::SystemWallClock.now().0;

    let bob_kp = bob.fresh_key_package().await;
    let carol_kp = carol.fresh_key_package().await;
    let (old_gid, pending) = alice
        .create_group_with_admins_maybe_pending("MDK ReInit vector", vec![bob_kp, carol_kp], vec![], vec![])
        .await;
    assert!(pending.is_none());
    bus.deliver_all();
    assert!(bob.tick().await.iter().all(Result::is_ok));
    assert!(carol.tick().await.iter().all(Result::is_ok));

    // The predecessor as every member holds it, before the ReInit.
    let old = mls_group(alice.storage(), &old_gid);
    let old_epoch = old.epoch().as_u64();
    let old_extensions = tls_hex(old.extensions());
    let old_tree = tls_hex(&old.export_ratchet_tree());
    let old_suite = u16::from(old.ciphersuite());
    let alice_leaf = old.own_leaf_index().u32();
    drop(old);
    let alice_pubkey = hex::encode(alice.member_id().as_slice());

    // Phase 0: the kind 462, and an offer from Bob and Carol.
    let SendResult::ApplicationMessage { msg: req_msg, .. } = alice
        .engine_mut()
        .send_reinit_key_package_request(&old_gid, PQ_SUITE, None)
        .expect("send kind 462")
    else {
        panic!("expected an ApplicationMessage for kind 462");
    };
    alice.broadcast_transport(req_msg);
    bus.deliver_all();
    let mut request_content: Option<String> = None;
    for peer in [&mut bob, &mut carol] {
        assert!(peer.tick().await.iter().all(Result::is_ok));
        let (sender, leaf, app) = peer
            .drain_events()
            .into_iter()
            .find_map(|ev| match ev {
                GroupEvent::MessageReceived { group_id, sender, sender_leaf_index, payload, .. } if group_id == old_gid => {
                    let app = MarmotAppEvent::decode(&payload).ok()?;
                    (app.kind == KIND_REINIT_KEY_PACKAGE_REQUEST).then(|| (sender, sender_leaf_index.expect("leaf"), app))
                }
                _ => None,
            })
            .expect("the peer decrypted the kind 462");
        request_content.get_or_insert(app.content.clone());
        if let Some(SendResult::ApplicationMessage { msg, .. }) = peer
            .engine_mut()
            .respond_to_reinit_request(&old_gid, leaf, &sender, &app)
            .expect("answer with a kind 463")
        {
            peer.broadcast_transport(msg);
        }
    }
    bus.deliver_all();
    assert!(alice.tick().await.iter().all(Result::is_ok));

    let record = alice.engine().group_record(&old_gid).expect("group record");
    let offers: Vec<_> = record
        .reinit_offers
        .iter()
        .map(|o| {
            let wire = ReInitKeyPackageOfferV1 {
                target_ciphersuite: o.target_ciphersuite,
                sender_leaf_index: o.sender_leaf_index,
                sending_epoch: o.sending_epoch,
                key_package: o.key_package_bytes.clone(),
            };
            json!({
                "sender_leaf_index": o.sender_leaf_index,
                "sender_pubkey": hex::encode(o.account_identity.as_slice()),
                "sending_epoch": o.sending_epoch,
                "not_after": o.not_after,
                "key_package_ref": hex::encode(&o.key_package_ref),
                "content": wire.encode_base64().expect("encode kind 463"),
            })
        })
        .collect();
    assert_eq!(offers.len(), 2, "an offer from Bob and from Carol");

    // Phase 1: the pathless ReInit, settled everywhere.
    let SendResult::GroupEvolution { msg: phase1, pending: phase1_pending, .. } = alice
        .engine_mut()
        .prepare_reinit_commit(&old_gid, PQ_SUITE, None)
        .expect("prepare the ReInit commit")
    else {
        panic!("expected a GroupEvolution");
    };
    alice.engine_mut().confirm_published(phase1_pending).expect("confirm the ReInit commit");
    alice.broadcast_transport(phase1);
    bus.deliver_all();
    for peer in [&mut alice, &mut bob, &mut carol] {
        assert!(peer.tick().await.iter().all(Result::is_ok));
        peer.engine_mut()
            .advance_convergence_inputs_until_settled(&old_gid, u64::MAX)
            .expect("settle the ReInit");
    }
    let tomb = alice
        .engine()
        .reinit_tombstone(&old_gid)
        .expect("tombstone")
        .expect("Alice's predecessor is reinitialized");

    // Phase 2: the successor, its tree by reference so a member can read it outside the Welcome.
    let phase2 = alice.complete_reinit_phase2(&old_gid, false).expect("Phase 2");
    let new_gid = phase2.new_group_id.clone();
    let external_tree = phase2.external_ratchet_tree.clone().expect("the tree by reference");
    alice.publish_reinit_welcomes(&phase2).await.expect("seal the ReInit Welcomes");
    bus.deliver_all();
    for peer in [&mut bob, &mut carol] {
        assert!(peer.tick_ingest_only_with_ratchet_tree(Some(&external_tree)).await.iter().all(Result::is_ok));
    }
    for peer in [&mut alice, &mut bob, &mut carol] {
        peer.select_default_group(new_gid.clone());
        assert_eq!(peer.epoch(), EpochId(1), "every client is in the successor at epoch 1");
    }
    let new = mls_group(alice.storage(), &new_gid);
    let routing = alice
        .engine()
        .group_context(&new_gid)
        .expect("successor context")
        .transport_group_id()
        .expect("successor routing");

    let vector = json!({
        "description": "A group ReInit from 0x0001 to 0x0020 run by three MDK 0.24.0 clients (cgka-conformance-simulator harness): Alice (admin) asks, Bob and Carol offer, Alice commits and creates the successor, Bob and Carol join it.",
        "mdk": "v0.24.0",
        "generated_at": generated_at,
        "predecessor": {
            "group_id": hex::encode(old_gid.as_slice()),
            "epoch": old_epoch,
            "ciphersuite": old_suite,
            "extensions": old_extensions,
            "ratchet_tree": old_tree,
            "admin_leaf_index": alice_leaf,
            "admin_pubkey": alice_pubkey,
        },
        "request": {
            "sender_leaf_index": alice_leaf,
            "sender_pubkey": alice_pubkey,
            "content": request_content.expect("request content"),
        },
        "offers": offers,
        "reinit": {
            "new_group_id": hex::encode(tomb.new_group_id.as_slice()),
            "version": tomb.new_version,
            "ciphersuite": tomb.new_ciphersuite,
            "extensions": hex::encode(&tomb.new_extensions_tls),
            "old_group_epoch": tomb.old_group_epoch.0,
            "primary_creator_signature_key": hex::encode(&tomb.primary_creator_signature_key),
            "old_creator_leaf_index": tomb.old_creator_leaf_index,
        },
        "successor": {
            "group_id": hex::encode(new_gid.as_slice()),
            "epoch": new.epoch().as_u64(),
            "ciphersuite": u16::from(new.ciphersuite()),
            "extensions": tls_hex(new.extensions()),
            "ratchet_tree": tls_hex(&new.export_ratchet_tree()),
            "creator_leaf_index": new.own_leaf_index().u32(),
            "nostr_group_id": hex::encode(routing),
        },
    });
    println!("{}", serde_json::to_string_pretty(&vector).expect("json"));
}
