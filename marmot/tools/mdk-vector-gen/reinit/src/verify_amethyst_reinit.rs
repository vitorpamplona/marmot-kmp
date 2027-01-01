//! MDK 0.24.0 checks a group ReInit that marmot-kmp ran (`amethyst-reinit.json`, written by
//! `GroupReInitMdkParityTest.writesOurReInitForMdkToVerify`): MDK's own codecs decode and
//! re-encode the kind 462 and 463 contents byte for byte, OpenMLS validates every offered
//! KeyPackage and the successor's Epoch-1 tree (leaf signatures, parent hashes), MDK's origin
//! codec reads the ReInit's `0x8010` origin, and every successor member leaf's
//! `MarmotReInitLeafV1` proof verifies the way `cgka-engine/src/reinit.rs` checks it.
//!
//! What it cannot do: MDK's full Welcome validation (`validate_reinit_welcome_tree`, the PSK
//! join) is crate-private and needs a member's KeyPackage private keys, which only marmot-kmp
//! holds here. The interop cells (Amethyst's `cli/tests/marmot/tests-reinit.sh`, 154) cover that.
//!
//! Usage: `verify-amethyst-reinit [path]`, default `amethyst-reinit.json`. Exits non-zero on the
//! first failed check.

use std::collections::{HashMap, HashSet};

use cgka_engine::provider::new_crypto;
use cgka_engine::reinit::{ReInitKeyPackageOfferV1, ReInitKeyPackageRequestV1};
use cgka_traits::app_components::{
    GROUP_REINIT_COMPONENT_ID, ReInitLeafProofContentV1, decode_group_reinit_origin_v1,
    decode_reinit_leaf_proof_v1, reinit_leaf_proof_sign_content,
};
use openmls::prelude::{
    Ciphersuite, Extension, GroupId, KeyPackageIn, LeafNode, MlsMessageBodyIn, MlsMessageIn, ProtocolVersion,
    RatchetTreeIn,
};
use openmls_traits::crypto::OpenMlsCrypto as _;
use serde_json::Value;
use tls_codec::Deserialize as _;

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or_else(|| panic!("{k} is missing"))
}

fn n(v: &Value, k: &str) -> u64 {
    v[k].as_u64().unwrap_or_else(|| panic!("{k} is missing"))
}

fn h(v: &Value, k: &str) -> Vec<u8> {
    hex::decode(s(v, k)).unwrap_or_else(|e| panic!("{k}: {e}"))
}

fn suite(id: u64) -> Ciphersuite {
    Ciphersuite::try_from(id as u16).expect("a known ciphersuite")
}

fn ok(what: &str) {
    println!("ok  {what}");
}

/// The `0x8010` entry of an `app_data_dictionary` in `extensions`.
fn reinit_entry(extensions: &[Extension]) -> Option<Vec<u8>> {
    extensions.iter().find_map(|e| match e {
        Extension::AppDataDictionary(d) => d.dictionary().get(&GROUP_REINIT_COMPONENT_ID).map(|b| b.to_vec()),
        _ => None,
    })
}

fn main() {
    let path = std::env::args().nth(1).unwrap_or_else(|| "amethyst-reinit.json".into());
    let v: Value = serde_json::from_slice(&std::fs::read(&path).expect("read the fixture")).expect("JSON");
    let crypto = new_crypto();
    let pred = &v["predecessor"];
    let old_suite = suite(n(pred, "ciphersuite"));
    let old_group_id = h(pred, "group_id");

    // The predecessor's tree, as OpenMLS verifies one a joiner receives.
    let old_tree_in = RatchetTreeIn::tls_deserialize_exact(h(pred, "ratchet_tree")).expect("the old tree decodes");
    old_tree_in
        .clone()
        .into_verified(old_suite, &crypto, &GroupId::from_slice(&old_group_id))
        .expect("OpenMLS verifies the old tree");
    // Old leaf index -> (signature key, identity).
    let old_leaves: HashMap<u32, (Vec<u8>, Vec<u8>)> = old_tree_in
        .full_leaves()
        .map(|(i, l)| (i.u32(), (l.signature_key().as_slice().to_vec(), l.credential().serialized_content().to_vec())))
        .collect();
    ok("the predecessor's tree verifies under OpenMLS");

    // Kind 462.
    let request = &v["request"];
    let parsed = ReInitKeyPackageRequestV1::decode(s(request, "content")).expect("MDK decodes our 462");
    assert_eq!(parsed.target_ciphersuite, 0x0020);
    assert_eq!(parsed.encode().expect("encode"), s(request, "content"), "MDK's canonical JSON");
    ok("kind 462: MDK decodes it and re-encodes the same bytes");

    // Kind 463s: MDK's codec, OpenMLS's KeyPackage validation.
    let mut offered_keys = HashSet::new();
    for o in v["offers"].as_array().expect("offers") {
        let content = s(o, "content");
        let offer = ReInitKeyPackageOfferV1::decode_base64(content).expect("MDK decodes our 463");
        assert_eq!(offer.encode_base64().expect("encode"), content, "MDK's padded encoding");
        assert_eq!(u64::from(offer.sender_leaf_index), n(o, "sender_leaf_index"));
        assert_eq!(offer.target_ciphersuite, 0x0020);
        // An MLSMessage framing a KeyPackage, as MDK's `decode_offer_key_package` reads it.
        let kp_in: KeyPackageIn = match MlsMessageIn::tls_deserialize_exact(&offer.key_package).expect("the offered MLSMessage decodes").extract() {
            MlsMessageBodyIn::KeyPackage(kp) => kp,
            _ => panic!("the offer carries no KeyPackage"),
        };
        let kp = kp_in
            .validate(&crypto, ProtocolVersion::Mls10)
            .expect("OpenMLS validates the offered KeyPackage");
        assert_eq!(u16::from(kp.ciphersuite()), 0x0020);
        offered_keys.insert(kp.leaf_node().signature_key().as_slice().to_vec());
    }
    ok(&format!("kind 463 x{}: MDK decodes and re-encodes them, OpenMLS validates each KeyPackage", offered_keys.len()));

    // The ReInit proposal's extensions and origin.
    let reinit = &v["reinit"];
    let new_extensions = Vec::<Extension>::tls_deserialize_exact(h(reinit, "extensions")).expect("the ReInit's extensions decode");
    let origin = decode_group_reinit_origin_v1(&reinit_entry(&new_extensions).expect("a 0x8010 origin")).expect("MDK decodes the origin");
    assert_eq!(origin.old_group_id, old_group_id);
    assert_eq!(origin.old_group_epoch, n(pred, "epoch") + 1, "old_group_epoch is the epoch the ReInit commit makes");
    assert_eq!(n(reinit, "ciphersuite"), 0x0020);
    ok("the ReInit's origin decodes under MDK and names the predecessor at epoch + 1");

    // The successor: OpenMLS verifies its tree; MDK's leaf-proof check on every member leaf.
    let succ = &v["successor"];
    assert_eq!(s(succ, "group_id"), s(reinit, "new_group_id"));
    assert_eq!(n(succ, "epoch"), 1);
    let new_suite = suite(n(reinit, "ciphersuite"));
    let new_group_id = h(succ, "group_id");
    let tree_in = RatchetTreeIn::tls_deserialize_exact(h(succ, "ratchet_tree")).expect("the successor's tree decodes");
    tree_in
        .clone()
        .into_verified(new_suite, &crypto, &GroupId::from_slice(&new_group_id))
        .expect("OpenMLS verifies the successor's tree");
    ok("the successor's Epoch-1 tree verifies under OpenMLS");

    let creator_index = n(succ, "creator_leaf_index") as u32;
    let old_scheme = old_suite.signature_algorithm();
    let mut seen_old = HashSet::new();
    let mut members = 0;
    for (index, leaf_in) in tree_in.full_leaves() {
        // Verified with the whole tree above, so reading it unchecked is safe.
        let leaf: LeafNode = leaf_in.clone().into_unchecked();
        let entry = reinit_entry(&leaf.extensions().iter().cloned().collect::<Vec<_>>());
        if index.u32() == creator_index {
            assert_eq!(leaf.signature_key().as_slice(), origin.primary_creator_signature_key.as_slice(), "the creator is the origin's key");
            assert!(entry.is_none(), "the creator carries no leaf proof");
            continue;
        }
        let proof = decode_reinit_leaf_proof_v1(&entry.expect("a member leaf carries a proof")).expect("MDK decodes the proof");
        let (old_key, old_identity) = old_leaves.get(&proof.old_leaf_index).expect("the proof names an old leaf");
        assert!(seen_old.insert(proof.old_leaf_index), "one proof per old leaf");
        assert_eq!(leaf.credential().serialized_content(), old_identity.as_slice(), "same account");
        let content = reinit_leaf_proof_sign_content(&ReInitLeafProofContentV1 {
            old_group_id: old_group_id.clone(),
            old_leaf_index: proof.old_leaf_index,
            old_leaf_signature_key: old_key.clone(),
            new_leaf_signature_key: leaf.signature_key().as_slice().to_vec(),
        })
        .expect("sign content");
        crypto
            .verify_signature(old_scheme, &content, old_key, &proof.predecessor_signature)
            .expect("the leaf proof verifies under the old leaf's key");
        assert!(offered_keys.contains(leaf.signature_key().as_slice()), "the member joined with its offered KeyPackage");
        members += 1;
    }
    assert_eq!(members, offered_keys.len());
    assert_eq!(seen_old.len() + 1, old_leaves.len(), "every old leaf but the creator's is proven once");
    ok(&format!("{members} successor member leaves: each MarmotReInitLeafV1 proof verifies as MDK checks it"));
    println!("MDK 0.24.0 accepts the ReInit in {path}");
}
