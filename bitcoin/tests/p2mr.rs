//! BIP-0360 pay-to-Merkle-root vectors.
//!
//! Data lives in `tests/data`, which is excluded when publishing.
//!
//! Spending vectors that fail signature checks or script execution are not asserted here.
//! This file checks control blocks and Merkle commitments.

use bitcoin::ext::*;
use bitcoin::hex::DisplayHex;
use bitcoin::taproot::{
    LeafVersion, P2mrBuilderError, P2mrControlBlock, P2mrControlBlockError, TapLeafHash,
    TapNodeHash, TaprootBuilder, TAPROOT_ANNEX_PREFIX,
};
use bitcoin::{
    encoding, hex, Address, AddressParams, AddressType, ScriptPubKeyBuf, TaprootLeafBuf,
    Transaction,
};

#[test]
fn bip360_example_address() {
    // BIP-0360 example. The witness program is a 32-byte Merkle root.
    const ADDRESS: &str = "bc1zzmv50jjgxxhww6ve4g5zpewrkjqhr06fyujpm20tuezdlxmfphcqfc80ve";
    let address = ADDRESS
        .parse::<Address<_>>()
        .unwrap()
        .require_network(AddressParams::MAINNET)
        .expect("mainnet");
    assert_eq!(address.address_type(), Some(AddressType::P2mr));
    assert!(address.to_string().starts_with("bc1z"));
    let program = address.witness_program().unwrap();
    let root = TapNodeHash::from_byte_array(program.program().as_bytes().try_into().unwrap());
    assert_eq!(Address::p2mr(root, AddressParams::MAINNET), address);
    assert!(address.script_pubkey().is_p2mr());
}

#[test]
fn p2mr_construction_vectors() {
    check_construction(include_str!("data/p2mr_construction.json"));
    check_construction(include_str!("data/p2mr_pqc_construction.json"));
}

#[test]
fn p2mr_spending_commitments() {
    // The depth-128 script tree is nested deeper than serde_json's default recursion limit.
    let data = json_value(include_str!("data/p2mr_spending.json"));
    assert_eq!(data["version"], 1);

    for group in data["scriptPathSpending"].as_array().unwrap() {
        let utxos = group["given"]["utxosSpent"].as_array().unwrap();
        for input in group["inputSpending"].as_array().unwrap() {
            let id = input["comment"].as_str().unwrap_or("spending input");
            let given = &input["given"];
            let intermediary = &input["intermediary"];
            let (info, leaves) = build_tree(&given["scriptTree"], id);
            let leaf_id = given["leafId"].as_u64().unwrap() as usize;
            let (script, version) = &leaves[leaf_id];

            let root = parse_hash(intermediary["merkleRoot"].as_str().unwrap());
            assert_eq!(info.merkle_root(), root, "{id}");
            assert_eq!(
                TapLeafHash::from_script(script, *version).to_string(),
                intermediary["leafHash"].as_str().unwrap(),
                "{id}"
            );

            let expected_cb =
                P2mrControlBlock::from_hex(intermediary["controlBlock"].as_str().unwrap()).unwrap();
            assert_eq!(expected_cb.leaf_version, *version, "{id}");
            assert!(expected_cb.verify_commitment(root, script), "{id}");
            assert!(
                info.control_blocks(&(script.clone(), *version)).contains(&expected_cb),
                "{id}"
            );

            let txin_index = given["txinIndex"].as_u64().unwrap() as usize;
            let spk = ScriptPubKeyBuf::from_hex_no_length_prefix(
                utxos[txin_index]["scriptPubKey"].as_str().unwrap(),
            )
            .unwrap();
            assert_eq!(spk, ScriptPubKeyBuf::new_p2mr(root), "{id}");
            assert!(spk.is_p2mr(), "{id}");

            let witness: Vec<Vec<u8>> = input["expected"]["witness"]
                .as_array()
                .unwrap()
                .iter()
                .map(|elem| hex::decode_to_vec(elem.as_str().unwrap()).unwrap())
                .collect();
            let (witness_script, witness_cb) = script_and_control_block(&witness);
            assert_eq!(
                witness_cb.to_lower_hex_string(),
                expected_cb.serialize().to_lower_hex_string(),
                "{id}"
            );
            let parsed = P2mrControlBlock::decode(witness_cb).unwrap();
            let witness_leaf = TaprootLeafBuf::from_bytes(witness_script.to_vec());
            assert!(parsed.verify_commitment(root, &witness_leaf), "{id}");
        }
    }

    const CONTROL_BLOCK_CASES: &[&str] = &[
        "p2mr_spend_tampered_merkle_path",
        "p2mr_spend_control_byte_low_bit_zero",
        "p2mr_spend_control_block_too_deep",
        "p2mr_spend_empty_control_block",
        "p2mr_spend_control_block_bad_length",
    ];
    // Signature and script-execution failures. Parsing them would not test a P2MR commitment.
    const OUT_OF_SCOPE: &[&str] = &[
        "p2mr_spend_invalid_signature",
        "p2mr_spend_single_witness_element",
        "p2mr_spend_two_elements_ending_in_annex",
        "p2mr_spend_empty_witness",
        "p2mr_spend_undefined_hash_type",
        "p2mr_spend_depth_zero_missing_signature",
    ];

    for case in data["invalidSpending"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        assert!(
            CONTROL_BLOCK_CASES.contains(&id) || OUT_OF_SCOPE.contains(&id),
            "unclassified invalid spending vector {id}"
        );
        if OUT_OF_SCOPE.contains(&id) {
            continue;
        }

        let raw = hex::decode_to_vec(case["given"]["rawTx"].as_str().unwrap()).unwrap();
        let tx = encoding::decode_from_slice::<Transaction>(&raw).unwrap();
        let witness = tx.inputs[0].witness.to_vec();
        let (_script, control_block) = script_and_control_block(&witness);
        let spk = ScriptPubKeyBuf::from_hex_no_length_prefix(
            case["given"]["utxoSpent"]["scriptPubKey"].as_str().unwrap(),
        )
        .unwrap();
        assert!(spk.is_p2mr(), "{id}");
        let root = TapNodeHash::from_byte_array(spk.as_bytes()[2..].try_into().unwrap());

        match id {
            "p2mr_spend_tampered_merkle_path" => {
                let parsed = P2mrControlBlock::decode(control_block).expect(id);
                let script = TaprootLeafBuf::from_bytes(_script.to_vec());
                assert!(!parsed.verify_commitment(root, &script), "{id}");
            }
            "p2mr_spend_control_byte_low_bit_zero" => match P2mrControlBlock::decode(control_block)
            {
                Err(P2mrControlBlockError::InvalidControlByte(error)) =>
                    assert_eq!(error.invalid_control_byte() & 1, 0, "{id}"),
                other => panic!("{id}: {other:?}"),
            },
            "p2mr_spend_control_block_too_deep"
            | "p2mr_spend_empty_control_block"
            | "p2mr_spend_control_block_bad_length" => {
                assert!(
                    matches!(
                        P2mrControlBlock::decode(control_block),
                        Err(P2mrControlBlockError::InvalidSize(_))
                    ),
                    "{id}"
                );
            }
            _ => unreachable!("classified above"),
        }
    }
}

fn check_construction(json: &str) {
    let data = json_value(json);
    assert_eq!(data["version"], 1);
    for vector in data["test_vectors"].as_array().unwrap() {
        let id = vector["id"].as_str().unwrap();
        let given = &vector["given"];
        let intermediary = &vector["intermediary"];
        let expected = &vector["expected"];

        if given.get("internalPubkey").is_some() {
            assert_eq!(expected["error"], "P2MR does not support internal pubkeys", "{id}");
            assert!(given["scriptTree"].is_null(), "{id}");
            // The vector's scriptPubKey is the rejected misuse, a tweaked key in a version 2
            // program. The reference runner checks the error and ignores that scriptPubKey.
            assert!(expected["scriptPubKey"].as_str().unwrap().starts_with("5220"), "{id}");
            let err = TaprootBuilder::new().finalize_p2mr().expect_err(id);
            assert!(matches!(err, P2mrBuilderError::EmptyTree), "{id}");
            assert_ne!(err.to_string(), "P2MR does not support internal pubkeys");
            continue;
        }

        if given["scriptTree"].is_null() {
            let err = TaprootBuilder::new().finalize_p2mr().expect_err(id);
            assert_eq!(err.to_string(), expected["error"].as_str().unwrap(), "{id}");
            assert!(
                intermediary.get("merkleRoot").map(|value| value.is_null()).unwrap_or(true),
                "{id}"
            );
            assert!(
                expected.get("scriptPubKey").map(|value| value.is_null()).unwrap_or(true),
                "{id}"
            );
            continue;
        }

        let (info, leaves) = build_tree(&given["scriptTree"], id);
        let root = parse_hash(intermediary["merkleRoot"].as_str().unwrap());
        assert_eq!(info.merkle_root(), root, "{id}");

        let leaf_hashes = intermediary["leafHashes"].as_array().unwrap();
        assert_eq!(leaf_hashes.len(), leaves.len(), "{id}");
        for (expected_hash, (script, version)) in leaf_hashes.iter().zip(&leaves) {
            assert_eq!(
                TapLeafHash::from_script(script, *version).to_string(),
                expected_hash.as_str().unwrap(),
                "{id}"
            );
        }

        let spk = ScriptPubKeyBuf::new_p2mr(root);
        let expected_spk =
            ScriptPubKeyBuf::from_hex_no_length_prefix(expected["scriptPubKey"].as_str().unwrap())
                .unwrap();
        assert_eq!(spk, expected_spk, "{id}");
        assert!(spk.is_p2mr(), "{id}");
        assert!(!spk.is_p2tr(), "{id}");

        let address = Address::p2mr(root, AddressParams::MAINNET);
        assert_eq!(address.to_string(), expected["bip350Address"].as_str().unwrap(), "{id}");
        assert_eq!(address.address_type(), Some(AddressType::P2mr), "{id}");

        let expected_blocks = expected["scriptPathControlBlocks"].as_array().unwrap();
        assert_eq!(expected_blocks.len(), leaves.len(), "{id}");
        for ((script, version), block_hex) in leaves.iter().zip(expected_blocks) {
            let block = P2mrControlBlock::from_hex(block_hex.as_str().unwrap()).expect(id);
            assert_eq!(block.leaf_version, *version, "{id}");
            assert!(block.verify_commitment(root, script), "{id}");
        }

        let mut derived: Vec<_> = info
            .all_control_blocks()
            .map(|block| block.serialize().to_lower_hex_string())
            .collect();
        let mut expected_hex: Vec<_> =
            expected_blocks.iter().map(|block| block.as_str().unwrap().to_string()).collect();
        derived.sort();
        expected_hex.sort();
        assert_eq!(derived, expected_hex, "{id}");
    }
}

fn build_tree(
    script_tree: &serde_json::Value,
    id: &str,
) -> (bitcoin::taproot::P2mrSpendInfo, Vec<(TaprootLeafBuf, LeafVersion)>) {
    let mut leaves = Vec::new();
    let builder = walk_tree(script_tree, TaprootBuilder::new(), &mut leaves, 0);
    let info = builder.finalize_p2mr().unwrap_or_else(|err| panic!("{id}: {err}"));
    (info, leaves)
}

fn walk_tree(
    value: &serde_json::Value,
    mut builder: TaprootBuilder,
    leaves: &mut Vec<(TaprootLeafBuf, LeafVersion)>,
    depth: u8,
) -> TaprootBuilder {
    if value.is_null() {
    } else if let Some(children) = value.as_array() {
        for child in children {
            builder = walk_tree(child, builder, leaves, depth + 1);
        }
    } else {
        let script =
            TaprootLeafBuf::from_hex_no_length_prefix(value["script"].as_str().unwrap()).unwrap();
        let version =
            LeafVersion::from_consensus(value["leafVersion"].as_u64().unwrap() as u8).unwrap();
        leaves.push((script.clone(), version));
        builder = builder.add_leaf_with_ver(depth, script, version).unwrap();
    }
    builder
}

fn json_value(json: &str) -> serde_json::Value {
    let mut deserializer = serde_json::Deserializer::from_str(json);
    deserializer.disable_recursion_limit();
    serde::Deserialize::deserialize(&mut deserializer).expect("JSON was not well-formatted")
}

fn parse_hash(hex_str: &str) -> TapNodeHash {
    let bytes = hex::decode_to_vec(hex_str).unwrap();
    TapNodeHash::from_byte_array(bytes.try_into().unwrap())
}

/// Splits a P2MR witness into the leaf script and the control block.
///
/// When the witness has at least three elements and the last one starts with the annex prefix,
/// that last element is the annex and the control block is the element before it.
fn script_and_control_block(witness: &[Vec<u8>]) -> (&[u8], &[u8]) {
    assert!(witness.len() >= 2, "P2MR witness needs a script and a control block");
    let annex =
        witness.len() >= 3 && witness.last().unwrap().first() == Some(&TAPROOT_ANNEX_PREFIX);
    let end = if annex { witness.len() - 1 } else { witness.len() };
    (&witness[end - 2], &witness[end - 1])
}
