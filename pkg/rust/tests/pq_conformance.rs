// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

//! Cross-language Go/Rust conformance and fail-closed verification tests for
//! versioned ML-DSA-65 PQ Quasar votes, QuorumCerts (v4), Corona threshold
//! finality certificates, historical BLS12-381 preservation, independent
//! consensus keys, and strict X-Wing exclusion.

use blst::min_pk::SecretKey as BlsSecretKey;
use lux_consensus::cert::{NodeId, QuorumCert, ValidatorSet, Vote, DST};
use lux_consensus::finality::{canonical_vote_message, Finality, Position};
use lux_consensus::pq::{
    canonical_corona_message, canonical_pq_vote_message, read_pq_vote_message, verify_pq_pop,
    verify_versioned_weighted, CoronaThresholdCert, CoronaVerifier, PqActivationPolicy,
    PqCertError, PqQuorumCert, PqSignedVote, PqSigningKey, PqSuite, PqTally, PqValidatorSet,
    PqVote, CORONA_CERT_MAGIC, CORONA_THRESHOLD_MESSAGE_LEN, PQ_VOTE_MESSAGE_LEN, PQ_VOTE_TAG,
    QUORUM_CERT_VERSION_PQ,
};
use lux_consensus::sha256;

const CHAIN: [u8; 32] = [0x42; 32];

fn make_independent_committee(
    chain: [u8; 32],
    weights: &[u64],
) -> (Vec<NodeId>, Vec<PqSigningKey>, Vec<BlsSecretKey>, PqValidatorSet, ValidatorSet) {
    let mut nodes: Vec<NodeId> = (0..weights.len())
        .map(|i| {
            // Distinct P2P NodeIDs, independent from ML-DSA-65 consensus keys!
            let mut n = [0u8; 20];
            n[0] = (i as u8) + 1;
            n[19] = 0xa0 + (i as u8);
            n
        })
        .collect();
    nodes.sort();

    let mut pq_keys = Vec::with_capacity(weights.len());
    let mut bls_keys = Vec::with_capacity(weights.len());
    let mut pq_set = PqValidatorSet::new();
    let mut bls_set = ValidatorSet::new();

    for (i, (&node, &weight)) in nodes.iter().zip(weights.iter()).enumerate() {
        let pq_sk = PqSigningKey::from_seed_bytes(&[(i as u8) + 11; 32]);
        let pop = pq_sk.sign_pop(&chain, &node).expect("sign_pop");
        verify_pq_pop(&chain, &node, pq_sk.public_key(), &pop).expect("verify_pq_pop");
        pq_set
            .insert_with_pop(&chain, node, weight, pq_sk.public_key(), &pop)
            .expect("insert_with_pop");

        // Cross-chain replay of ML-DSA-65 PoP MUST be refused.
        let mut wrong_chain = chain;
        wrong_chain[0] ^= 0xff;
        assert_eq!(
            verify_pq_pop(&wrong_chain, &node, pq_sk.public_key(), &pop),
            Err(PqCertError::PopInvalid)
        );

        let bls_sk = BlsSecretKey::key_gen(&[(i as u8) + 31; 32], &[]).expect("bls keygen");
        let bls_pk = bls_sk.sk_to_pk().compress();
        let bls_pop = lux_consensus::pop::sign(&bls_sk, &node, &bls_pk);
        bls_set.insert(node, weight, &bls_pk, &bls_pop).expect("bls insert");

        pq_keys.push(pq_sk);
        bls_keys.push(bls_sk);
    }

    (nodes, pq_keys, bls_keys, pq_set, bls_set)
}

#[test]
fn go_rust_cross_language_pq_and_corona_vectors_match_byte_for_byte() {
    // Exact same Position used in Go `engine/chain/cert_pq_test.go::TestCrossClientDeterministicPQVector`.
    let pos = Position {
        chain_id: [0x11; 32],
        height: 42,
        round: 0,
        block_id: [0x22; 32],
        parent_id: [0x33; 32],
        canonical_id: [0x44; 32],
        parent_canonical_id: [0x55; 32],
        execution_state_root: [0x66; 32],
        payload_root: [0x77; 32],
        validator_set_root: [0x88; 32],
    };

    let pq_msg = canonical_pq_vote_message(&pos, true);
    assert_eq!(pq_msg.len(), PQ_VOTE_MESSAGE_LEN);
    assert_eq!(&pq_msg[..PQ_VOTE_TAG.len()], PQ_VOTE_TAG);
    assert_eq!(
        hex::encode(sha256(&pq_msg)),
        "7f94f5b8ec4e6097f0573373a12983819e2fb5285debd15a4dad60c44525a819",
        "Rust canonical_pq_vote_message must match Go CanonicalPQVoteMessage byte-for-byte"
    );

    let corona_msg = canonical_corona_message(&pos);
    assert_eq!(corona_msg.len(), CORONA_THRESHOLD_MESSAGE_LEN);
    assert_eq!(
        hex::encode(sha256(&corona_msg)),
        "118b83676d7ec072aabe0ca78c8c3ff753ac949e76c64548ad0630baf22b64e4",
        "Rust canonical_corona_message must match Go CanonicalCoronaMessage byte-for-byte"
    );

    let signers = [[0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        [0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        [0x03, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        [0x04, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]];
    let mut corona_sig = CORONA_CERT_MAGIC.to_vec();
    corona_sig.extend_from_slice(&[0x00, 0x01, 0xca, 0xfe]);
    let cert = CoronaThresholdCert::assemble(Finality::Quasar, pos, 3, &signers, &corona_sig)
        .expect("assemble corona cert");
    let wire = cert.encode();
    assert_eq!(
        hex::encode(sha256(&wire)),
        "bb77753ded15c0502ddf306f6ba63c9a955a0f2a316c010494db521b6b569dd4",
        "Rust CoronaThresholdCert::encode must match Go MarshalBinary byte-for-byte"
    );
    assert_eq!(CoronaThresholdCert::decode(&wire).expect("decode"), cert);
}

#[test]
fn five_validator_pq_quasar_four_of_five_passes_and_all_adversarial_cases_fail_closed() {
    let (nodes, pq_keys, bls_keys, pq_set, _bls_set) =
        make_independent_committee(CHAIN, &[1, 1, 1, 1, 1]);
    let pos = Position {
        chain_id: CHAIN,
        height: 100,
        round: 0,
        block_id: [0xaa; 32],
        parent_id: [0x99; 32],
        canonical_id: [0xaa; 32],
        parent_canonical_id: [0x99; 32],
        execution_state_root: [0xee; 32],
        payload_root: [0x77; 32],
        validator_set_root: pq_set.root(),
    };

    // 3 of 5 fails closed.
    let mut tally = PqTally::new(pos.clone(), Finality::Quasar, 1).expect("tally");
    for i in 0..3 {
        let v = PqSignedVote::sign(&pq_keys[i], nodes[i], pos.clone(), true).expect("sign");
        assert!(tally.add(&v, &pq_set).expect("add"));
    }
    assert!(matches!(
        tally.cert(&pq_set),
        Err(PqCertError::BelowThreshold { have: 3, need: 4 })
    ));

    // 4 of 5 passes.
    let v4 = PqSignedVote::sign(&pq_keys[3], nodes[3], pos.clone(), true).expect("sign");
    assert!(tally.add(&v4, &pq_set).expect("add"));
    let cert = tally.cert(&pq_set).expect("4/5 cert");
    assert_eq!(cert.version, QUORUM_CERT_VERSION_PQ);
    assert_eq!(cert.threshold, 4);
    cert.verify(&pq_set, Some(CHAIN)).expect("verify");

    // Wire round-trip
    let wire = cert.encode();
    let decoded = PqQuorumCert::decode(&wire).expect("decode");
    assert_eq!(decoded, cert);

    // Tampered ML-DSA-65 signature fails closed.
    let mut tampered = cert.clone();
    tampered.votes[1].signature[42] ^= 0xff;
    assert_eq!(tampered.verify(&pq_set, Some(CHAIN)), Err(PqCertError::SigInvalid(1)));

    // Duplicate voter fails closed.
    let mut dup = cert.clone();
    dup.votes.push(dup.votes[3].clone());
    assert_eq!(dup.verify(&pq_set, Some(CHAIN)), Err(PqCertError::DuplicateVoter(nodes[3])));

    // Out-of-order voters fail closed.
    let mut unordered = cert.clone();
    unordered.votes.swap(0, 1);
    assert_eq!(
        unordered.verify(&pq_set, Some(CHAIN)),
        Err(PqCertError::NotStrictlyIncreasing(1))
    );

    // Classical 96-byte BLS signature fails closed.
    let mut classical_sig = cert.clone();
    classical_sig.votes[0].signature = vec![0xab; 96];
    assert_eq!(
        classical_sig.verify(&pq_set, Some(CHAIN)),
        Err(PqCertError::ClassicalRejected(0))
    );

    // Classical v3 BLS wire cert fails closed.
    let bls_msg = canonical_vote_message(&pos, true);
    let bls_votes: Vec<Vote> = (0..4)
        .map(|i| Vote {
            node_id: nodes[i],
            accept: true,
            signature: bls_keys[i].sign(&bls_msg, DST, &[]).compress().to_vec(),
        })
        .collect();
    let legacy_cert = QuorumCert::assemble(Finality::Quasar, pos.clone(), 4, &bls_votes).unwrap();
    assert_eq!(PqQuorumCert::from_wire_cert(&legacy_cert), Err(PqCertError::ClassicalRejected(0)));

    // Reject legacy v2 BLS message in read_pq_vote_message.
    assert!(read_pq_vote_message(&bls_msg).is_err());

    // Skewed stake: exact 2/3 stake (200/300 with 3/4 signers) fails closed.
    let (nodes4, pq_keys4, _, pq_set4, _) =
        make_independent_committee(CHAIN, &[100, 50, 50, 100]);
    let pos4 = Position { validator_set_root: pq_set4.root(), ..pos };
    let votes3: Vec<PqVote> = (0..3)
        .map(|i| PqSignedVote::sign(&pq_keys4[i], nodes4[i], pos4.clone(), true).unwrap().record())
        .collect();
    let exact = PqQuorumCert::assemble(Finality::Quasar, pos4, 3, &votes3).unwrap();
    assert!(matches!(
        exact.verify(&pq_set4, Some(CHAIN)),
        Err(PqCertError::StakeBelowSupermajority { voted: 200, total: 300, need_above: 200 })
    ));
}

#[test]
fn versioned_activation_preserves_historical_bls_and_enforces_post_upgrade_pq() {
    let (nodes, pq_keys, bls_keys, pq_set, bls_set) =
        make_independent_committee(CHAIN, &[1, 1, 1, 1, 1]);
    let policy = PqActivationPolicy::upgrade_at(1_083_571);

    // Pre-upgrade height: historical BLS12-381 v3 verifies.
    let pre_pos = Position {
        chain_id: CHAIN,
        height: 1_083_570,
        canonical_id: [0x10; 32],
        parent_canonical_id: [0x09; 32],
        execution_state_root: [0x20; 32],
        ..Default::default()
    };
    let pre_msg = canonical_vote_message(&pre_pos, true);
    let pre_votes: Vec<Vote> = (0..4)
        .map(|i| Vote {
            node_id: nodes[i],
            accept: true,
            signature: bls_keys[i].sign(&pre_msg, DST, &[]).compress().to_vec(),
        })
        .collect();
    let pre_cert = QuorumCert::assemble(Finality::Quasar, pre_pos.clone(), 4, &pre_votes).unwrap();
    verify_versioned_weighted(
        &pre_cert,
        policy,
        CHAIN,
        Some((&bls_set, &bls_set)),
        Some(&pq_set),
        1,
    )
    .expect("historical BLS cert before activation must verify");

    // Post-upgrade height: classical BLS v3 REJECTED, pure ML-DSA-65 v4 VERIFIES.
    let post_pos = Position { height: 1_083_571, validator_set_root: pq_set.root(), ..pre_pos };
    let post_bls_msg = canonical_vote_message(&post_pos, true);
    let post_bls_votes: Vec<Vote> = (0..4)
        .map(|i| Vote {
            node_id: nodes[i],
            accept: true,
            signature: bls_keys[i].sign(&post_bls_msg, DST, &[]).compress().to_vec(),
        })
        .collect();
    let post_bls_cert =
        QuorumCert::assemble(Finality::Quasar, post_pos.clone(), 4, &post_bls_votes).unwrap();
    assert_eq!(
        verify_versioned_weighted(
            &post_bls_cert,
            policy,
            CHAIN,
            Some((&bls_set, &bls_set)),
            Some(&pq_set),
            1,
        ),
        Err(PqCertError::ClassicalRejected(0))
    );

    let post_pq_votes: Vec<PqVote> = (0..4)
        .map(|i| PqSignedVote::sign(&pq_keys[i], nodes[i], post_pos.clone(), true).unwrap().record())
        .collect();
    let post_pq_cert =
        PqQuorumCert::assemble(Finality::Quasar, post_pos, 4, &post_pq_votes).unwrap().to_wire_cert();
    verify_versioned_weighted(
        &post_pq_cert,
        policy,
        CHAIN,
        Some((&bls_set, &bls_set)),
        Some(&pq_set),
        1,
    )
    .expect("post-upgrade ML-DSA-65 cert must verify");

    // Held policy keeps production activation off and historical BLS active.
    assert!(!PqActivationPolicy::held().is_pq_active(u64::MAX));
    verify_versioned_weighted(
        &pre_cert,
        PqActivationPolicy::held(),
        CHAIN,
        Some((&bls_set, &bls_set)),
        Some(&pq_set),
        1,
    )
    .expect("held policy verifies historical BLS");
}

#[test]
fn strict_pq_suite_excludes_xwing_and_classical_bls() {
    assert_eq!(PqSuite::MlDsa65.validate_strict_pq(), Ok(()));
    assert_eq!(PqSuite::Corona.validate_strict_pq(), Ok(()));
    assert_eq!(PqSuite::XWing.validate_strict_pq(), Err(PqCertError::XWingExcluded));
    assert_eq!(
        PqSuite::HistoricalBls12381.validate_strict_pq(),
        Err(PqCertError::ClassicalRejected(0))
    );
}

struct MockCoronaVerifier(Vec<u8>);
impl CoronaVerifier for MockCoronaVerifier {
    fn verify_corona(&self, msg: &[u8], signers: &[NodeId], sig: &[u8], _epoch: u64) -> bool {
        msg.len() == CORONA_THRESHOLD_MESSAGE_LEN && signers.len() == 4 && sig == self.0
    }
}

#[test]
fn corona_threshold_cert_verifies_weighted_and_fails_closed() {
    let (nodes, _, _, pq_set, _) = make_independent_committee(CHAIN, &[1, 1, 1, 1, 1]);
    let pos = Position {
        chain_id: CHAIN,
        height: 200,
        canonical_id: [0xcc; 32],
        parent_canonical_id: [0xbb; 32],
        execution_state_root: [0xdd; 32],
        validator_set_root: pq_set.root(),
        ..Default::default()
    };
    let mut sig = CORONA_CERT_MAGIC.to_vec();
    sig.extend_from_slice(&[0x00, 0x01, 0xde, 0xad, 0xbe, 0xef]);
    let cert = CoronaThresholdCert::assemble(Finality::Quasar, pos, 4, &nodes[..4], &sig).unwrap();
    let wire = cert.encode();
    let decoded = CoronaThresholdCert::decode(&wire).unwrap();
    decoded.verify_weighted(CHAIN, &MockCoronaVerifier(sig), &pq_set, 1).expect("corona verify");

    // Trailing byte rejected.
    let mut bad = wire;
    bad.push(0);
    assert!(CoronaThresholdCert::decode(&bad).is_err());
}
