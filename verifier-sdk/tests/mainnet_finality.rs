//! Mainnet-scale SIMD-0772 Two-Epoch Quantum Finality integration tests & benchmarks.
//!
//! Uses `tests/fixtures/mainnet.json` (real Solana mainnet-beta epoch 1124 snapshot,
//! 690 staked validators, real ties) and real FIPS 204 ML-DSA-44 keys/signatures
//! verified by `blueshift-gg/solana-ml-dsa`.

use pq_vote_verifier_sdk::costs::{MainnetCostEstimate, SYNC_BATCH_SIZE};
use pq_vote_verifier_sdk::crypto::{
    ML_DSA_44_SK_LEN, keygen_from_seed, prepare_key, sign_pop, sign_vote, verify_pop,
    verify_with_fips204,
};
use pq_vote_verifier_sdk::finality::{
    EpochInputs, EquivocationDetector, FinalityError, FinalityTracker, FinalityVote,
    detect_equivocations, meets_slow_quorum, verify_two_epoch_finality,
    verify_two_epoch_finality_prepared, verify_two_epoch_finality_report,
};
use pq_vote_verifier_sdk::instructions::pop_message;
use pq_vote_verifier_sdk::state::{
    EpochSnapshot, EpochStakes, SNAPSHOT_FLAG_AG_FAST_80, SNAPSHOT_FLAG_AG_SLOW_60,
    SNAPSHOT_FLAG_COMPLETE, SNAPSHOT_FLAG_SUPERMAJORITY_67, Threshold,
};
use pq_vote_verifier_sdk::{ML_DSA_44_PK_LEN, SIMD_0772_POP_CONTEXT, sha256};
use solana_ml_dsa::ml_dsa_44::PreparedVerifyingKey;
use solana_pubkey::Pubkey;
use std::collections::{BTreeMap, HashMap};
use std::time::Instant;

struct MainnetFixture {
    epoch: u64,
    entries: Vec<([u8; 32], u64)>,
    total_stake: u64,
    epoch_stakes: EpochStakes,
}

fn load_mainnet_fixture() -> MainnetFixture {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/mainnet.json");
    let raw = std::fs::read_to_string(path).expect("read mainnet.json");
    let json: serde_json::Value = serde_json::from_str(&raw).expect("parse mainnet.json");
    let epoch = json["epoch"].as_u64().expect("epoch");
    let mut entries: Vec<([u8; 32], u64)> = json["staked"]
        .as_array()
        .expect("staked array")
        .iter()
        .map(|e| {
            let pk: Pubkey = e[0].as_str().unwrap().parse().unwrap();
            let stake = e[1].as_u64().unwrap();
            (pk.to_bytes(), stake)
        })
        .collect();
    let epoch_stakes = EpochStakes::from_stakes(epoch, entries.clone());
    // Canonical order matches epoch_stakes
    entries = epoch_stakes
        .addresses
        .iter()
        .copied()
        .zip(epoch_stakes.stakes.iter().copied())
        .collect();
    let total_stake = epoch_stakes.total_stake;
    MainnetFixture {
        epoch,
        entries,
        total_stake,
        epoch_stakes,
    }
}

fn det_keypair(index: usize, tag: u8) -> ([u8; ML_DSA_44_PK_LEN], [u8; ML_DSA_44_SK_LEN]) {
    let mut seed = [0u8; 32];
    seed[0..8].copy_from_slice(&(index as u64).to_le_bytes());
    seed[8] = tag;
    seed[31] = 0x72;
    keygen_from_seed(&seed)
}

fn make_votes(
    indices: &[usize],
    entries: &[([u8; 32], u64)],
    sks: &HashMap<usize, [u8; ML_DSA_44_SK_LEN]>,
    slot: u64,
    block_id: [u8; 32],
) -> Vec<FinalityVote> {
    indices
        .iter()
        .map(|&i| {
            let sk = sks.get(&i).expect("secret key for index");
            let sig = sign_vote(sk, slot, &block_id).expect("sign vote");
            FinalityVote {
                vote_account: entries[i].0,
                slot,
                block_id,
                signature: sig,
            }
        })
        .collect()
}

fn build_keys(
    count: usize,
    entries: &[([u8; 32], u64)],
    tag: u8,
) -> (
    BTreeMap<[u8; 32], [u8; ML_DSA_44_PK_LEN]>,
    HashMap<usize, [u8; ML_DSA_44_SK_LEN]>,
) {
    let mut pks = BTreeMap::new();
    let mut sks = HashMap::new();
    for i in 0..count.min(entries.len()) {
        let (pk, sk) = det_keypair(i, tag);
        pks.insert(entries[i].0, pk);
        sks.insert(i, sk);
    }
    (pks, sks)
}

/// Apply realistic ~9% stake turnover between epoch E and E+1 while preserving
/// exact total stake (moving ~9% of stake out of the top quorum validators into
/// smaller tail validators).
fn churned_stakes_e1(
    entries_e: &[([u8; 32], u64)],
    quorum_count: usize,
) -> BTreeMap<[u8; 32], u64> {
    let mut stakes: BTreeMap<[u8; 32], u64> = entries_e.iter().copied().collect();
    let tail_start = quorum_count;
    let tail_len = entries_e.len() - tail_start;
    let mut moved: u64 = 0;

    // Move ~9% out of each validator in the top quorum slice
    for (addr, stake) in entries_e.iter().take(quorum_count) {
        let delta = stake * 9 / 100;
        *stakes.get_mut(addr).unwrap() -= delta;
        moved += delta;
    }
    // Redistribute moved stake across tail validators
    let share = moved / tail_len as u64;
    let rem = moved % tail_len as u64;
    for (offset, (addr, _)) in entries_e[tail_start..].iter().enumerate() {
        *stakes.get_mut(addr).unwrap() += share + if offset == 0 { rem } else { 0 };
    }
    stakes
}

#[test]
fn mainnet_fixture_roundtrip_and_thresholds() {
    let f = load_mainnet_fixture();
    assert!(f.entries.len() >= 680, "expected ~690 mainnet validators");

    // Round-trip encode/decode EpochStakes
    let encoded = f.epoch_stakes.encode();
    let decoded = EpochStakes::decode(&encoded).unwrap();
    assert_eq!(decoded, f.epoch_stakes);

    let slow_n = decoded.threshold_index(Threshold::AlpenglowSlow) + 1;
    let sm_n = decoded.threshold_index(Threshold::Supermajority) + 1;
    let fast_n = decoded.threshold_index(Threshold::AlpenglowFast) + 1;
    let ties = (1..f.entries.len())
        .filter(|&i| f.entries[i - 1].1 == f.entries[i].1)
        .count();

    println!(
        "Mainnet epoch {}: {} validators, total {:.2} SOL, {} adjacent stake ties",
        f.epoch,
        f.entries.len(),
        f.total_stake as f64 / 1e9,
        ties
    );
    println!("  60% (AlpenglowSlow):  top {slow_n} validators");
    println!("  >2/3 (Supermajority): top {sm_n} validators");
    println!("  80% (AlpenglowFast):  top {fast_n} validators");

    assert!(ties > 0, "fixture should contain real stake ties");
    assert!(Threshold::AlpenglowSlow.is_met(decoded.stakes[..slow_n].iter().sum(), f.total_stake));
    assert!(!Threshold::AlpenglowSlow.is_met(decoded.stakes[..slow_n - 1].iter().sum(), f.total_stake));
    assert!(Threshold::Supermajority.is_met(decoded.stakes[..sm_n].iter().sum(), f.total_stake));
    assert!(Threshold::AlpenglowFast.is_met(decoded.stakes[..fast_n].iter().sum(), f.total_stake));
}

#[test]
fn two_epoch_churn_60_vs_59_rejects_and_60_vs_60_passes() {
    let f = load_mainnet_fixture();
    let slow_n = f.epoch_stakes.threshold_index(Threshold::AlpenglowSlow) + 1;

    // Build E+1 with ~9% churn moved out of the top `slow_n` validators into tail validators
    let stakes_e: BTreeMap<[u8; 32], u64> = f.entries.iter().copied().collect();
    let stakes_e1 = churned_stakes_e1(&f.entries, slow_n);
    assert_eq!(
        stakes_e.values().sum::<u64>(),
        stakes_e1.values().sum::<u64>(),
        "churn preserves total stake"
    );

    // Find smallest prefix K > slow_n such that top K validators meet >= 60% in E+1 too.
    let mut cum_e = 0u64;
    let mut cum_e1 = 0u64;
    let mut need_both = 0usize;
    let mut borderline_reject = 0usize;
    for (i, (addr, s_e)) in f.entries.iter().enumerate() {
        cum_e += *s_e;
        cum_e1 += stakes_e1[addr];
        let ok_e = meets_slow_quorum(cum_e, f.total_stake);
        let ok_e1 = meets_slow_quorum(cum_e1, f.total_stake);
        if ok_e && !ok_e1 {
            borderline_reject = i + 1;
        }
        if ok_e && ok_e1 {
            need_both = i + 1;
            break;
        }
    }
    assert!(
        borderline_reject >= slow_n && need_both > borderline_reject,
        "expected churn to push top quorum below 60% in E+1 (borderline={borderline_reject}, need_both={need_both})"
    );

    let (pks, sks) = build_keys(need_both, &f.entries, 1);
    let epoch_e = EpochInputs::new(f.epoch, stakes_e, pks.clone());
    let epoch_e1 = EpochInputs::new(f.epoch + 1, stakes_e1, pks);

    // Verify PoP interop on validator #0 with both solana-ml-dsa and fips204
    let pop_sig = sign_pop(&sks[&0], &epoch_e.keys[&f.entries[0].0], &f.entries[0].0).unwrap();
    verify_pop(&epoch_e.keys[&f.entries[0].0], &f.entries[0].0, &pop_sig).unwrap();
    let pop_msg = pop_message(&f.entries[0].0, &epoch_e.keys[&f.entries[0].0]);
    verify_with_fips204(&epoch_e.keys[&f.entries[0].0], &pop_msg, SIMD_0772_POP_CONTEXT, &pop_sig)
        .unwrap();

    let slot = 485_000_000u64;
    let block_id = [0xA5u8; 32];

    // Case 1: >= 60% in E, < 60% in E+1 -> MUST REJECT
    let reject_indices: Vec<usize> = (0..borderline_reject).collect();
    let reject_votes = make_votes(&reject_indices, &f.entries, &sks, slot, block_id);
    let err = verify_two_epoch_finality(slot, block_id, &epoch_e, &epoch_e1, &reject_votes)
        .expect_err("must reject when E+1 < 60%");
    match err {
        FinalityError::InsufficientStake(r) => {
            let pct_e = r.admitted_stake_e as f64 / r.total_stake_e as f64 * 100.0;
            let pct_e1 = r.admitted_stake_e1 as f64 / r.total_stake_e1 as f64 * 100.0;
            println!(
                "Churn REJECT verified (top {borderline_reject} validators): E={pct_e:.2}% (pass), E+1={pct_e1:.2}% (fail)"
            );
            assert!(r.meets_threshold_e);
            assert!(!r.meets_threshold_e1);
            assert!(!r.finalized);
        }
        other => panic!("unexpected error: {other}"),
    }

    // Case 2: >= 60% in BOTH E and E+1 -> MUST PASS
    let pass_indices: Vec<usize> = (0..need_both).collect();
    let pass_votes = make_votes(&pass_indices, &f.entries, &sks, slot, block_id);
    let ok = verify_two_epoch_finality(slot, block_id, &epoch_e, &epoch_e1, &pass_votes)
        .expect("must pass when both E and E+1 >= 60%");
    let r = ok.report;
    println!(
        "Churn PASS verified (top {need_both} validators): E={:.2}%, E+1={:.2}%",
        r.admitted_stake_e as f64 / r.total_stake_e as f64 * 100.0,
        r.admitted_stake_e1 as f64 / r.total_stake_e1 as f64 * 100.0
    );
    assert!(r.finalized);
    assert_eq!(r.admitted_voters.len(), need_both);
}

#[test]
fn duplicate_signer_deduped_and_cannot_inflate_quorum() {
    let f = load_mainnet_fixture();
    let slow_n = f.epoch_stakes.threshold_index(Threshold::AlpenglowSlow) + 1;
    let sub_quorum = slow_n - 1;
    let stakes: BTreeMap<[u8; 32], u64> = f.entries.iter().copied().collect();
    let (pks, sks) = build_keys(slow_n, &f.entries, 2);

    let epoch_e = EpochInputs::new(f.epoch, stakes.clone(), pks.clone());
    let epoch_e1 = EpochInputs::new(f.epoch + 1, stakes, pks);

    let slot = 485_000_010u64;
    let block_id = [0x12u8; 32];

    let indices: Vec<usize> = (0..sub_quorum).collect();
    let mut votes = make_votes(&indices, &f.entries, &sks, slot, block_id);
    // Duplicate top 5 validators' valid votes
    let dups = votes[..5].to_vec();
    votes.extend(dups);

    let report =
        verify_two_epoch_finality_report(slot, block_id, &epoch_e, &epoch_e1, &votes).unwrap();
    assert_eq!(report.duplicate_votes_ignored, 5);
    assert_eq!(report.admitted_voters.len(), sub_quorum);
    assert!(!report.finalized, "duplicates must never push sub-quorum past 60%");
    println!(
        "Duplicate signer test: {} duplicates ignored, admitted={}/{} (rejected as expected)",
        report.duplicate_votes_ignored,
        report.admitted_voters.len(),
        slow_n
    );
}

#[test]
fn shared_ml_dsa_key_excludes_both_vote_accounts() {
    let f = load_mainnet_fixture();
    let slow_n = f.epoch_stakes.threshold_index(Threshold::AlpenglowSlow) + 1;
    let stakes: BTreeMap<[u8; 32], u64> = f.entries.iter().copied().collect();
    let (mut pks, sks) = build_keys(slow_n, &f.entries, 3);

    // Force validator 1 to share validator 0's exact ML-DSA-44 public key.
    let shared_pk = pks[&f.entries[0].0];
    pks.insert(f.entries[1].0, shared_pk);

    let epoch_e = EpochInputs::new(f.epoch, stakes.clone(), pks.clone());
    let epoch_e1 = EpochInputs::new(f.epoch + 1, stakes, pks);

    let slot = 485_000_020u64;
    let block_id = [0x34u8; 32];

    // Sign with validator 0's key for both validator 0 and validator 1 (and all others).
    let mut votes = make_votes(&(0..slow_n).collect::<Vec<_>>(), &f.entries, &sks, slot, block_id);
    votes[1].signature = sign_vote(&sks[&0], slot, &block_id).unwrap();

    let report =
        verify_two_epoch_finality_report(slot, block_id, &epoch_e, &epoch_e1, &votes).unwrap();
    assert!(report.excluded_shared_keys.contains(&f.entries[0].0));
    assert!(report.excluded_shared_keys.contains(&f.entries[1].0));
    assert!(!report.admitted_voters.contains(&f.entries[0].0));
    assert!(!report.admitted_voters.contains(&f.entries[1].0));
    assert_eq!(report.admitted_voters.len(), slow_n - 2);
    assert!(!report.finalized, "excluding both top validators drops quorum below 60%");

    // Cross-epoch shared key: A holds K in E, B holds K in E+1 -> BOTH excluded
    let (pks_e, _) = build_keys(slow_n, &f.entries, 4);
    let (mut pks_e1, _) = build_keys(slow_n, &f.entries, 5);
    pks_e1.insert(f.entries[1].0, pks_e[&f.entries[0].0]);
    let ee = EpochInputs::new(f.epoch, epoch_e.stakes.clone(), pks_e);
    let ee1 = EpochInputs::new(f.epoch + 1, epoch_e1.stakes.clone(), pks_e1);
    let cross_excluded = pq_vote_verifier_sdk::finality::find_shared_key_exclusions(&ee, &ee1);
    assert!(cross_excluded.contains(&f.entries[0].0));
    assert!(cross_excluded.contains(&f.entries[1].0));
    println!(
        "Shared key test: both same-epoch and cross-epoch collisions excluded BOTH accounts"
    );
}

#[test]
fn epoch_gap_continuity_halt_and_late_unblock() {
    let mut tracker = FinalityTracker::new(1124);
    assert_eq!(tracker.highest_continuous_epoch(), None);

    // Proof for E=1124 arrives -> advances to 1124
    let h = tracker.record_epoch_proof(1124, 1000, [1u8; 32]).unwrap();
    assert_eq!(h, Some(1124));
    assert!(tracker.is_epoch_finalized(1124));

    // Proof for E=1126 arrives while E=1125 is MISSING -> withheld at 1124!
    let h = tracker.record_epoch_proof(1126, 3000, [3u8; 32]).unwrap();
    assert_eq!(h, Some(1124));
    assert!(!tracker.is_epoch_finalized(1125));
    assert!(!tracker.is_epoch_finalized(1126));
    assert_eq!(tracker.missing_epochs(), vec![1125]);

    // Conflicting proof for already-proven epoch 1124 -> rejected
    let conflict = tracker.record_epoch_proof(1124, 1000, [9u8; 32]);
    assert!(matches!(conflict, Err(FinalityError::ConflictingEpochProof { .. })));

    // Late arrival of E=1125 -> unblocks continuity straight to 1126!
    let h = tracker.record_epoch_proof(1125, 2000, [2u8; 32]).unwrap();
    assert_eq!(h, Some(1126));
    assert!(tracker.is_epoch_finalized(1125));
    assert!(tracker.is_epoch_finalized(1126));
    assert!(tracker.missing_epochs().is_empty());
    println!("Continuity halt test: 1124 -> stuck at 1124 (gap [1125]) -> late 1125 -> 1126");
}

#[test]
fn equivocation_detection_and_snapshot_binding() {
    let f = load_mainnet_fixture();
    let slow_n = f.epoch_stakes.threshold_index(Threshold::AlpenglowSlow) + 1;
    let stakes: BTreeMap<[u8; 32], u64> = f.entries.iter().copied().collect();
    let (pks, sks) = build_keys(slow_n, &f.entries, 6);

    let slot = 485_000_030u64;
    let block_a = [0xAAu8; 32];
    let block_b = [0xBBu8; 32];

    let mut votes = make_votes(&(0..slow_n).collect::<Vec<_>>(), &f.entries, &sks, slot, block_a);
    // Validator 0 validly double-signs block_b at the same slot.
    let equiv_sig = sign_vote(&sks[&0], slot, &block_b).unwrap();
    votes.push(FinalityVote {
        vote_account: f.entries[0].0,
        slot,
        block_id: block_b,
        signature: equiv_sig,
    });

    // Forged conflicting vote from validator 1 must NOT trigger equivocation.
    let mut forged_sig = votes[1].signature;
    forged_sig[10] ^= 0xFF;
    votes.push(FinalityVote {
        vote_account: f.entries[1].0,
        slot,
        block_id: block_b,
        signature: forged_sig,
    });

    // Standalone EquivocationDetector check
    let proofs = detect_equivocations(&votes, &pks);
    assert_eq!(proofs.len(), 1);
    assert_eq!(proofs[0].vote_account, f.entries[0].0);
    assert!(proofs[0].verify(&pks[&f.entries[0].0]));

    let mut det = EquivocationDetector::new();
    assert!(det.observe(&votes[0], &pks[&f.entries[0].0]).is_none());
    assert!(det.observe(&votes[slow_n], &pks[&f.entries[0].0]).is_some());

    // Build an EpochSnapshot committing sha256(pk) for registered validators.
    let key_hashes: Vec<[u8; 32]> = f
        .epoch_stakes
        .addresses
        .iter()
        .map(|addr| pks.get(addr).map(|pk| sha256(pk)).unwrap_or([0u8; 32]))
        .collect();
    let snap = EpochSnapshot {
        count: f.entries.len() as u16,
        synced_count: f.entries.len() as u16,
        epoch: f.epoch,
        total_stake: f.total_stake,
        registered_stake: f.entries[..slow_n].iter().map(|e| e.1).sum(),
        registered_count: slow_n as u16,
        flags: SNAPSHOT_FLAG_COMPLETE | SNAPSHOT_FLAG_AG_SLOW_60 | SNAPSHOT_FLAG_SUPERMAJORITY_67 | SNAPSHOT_FLAG_AG_FAST_80,
        reserved: [0u8; 12],
        key_hashes: key_hashes.clone(),
    };
    let snap_decoded = EpochSnapshot::decode(&snap.encode()).unwrap();
    assert_eq!(snap_decoded, snap);

    let epoch_e =
        EpochInputs::from_onchain_accounts(&f.epoch_stakes, Some(&snap_decoded), pks.clone())
            .unwrap();
    let epoch_e1 = EpochInputs::new(f.epoch + 1, stakes, pks.clone());

    let report =
        verify_two_epoch_finality_report(slot, block_a, &epoch_e, &epoch_e1, &votes).unwrap();
    assert_eq!(report.equivocations.len(), 1);
    assert_eq!(report.equivocations[0].vote_account, f.entries[0].0);
    assert!(!report.admitted_voters.contains(&f.entries[0].0), "equivocator excluded");
    assert!(report.admitted_voters.contains(&f.entries[1].0), "forged vote must not frame honest validator");

    // Tampered snapshot key must be rejected
    let mut bad_keys = pks;
    bad_keys.insert(f.entries[2].0, [0xEEu8; ML_DSA_44_PK_LEN]);
    let bad_e =
        EpochInputs::from_onchain_accounts(&f.epoch_stakes, Some(&snap_decoded), bad_keys).unwrap();
    let bad_report =
        verify_two_epoch_finality_report(slot, block_a, &bad_e, &epoch_e1, &votes).unwrap();
    assert!(bad_report.rejected_snapshot_mismatches.contains(&f.entries[2].0));
    println!("Equivocation + EpochSnapshot binding test: verified (forged equivocation ignored, tampered pk rejected)");
}

#[test]
fn mainnet_60pct_quorum_verification_benchmark_and_costs() {
    let f = load_mainnet_fixture();
    let slow_n = f.epoch_stakes.threshold_index(Threshold::AlpenglowSlow) + 1;
    let stakes: BTreeMap<[u8; 32], u64> = f.entries.iter().copied().collect();
    let (pks, sks) = build_keys(slow_n, &f.entries, 7);

    let epoch_e = EpochInputs::new(f.epoch, stakes.clone(), pks.clone());
    let epoch_e1 = EpochInputs::new(f.epoch + 1, stakes, pks);

    let slot = 485_000_040u64;
    let block_id = [0x5Au8; 32];
    let votes = make_votes(&(0..slow_n).collect::<Vec<_>>(), &f.entries, &sks, slot, block_id);

    // Precompute PreparedVerifyingKey caches keyed by sha256(pk)
    let t_prep = Instant::now();
    let prepared: HashMap<[u8; 32], PreparedVerifyingKey<false>> = epoch_e
        .keys
        .values()
        .map(|pk| (sha256(pk), prepare_key(pk)))
        .collect();
    let prep_elapsed = t_prep.elapsed();

    // Benchmark raw VerifyingKey::<false>::verify_with_context
    let t_raw = Instant::now();
    let res_raw = verify_two_epoch_finality(slot, block_id, &epoch_e, &epoch_e1, &votes).unwrap();
    let raw_elapsed = t_raw.elapsed();

    // Benchmark PreparedVerifyingKey::<false>::verify_with_context
    let t_fast = Instant::now();
    let res_fast = verify_two_epoch_finality_prepared(
        slot,
        block_id,
        &epoch_e,
        &epoch_e1,
        &votes,
        &prepared,
    )
    .unwrap();
    let fast_elapsed = t_fast.elapsed();

    assert!(res_raw.report.finalized);
    assert!(res_fast.report.finalized);
    assert_eq!(res_raw.report.admitted_voters.len(), slow_n);

    let est = MainnetCostEstimate::for_validators(f.entries.len(), SYNC_BATCH_SIZE);
    let pct = res_raw.report.admitted_stake_e as f64 / res_raw.report.total_stake_e as f64 * 100.0;

    println!("\n=== Mainnet Epoch {} Quorum Benchmark & Cost Report ===", f.epoch);
    println!("  Validators in fixture: {} (60% quorum = top {slow_n}, {pct:.2}% stake)", f.entries.len());
    println!(
        "  Raw verify ({slow_n} ML-DSA-44 sigs):      {:.3} ms ({:.3} ms/sig)",
        raw_elapsed.as_secs_f64() * 1000.0,
        raw_elapsed.as_secs_f64() * 1000.0 / slow_n as f64
    );
    println!(
        "  Prepared verify ({slow_n} ML-DSA-44 sigs): {:.3} ms ({:.3} ms/sig) [prep once: {:.3} ms]",
        fast_elapsed.as_secs_f64() * 1000.0,
        fast_elapsed.as_secs_f64() * 1000.0 / slow_n as f64,
        prep_elapsed.as_secs_f64() * 1000.0
    );
    println!(
        "  epoch-stakes account ({} B):   {:.6} SOL each (temp buffer: {:.6} SOL refundable)",
        est.epoch_stakes_account_bytes,
        est.epoch_stakes_one_time_sol_each,
        est.temp_epoch_stakes_buffer_refundable_sol
    );
    println!(
        "  EpochSnapshot ({} B):          {:.6} SOL each ({:.6} SOL both, {} grow ixs total)",
        est.epoch_snapshot_bytes,
        est.epoch_snapshot_one_time_sol_each,
        est.epoch_snapshot_one_time_sol_both,
        est.epoch_snapshot_grow_ixs_total
    );
    println!(
        "  Sync txs per epoch:              {} (epoch-stakes) + {} (SyncEpochBatch @ {}/tx) = {} txs ({:.6} SOL base fees)",
        est.epoch_stakes_sync_txs_per_epoch,
        est.sync_epoch_batch_txs_per_epoch,
        est.sync_epoch_batch_size,
        est.total_sync_txs_per_epoch,
        est.total_sync_base_fee_sol_per_epoch
    );
    println!(
        "  Cluster registration ({} vals): {:.4} SOL VoteKeyRecords ({:.5}/val) + {:.4} SOL KeyClaims ({:.5}/val) = {:.4} SOL",
        est.validator_count,
        est.cluster_vote_key_records_sol,
        est.per_validator_vote_key_record_sol,
        est.cluster_key_claims_sol,
        est.per_validator_key_claim_sol,
        est.cluster_vote_key_records_sol + est.cluster_key_claims_sol
    );
    println!(
        "  Per-validator PrepareScratch:    {} B = {:.6} SOL (temporary, refunded on close)",
        est.per_validator_prepare_scratch_bytes,
        est.per_validator_prepare_scratch_refundable_sol
    );
}

#[test]
fn regression_prepared_cache_replay_rotated_equivocation_and_snapshot_poisoning() {
    let f = load_mainnet_fixture();
    let slow_n = f.epoch_stakes.threshold_index(Threshold::AlpenglowSlow) + 1;
    let stakes: BTreeMap<[u8; 32], u64> = f.entries.iter().copied().collect();
    let (pks_e, sks_e) = build_keys(slow_n, &f.entries, 40);
    let mut pks_e1 = pks_e.clone();

    // Validator 0 rotates to a new key in E+1.
    let (pk0_new, sk0_new) = det_keypair(0, 41);
    pks_e1.insert(f.entries[0].0, pk0_new);

    let slot = f.epoch * 432_000 + 100;
    let block_a = [0x11u8; 32];
    let block_b = [0x22u8; 32];

    let epoch_e = EpochInputs::new(f.epoch, stakes.clone(), pks_e.clone()).with_mainnet_schedule();
    let epoch_e1 = EpochInputs::new(f.epoch + 1, stakes.clone(), pks_e1.clone()).with_mainnet_schedule();

    // 1. Prepared cache keyed by sha256(pk): submitting TWO copies of sig_e1 without sig_e
    //    MUST NOT forge rotated-key verification!
    let mut cache: HashMap<[u8; 32], PreparedVerifyingKey<false>> = HashMap::new();
    for pk in pks_e.values().chain(pks_e1.values()) {
        cache.insert(sha256(pk), prepare_key(pk));
    }
    let sig0_e1 = sign_vote(&sk0_new, slot, &block_a).unwrap();
    let mut votes = make_votes(&(1..slow_n).collect::<Vec<_>>(), &f.entries, &sks_e, slot, block_a);
    votes.push(FinalityVote {
        vote_account: f.entries[0].0,
        slot,
        block_id: block_a,
        signature: sig0_e1,
    });
    votes.push(FinalityVote {
        vote_account: f.entries[0].0,
        slot,
        block_id: block_a,
        signature: sig0_e1,
    });
    let r = pq_vote_verifier_sdk::finality::verify_two_epoch_finality_prepared_report(
        slot, block_a, &epoch_e, &epoch_e1, &votes, &cache,
    )
    .unwrap();
    assert!(!r.admitted_voters.contains(&f.entries[0].0), "sig_e1 alone must never forge pk_e");
    assert_eq!(r.duplicate_votes_ignored, 1, "retransmitted sig_e1 must count as duplicate");
    assert!(!r.finalized);

    // 2. Rotated-key equivocation under pk_e1 MUST be detected and exclude validator 0.
    let sig0_e = sign_vote(&sks_e[&0], slot, &block_a).unwrap();
    let sig0_e1_equiv = sign_vote(&sk0_new, slot, &block_b).unwrap();
    votes.push(FinalityVote {
        vote_account: f.entries[0].0,
        slot,
        block_id: block_a,
        signature: sig0_e,
    });
    votes.push(FinalityVote {
        vote_account: f.entries[0].0,
        slot,
        block_id: block_b,
        signature: sig0_e1_equiv,
    });
    let r_eq = pq_vote_verifier_sdk::finality::verify_two_epoch_finality_prepared_report(
        slot, block_a, &epoch_e, &epoch_e1, &votes, &cache,
    )
    .unwrap();
    assert_eq!(r_eq.equivocations.len(), 1);
    assert_eq!(r_eq.equivocations[0].vote_account, f.entries[0].0);
    assert!(!r_eq.admitted_voters.contains(&f.entries[0].0));

    // 3. Cross-epoch vote-bundle replay MUST be rejected by both slot_range and FinalityTracker.
    let epoch_next = EpochInputs::new(f.epoch + 1, stakes.clone(), pks_e1.clone()).with_mainnet_schedule();
    let epoch_next2 = EpochInputs::new(f.epoch + 2, stakes, pks_e1).with_mainnet_schedule();
    assert!(matches!(
        verify_two_epoch_finality(slot, block_a, &epoch_next, &epoch_next2, &votes),
        Err(FinalityError::SlotOutOfEpochRange { .. })
    ));
    let mut tracker = FinalityTracker::new(f.epoch);
    tracker.record_epoch_proof(f.epoch, slot, block_a).unwrap();
    assert!(matches!(
        tracker.record_epoch_proof(f.epoch + 1, slot, block_a),
        Err(FinalityError::NonMonotonicEpochSlot { .. })
    ));

    // 4. Witness poisoning (fake unregistered acct carrying victim's pk) MUST NOT exclude victim,
    //    while true snapshot hash collision MUST exclude both even if one is omitted from witness.
    let key_hashes: Vec<[u8; 32]> = f
        .epoch_stakes
        .addresses
        .iter()
        .map(|addr| pks_e.get(addr).map(|pk| sha256(pk)).unwrap_or([0u8; 32]))
        .collect();
    let snap = EpochSnapshot {
        count: f.entries.len() as u16,
        synced_count: f.entries.len() as u16,
        epoch: f.epoch,
        total_stake: f.total_stake,
        registered_stake: f.entries[..slow_n].iter().map(|e| e.1).sum(),
        registered_count: slow_n as u16,
        flags: SNAPSHOT_FLAG_COMPLETE | SNAPSHOT_FLAG_AG_SLOW_60,
        reserved: [0u8; 12],
        key_hashes: key_hashes.clone(),
    };
    let mut poisoned_keys = pks_e.clone();
    poisoned_keys.insert([0xFEu8; 32], pks_e[&f.entries[0].0]);
    let poisoned_e =
        EpochInputs::from_onchain_accounts(&f.epoch_stakes, Some(&snap), poisoned_keys).unwrap();
    let excluded = pq_vote_verifier_sdk::finality::find_shared_key_exclusions(&poisoned_e, &poisoned_e);
    assert!(!excluded.contains(&f.entries[0].0), "unauthenticated witness must not DoS victim");

    let mut colliding_hashes = key_hashes;
    colliding_hashes[1] = colliding_hashes[0];
    let colliding_snap = EpochSnapshot {
        key_hashes: colliding_hashes,
        ..snap
    };
    let mut omitted_keys = pks_e;
    omitted_keys.remove(&f.entries[1].0);
    let colliding_e =
        EpochInputs::from_onchain_accounts(&f.epoch_stakes, Some(&colliding_snap), omitted_keys)
            .unwrap();
    let excluded_coll =
        pq_vote_verifier_sdk::finality::find_shared_key_exclusions(&colliding_e, &colliding_e);
    assert!(excluded_coll.contains(&f.entries[0].0));
    assert!(excluded_coll.contains(&f.entries[1].0));
}
