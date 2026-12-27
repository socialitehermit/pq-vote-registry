//! End-to-end cross-crate test:
//! Drives the compiled SBPF `.so` (`pq_vote_registry_program.so`) exclusively
//! through `pq_vote_verifier_sdk::instructions::*`, decodes every resulting
//! on-chain account with `pq_vote_verifier_sdk::state::*`, and verifies
//! two-epoch SIMD-0772 quantum finality directly against the on-chain
//! `EpochSnapshot` and `EpochStakes` bytes (including a rotated key across E -> E+1).

use {
    mollusk_svm::{
        Mollusk,
        program::keyed_account_for_system_program,
        result::ProgramResult,
    },
    pq_vote_registry_program as program,
    pq_vote_verifier_sdk::{
        CURRENT_SNAP, EPOCH_STAKES_CURRENT, EPOCH_STAKES_PROGRAM_ID, ML_DSA_44_PK_LEN,
        PREVIOUS_SNAP, PROGRAM_ID, VOTE_PROGRAM_ID,
        crypto::{keygen_from_seed, sign_pop, sign_vote},
        derive_key_claim_pda, derive_prepare_scratch_pda, derive_vote_key_record_pda,
        finality::{EpochInputs, FinalityTracker, FinalityVote, verify_two_epoch_finality},
        instructions::{
            self as sdk_ix, SYSTEM_PROGRAM_ID,
        },
        sha256,
        state::{
            EpochSnapshot, EpochStakes, KeyClaim, PREPARE_SCRATCH_LEN, PrepareScratchHeader,
            SNAPSHOT_FLAG_AG_SLOW_60, SNAPSHOT_FLAG_COMPLETE, VoteKeyRecord,
        },
    },
    solana_account::Account,
    solana_pubkey::Pubkey,
    std::collections::BTreeMap,
};

fn mollusk() -> Mollusk {
    let deploy_dir = concat!(env!("CARGO_MANIFEST_DIR"), "/target/deploy");
    unsafe {
        std::env::set_var("SBF_OUT_DIR", deploy_dir);
    }
    Mollusk::new(&PROGRAM_ID, "pq_vote_registry_program")
}

fn system_account(lamports: u64) -> Account {
    Account {
        lamports,
        data: Vec::new(),
        owner: SYSTEM_PROGRAM_ID,
        executable: false,
        rent_epoch: 0,
    }
}

fn vote_account(withdrawer: Pubkey) -> Account {
    let mut data = vec![0u8; 3762];
    data[0..4].copy_from_slice(&2u32.to_le_bytes()); // V3 initialized vote state (3762 B)
    data[4..36].copy_from_slice(Pubkey::new_unique().as_ref());
    data[36..68].copy_from_slice(withdrawer.as_ref());
    Account {
        lamports: 1_000_000_000,
        data,
        owner: VOTE_PROGRAM_ID,
        executable: false,
        rent_epoch: 0,
    }
}

fn register_validator_via_sdk(
    mollusk: &Mollusk,
    payer: Pubkey,
    mut payer_acc: Account,
    vote: Pubkey,
    vote_acc: &Account,
    withdrawer: Pubkey,
    record_acc: Account,
    pk: &[u8; ML_DSA_44_PK_LEN],
    sk: &[u8; 2560],
) -> (Account, Account, Account) {
    let sys = keyed_account_for_system_program();
    let (scratch, _) = derive_prepare_scratch_pda(&PROGRAM_ID, &payer, &vote);
    let (record, _) = derive_vote_key_record_pda(&PROGRAM_ID, &vote);
    let (claim, _) = derive_key_claim_pda(&PROGRAM_ID, pk);

    let pop_sig = sign_pop(sk, pk, vote.as_array()).unwrap();
    let mut payload = Vec::with_capacity(ML_DSA_44_PK_LEN + pop_sig.len());
    payload.extend_from_slice(pk);
    payload.extend_from_slice(&pop_sig);
    let buf = Pubkey::new_unique();
    let buf_acc = Account {
        lamports: 1_000_000,
        data: payload,
        owner: SYSTEM_PROGRAM_ID,
        executable: false,
        rent_epoch: 0,
    };

    // 0. GrowScratch (3 calls to 20,616 B)
    let mut scratch_acc = system_account(1);
    for _ in 0..3 {
        let ix = sdk_ix::grow_scratch(&PROGRAM_ID, &payer, &vote, PREPARE_SCRATCH_LEN as u32);
        let r = mollusk.process_instruction(
            &ix,
            &[
                (payer, payer_acc),
                (vote, vote_acc.clone()),
                (scratch, scratch_acc),
                sys.clone(),
            ],
        );
        assert_eq!(r.program_result, ProgramResult::Success);
        payer_acc = r.resulting_accounts[0].1.clone();
        scratch_acc = r.resulting_accounts[2].1.clone();
    }

    // 1. PrepareKey
    let ix = sdk_ix::prepare_key(&PROGRAM_ID, &payer, &vote, &buf, 0);
    let r = mollusk.process_instruction(
        &ix,
        &[
            (payer, payer_acc),
            (vote, vote_acc.clone()),
            (scratch, scratch_acc),
            (buf, buf_acc.clone()),
        ],
    );
    assert_eq!(r.program_result, ProgramResult::Success);
    payer_acc = r.resulting_accounts[0].1.clone();
    scratch_acc = r.resulting_accounts[2].1.clone();

    // Decode PrepareScratch via verifier-sdk and verify clean PQPR discriminant
    let (hdr, _) = PrepareScratchHeader::decode(&scratch_acc.data).unwrap();
    assert_eq!(hdr.vote_account, *vote.as_array());
    assert_eq!(hdr.pk_sha256, sha256(pk));
    assert_eq!(&scratch_acc.data[0..4], b"PQPR");

    // 2. RegisterKey
    let ix = sdk_ix::register_key(&PROGRAM_ID, &payer, &withdrawer, &vote, &buf, pk, 0);
    let r = mollusk.process_instruction(
        &ix,
        &[
            (payer, payer_acc),
            (vote, vote_acc.clone()),
            (withdrawer, system_account(0)),
            (record, record_acc),
            (claim, system_account(1)),
            (scratch, scratch_acc),
            (buf, buf_acc),
            sys,
        ],
    );
    assert_eq!(r.program_result, ProgramResult::Success);
    let payer_out = r.resulting_accounts[0].1.clone();
    let record_out = r.resulting_accounts[3].1.clone();
    let claim_out = r.resulting_accounts[4].1.clone();

    // Decode VoteKeyRecord & KeyClaim via verifier-sdk
    let decoded_rec = VoteKeyRecord::decode(&record_out.data).unwrap();
    assert_eq!(decoded_rec.vote_account, *vote.as_array());
    let decoded_claim = KeyClaim::decode(&claim_out.data).unwrap();
    assert_eq!(decoded_claim.vote_account, *vote.as_array());

    (payer_out, record_out, claim_out)
}

#[test]
fn sdk_instructions_and_two_epoch_finality_end_to_end() {
    let mut mollusk = mollusk();
    let payer = Pubkey::new_unique();
    let mut payer_acc = system_account(50_000_000_000);
    let sys = keyed_account_for_system_program();

    // 4 validators with stakes [35, 30, 20, 15] (total = 100).
    let stakes = [35u64, 30, 20, 15];
    let votes: Vec<Pubkey> = (0..4).map(|_| Pubkey::new_unique()).collect();
    let withdrawers: Vec<Pubkey> = (0..4).map(|_| Pubkey::new_unique()).collect();
    let vote_accs: Vec<Account> = withdrawers.iter().map(|w| vote_account(*w)).collect();
    let mut keypairs: Vec<([u8; ML_DSA_44_PK_LEN], [u8; 2560])> = (1u8..=4)
        .map(|i| keygen_from_seed(&[i; 32]))
        .collect();

    // Epoch 97: all 4 validators register keys (active at epoch 99, hence active at 100).
    mollusk.sysvars_mut().clock.epoch = 97;
    let mut record_accs = Vec::new();
    let mut claim_accs = Vec::new();
    for i in 0..4 {
        let (p, rec, clm) = register_validator_via_sdk(
            &mollusk,
            payer,
            payer_acc,
            votes[i],
            &vote_accs[i],
            withdrawers[i],
            system_account(1),
            &keypairs[i].0,
            &keypairs[i].1,
        );
        payer_acc = p;
        record_accs.push(rec);
        claim_accs.push(clm);
    }

    // Epoch 99: kp0_old is now active! Validator 0 rotates to kp0_new (active at epoch 101!).
    mollusk.sysvars_mut().clock.epoch = 99;
    let kp0_new = keygen_from_seed(&[99u8; 32]);
    let (p, rec0_rot, _claim0_new) = register_validator_via_sdk(
        &mollusk,
        payer,
        payer_acc,
        votes[0],
        &vote_accs[0],
        withdrawers[0],
        record_accs[0].clone(),
        &kp0_new.0,
        &kp0_new.1,
    );
    payer_acc = p;
    record_accs[0] = rec0_rot;

    // Cross-check program vs verifier-sdk key_for_epoch agreement on rotated validator 0,
    // including invariance BEFORE and AFTER apply_roll_forward(101) (no historical key fabrication for epoch 98!).
    let mut rolled_copy = record_accs[0].data.clone();
    program::VoteKeyRecord::apply_roll_forward(&mut rolled_copy, 101).unwrap();
    let sdk_rec0 = VoteKeyRecord::decode(&record_accs[0].data).unwrap();
    let sdk_rec0_rolled = VoteKeyRecord::decode(&rolled_copy).unwrap();
    for ep in 96..=103 {
        let p_before = program::VoteKeyRecord::key_for_epoch(&record_accs[0].data, ep).unwrap();
        let p_after = program::VoteKeyRecord::key_for_epoch(&rolled_copy, ep).unwrap();
        assert_eq!(p_before, p_after, "apply_roll_forward changed key_for_epoch({ep})!");
        assert_eq!(p_before, sdk_rec0.key_for_epoch(ep), "sdk mismatch before roll at {ep}");
        assert_eq!(p_after, sdk_rec0_rolled.key_for_epoch(ep), "sdk mismatch after roll at {ep}");
    }
    assert!(sdk_rec0_rolled.key_for_epoch(98).is_none(), "must never fabricate key before active_since_epoch");

    // 6. GrowSnapshot via verifier-sdk
    let target_snap = (program::SNAPSHOT_HEADER_LEN + 32 * 4) as u32;
    let ix = sdk_ix::grow_snapshot(&PROGRAM_ID, &payer, target_snap);
    let r = mollusk.process_instruction(
        &ix,
        &[
            (payer, payer_acc.clone()),
            (CURRENT_SNAP, system_account(1)),
            (PREVIOUS_SNAP, system_account(1)),
            sys.clone(),
        ],
    );
    assert_eq!(r.program_result, ProgramResult::Success);
    payer_acc = r.resulting_accounts[0].1.clone();
    let mut cur_snap = r.resulting_accounts[1].1.clone();
    let mut prev_snap = r.resulting_accounts[2].1.clone();

    // Build canonical EpochStakes accounts for epoch 100 and epoch 101 via verifier-sdk.
    let entries_100: Vec<([u8; 32], u64)> = votes
        .iter()
        .zip(stakes)
        .map(|(v, s)| (*v.as_array(), s))
        .collect();
    let es100_state = EpochStakes::from_stakes(100, entries_100.clone());
    let es101_state = EpochStakes::from_stakes(101, entries_100);
    let make_es_acc = |state: &EpochStakes| Account {
        lamports: 1_000_000_000,
        data: state.encode(),
        owner: EPOCH_STAKES_PROGRAM_ID,
        executable: false,
        rent_epoch: 0,
    };

    let rec_pdas: Vec<Pubkey> = votes
        .iter()
        .map(|v| derive_vote_key_record_pda(&PROGRAM_ID, v).0)
        .collect();

    // 7. SyncEpochBatch for epoch 100 (via verifier-sdk)
    mollusk.sysvars_mut().clock.epoch = 100;
    let ix = sdk_ix::sync_epoch_batch(&PROGRAM_ID, &rec_pdas);
    let mut accs100 = vec![
        (EPOCH_STAKES_CURRENT, make_es_acc(&es100_state)),
        (CURRENT_SNAP, cur_snap),
        (PREVIOUS_SNAP, prev_snap),
    ];
    for i in 0..4 {
        accs100.push((rec_pdas[i], record_accs[i].clone()));
    }
    let r = mollusk.process_instruction(&ix, &accs100);
    assert_eq!(r.program_result, ProgramResult::Success);
    cur_snap = r.resulting_accounts[1].1.clone();
    prev_snap = r.resulting_accounts[2].1.clone();

    // SyncEpochBatch for epoch 101 (rotates 100 -> previous_snap, syncs 101 -> current_snap)
    mollusk.sysvars_mut().clock.epoch = 101;
    let ix = sdk_ix::sync_epoch_batch(&PROGRAM_ID, &rec_pdas);
    let mut accs101 = vec![
        (EPOCH_STAKES_CURRENT, make_es_acc(&es101_state)),
        (CURRENT_SNAP, cur_snap),
        (PREVIOUS_SNAP, prev_snap),
    ];
    for i in 0..4 {
        accs101.push((rec_pdas[i], record_accs[i].clone()));
    }
    let r = mollusk.process_instruction(&ix, &accs101);
    assert_eq!(r.program_result, ProgramResult::Success);
    cur_snap = r.resulting_accounts[1].1.clone();
    prev_snap = r.resulting_accounts[2].1.clone();

    // Decode BOTH on-chain EpochSnapshots with verifier-sdk!
    let snap100 = EpochSnapshot::decode(&prev_snap.data).unwrap();
    let snap101 = EpochSnapshot::decode(&cur_snap.data).unwrap();
    assert_eq!(snap100.epoch, 100);
    assert_eq!(snap101.epoch, 101);
    assert_ne!(snap100.flags & (SNAPSHOT_FLAG_COMPLETE | SNAPSHOT_FLAG_AG_SLOW_60), 0);
    assert_ne!(snap101.flags & (SNAPSHOT_FLAG_COMPLETE | SNAPSHOT_FLAG_AG_SLOW_60), 0);
    assert_eq!(snap100.key_hashes[0], sha256(&keypairs[0].0));
    assert_eq!(snap101.key_hashes[0], sha256(&kp0_new.0));

    // Build EpochInputs directly from the live on-chain accounts!
    let mut keys100 = BTreeMap::new();
    let mut keys101 = BTreeMap::new();
    for i in 0..4 {
        let rec = VoteKeyRecord::decode(&record_accs[i].data).unwrap();
        keys100.insert(*votes[i].as_array(), *rec.key_for_epoch(100).unwrap());
        keys101.insert(*votes[i].as_array(), *rec.key_for_epoch(101).unwrap());
    }
    let inputs100 = EpochInputs::from_onchain_accounts(&es100_state, Some(&snap100), keys100).unwrap();
    let inputs101 = EpochInputs::from_onchain_accounts(&es101_state, Some(&snap101), keys101).unwrap();

    // Sign finality votes for slot 43_200_000 by validator 0 (35%, rotated!) + validator 1 (30%) = 65% >= 60%.
    // Without validator 0's new key signature, validator 0 should NOT enter intersection S -> fails (30% < 60%).
    let slot = 43_200_000u64;
    let block_id = [0xABu8; 32];
    let v0_sig_old = sign_vote(&keypairs[0].1, slot, &block_id).unwrap();
    let v0_sig_new = sign_vote(&kp0_new.1, slot, &block_id).unwrap();
    let v1_sig = sign_vote(&keypairs[1].1, slot, &block_id).unwrap();

    let votes_missing_rot = vec![
        FinalityVote {
            vote_account: *votes[0].as_array(),
            slot,
            block_id,
            signature: v0_sig_old,
        },
        FinalityVote {
            vote_account: *votes[1].as_array(),
            slot,
            block_id,
            signature: v1_sig,
        },
    ];
    assert!(verify_two_epoch_finality(slot, block_id, &inputs100, &inputs101, &votes_missing_rot).is_err());

    // With BOTH signatures from rotated validator 0 + validator 1 -> 65% in both E=100 and E=101 -> FINALIZED!
    let mut votes_with_rot = votes_missing_rot;
    votes_with_rot.push(FinalityVote {
        vote_account: *votes[0].as_array(),
        slot,
        block_id,
        signature: v0_sig_new,
    });
    let verified = verify_two_epoch_finality(slot, block_id, &inputs100, &inputs101, &votes_with_rot).unwrap();
    assert!(verified.report.finalized);
    assert_eq!(verified.report.admitted_stake_e, 65);
    assert_eq!(verified.report.admitted_stake_e1, 65);

    let mut tracker = FinalityTracker::new(100);
    assert_eq!(tracker.record_verified(&verified).unwrap(), Some(100));

    // Also exercise UnregisterKey (3), CloseRegistration (4), ReleaseKeyClaim (5) via verifier-sdk!
    let recipient = Pubkey::new_unique();
    let ix = sdk_ix::unregister_key(&PROGRAM_ID, &withdrawers[3], &votes[3]);
    let r = mollusk.process_instruction(
        &ix,
        &[
            (votes[3], vote_accs[3].clone()),
            (withdrawers[3], system_account(0)),
            (rec_pdas[3], record_accs[3].clone()),
        ],
    );
    assert_eq!(r.program_result, ProgramResult::Success);
    let rec3_unreg = r.resulting_accounts[2].1.clone();

    // Advance past E+2 (103) + 2-epoch previous protection -> 105
    mollusk.sysvars_mut().clock.epoch = 105;
    let ix = sdk_ix::close_registration(&PROGRAM_ID, &withdrawers[3], &recipient, &votes[3]);
    let r = mollusk.process_instruction(
        &ix,
        &[
            (votes[3], vote_accs[3].clone()),
            (withdrawers[3], system_account(0)),
            (rec_pdas[3], rec3_unreg),
            (recipient, system_account(0)),
        ],
    );
    assert_eq!(r.program_result, ProgramResult::Success);
    let rec3_closed = r.resulting_accounts[2].1.clone();

    let (claim3_pda, _) = derive_key_claim_pda(&PROGRAM_ID, &keypairs[3].0);
    let ix = sdk_ix::release_key_claim(&PROGRAM_ID, &recipient, &votes[3], &keypairs[3].0);
    let r = mollusk.process_instruction(
        &ix,
        &[
            (rec_pdas[3], rec3_closed),
            (claim3_pda, claim_accs[3].clone()),
            (recipient, system_account(0)),
        ],
    );
    assert_eq!(r.program_result, ProgramResult::Success);

    // Also exercise CloseScratch (8) so abandoned scratch rent is always recoverable,
    // verify VoteStateV5 (discriminant = 4, 951 B, SIMD-0701) is accepted,
    // and verify EPOCH_STAKES_PREVIOUS backfill into previous_snap works!
    let v5_vote = Pubkey::new_unique();
    let v5_withdrawer = Pubkey::new_unique();
    let mut v5_data = vec![0u8; 951];
    v5_data[0..4].copy_from_slice(&4u32.to_le_bytes()); // VoteStateV5 (951 B)
    v5_data[4..36].copy_from_slice(Pubkey::new_unique().as_ref());
    v5_data[36..68].copy_from_slice(v5_withdrawer.as_ref());
    let v5_acc = Account {
        lamports: 1_000_000_000,
        data: v5_data,
        owner: VOTE_PROGRAM_ID,
        executable: false,
        rent_epoch: 0,
    };
    let (v5_scratch, _) = derive_prepare_scratch_pda(&PROGRAM_ID, &payer, &v5_vote);
    let ix_grow = sdk_ix::grow_scratch(&PROGRAM_ID, &payer, &v5_vote, 10_240);
    let r_grow = mollusk.process_instruction(
        &ix_grow,
        &[
            (payer, payer_acc),
            (v5_vote, v5_acc.clone()),
            (v5_scratch, system_account(0)),
            sys.clone(),
        ],
    );
    assert_eq!(r_grow.program_result, ProgramResult::Success);
    let payer_after_grow = r_grow.resulting_accounts[0].1.clone();
    let scratch_funded = r_grow.resulting_accounts[2].1.clone();
    let funded_lamports = scratch_funded.lamports;
    assert!(funded_lamports > 0);

    let ix_close_scratch = sdk_ix::close_scratch(&PROGRAM_ID, &payer, &v5_vote);
    let r_close = mollusk.process_instruction(
        &ix_close_scratch,
        &[
            (payer, payer_after_grow.clone()),
            (v5_vote, v5_acc.clone()),
            (v5_scratch, scratch_funded),
        ],
    );
    assert_eq!(r_close.program_result, ProgramResult::Success);
    println!("CU CloseScratch: {}", r_close.compute_units_consumed);
    assert_eq!(r_close.resulting_accounts[2].1.lamports, 0);
    assert!(r_close.resulting_accounts[2].1.data.is_empty());
    assert_eq!(
        r_close.resulting_accounts[0].1.lamports,
        payer_after_grow.lamports + funded_lamports
    );

    // Confirm VoteStateV5 registers cleanly too, and same-epoch UnregisterKey immediately clears
    // a never-activated pending key so CloseRegistration works without trapping rent for 2 epochs!
    let kp_v5 = keygen_from_seed(&[55u8; 32]);
    let (_p_after_v5, v5_rec, _v5_claim) = register_validator_via_sdk(
        &mollusk,
        payer,
        r_close.resulting_accounts[0].1.clone(),
        v5_vote,
        &v5_acc,
        v5_withdrawer,
        system_account(0),
        &kp_v5.0,
        &kp_v5.1,
    );
    let (v5_rec_pda, _) = derive_vote_key_record_pda(&PROGRAM_ID, &v5_vote);
    let r_unreg_v5 = mollusk.process_instruction(
        &sdk_ix::unregister_key(&PROGRAM_ID, &v5_withdrawer, &v5_vote),
        &[
            (v5_vote, v5_acc.clone()),
            (v5_withdrawer, system_account(0)),
            (v5_rec_pda, v5_rec),
        ],
    );
    assert_eq!(r_unreg_v5.program_result, ProgramResult::Success);
    let r_close_v5 = mollusk.process_instruction(
        &sdk_ix::close_registration(&PROGRAM_ID, &v5_withdrawer, &recipient, &v5_vote),
        &[
            (v5_vote, v5_acc),
            (v5_withdrawer, system_account(0)),
            (v5_rec_pda, r_unreg_v5.resulting_accounts[2].1.clone()),
            (recipient, system_account(0)),
        ],
    );
    assert_eq!(r_close_v5.program_result, ProgramResult::Success);

    // Exercise EPOCH_STAKES_PREVIOUS backfill into an empty previous_snap at clock.epoch = 101!
    mollusk.sysvars_mut().clock.epoch = 101;
    let empty_prev = Account {
        lamports: prev_snap.lamports,
        data: vec![0u8; prev_snap.data.len()],
        owner: PROGRAM_ID,
        executable: false,
        rent_epoch: 0,
    };
    let ix_backfill = sdk_ix::sync_previous_epoch_batch(&PROGRAM_ID, &rec_pdas);
    let mut accs_backfill = vec![
        (pq_vote_verifier_sdk::EPOCH_STAKES_PREVIOUS, make_es_acc(&es100_state)),
        (CURRENT_SNAP, cur_snap),
        (PREVIOUS_SNAP, empty_prev),
    ];
    for i in 0..4 {
        accs_backfill.push((rec_pdas[i], record_accs[i].clone()));
    }
    let r_bf = mollusk.process_instruction(&ix_backfill, &accs_backfill);
    assert_eq!(r_bf.program_result, ProgramResult::Success);
    let bf_snap = EpochSnapshot::decode(&r_bf.resulting_accounts[2].1.data).unwrap();
    assert_eq!(bf_snap.epoch, 100);
    assert!(bf_snap.is_complete());
    assert_eq!(bf_snap.key_hashes[0], sha256(&keypairs[0].0));
    let _ = (&mut keypairs, sys);
}
