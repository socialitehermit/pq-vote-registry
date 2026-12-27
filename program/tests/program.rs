//! Integration tests against the REAL compiled SBF `.so` binary via Mollusk.
//! Build first: `cargo-build-sbf && cargo test -- --nocapture`.

use {
    ml_dsa::{Keypair, MlDsa44, SigningKey},
    mollusk_svm::{
        Mollusk, program::keyed_account_for_system_program, result::ProgramResult,
    },
    pq_vote_registry_program as program,
    solana_account::Account,
    solana_instruction::{AccountMeta, Instruction},
    solana_program_error::ProgramError,
    solana_pubkey::Pubkey,
};

const PROGRAM_ID: Pubkey = Pubkey::new_from_array(program::ID.to_bytes());
const VOTE_PROGRAM_ID: Pubkey = Pubkey::new_from_array(program::VOTE_PROGRAM_ID.to_bytes());
const ES_PROGRAM_ID: Pubkey = Pubkey::new_from_array(program::EPOCH_STAKES_PROGRAM_ID.to_bytes());
const ES_CURRENT: Pubkey = Pubkey::new_from_array(program::EPOCH_STAKES_CURRENT.to_bytes());
const CURRENT_SNAP: Pubkey = Pubkey::new_from_array(program::CURRENT_SNAP.to_bytes());
const PREVIOUS_SNAP: Pubkey = Pubkey::new_from_array(program::PREVIOUS_SNAP.to_bytes());
const SYSTEM_PROGRAM_ID: Pubkey = Pubkey::new_from_array([0u8; 32]);

fn mollusk() -> Mollusk {
    Mollusk::new(
        &PROGRAM_ID,
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/target/deploy/pq_vote_registry_program"
        ),
    )
}

fn err(e: program::Error) -> ProgramResult {
    ProgramResult::Failure(ProgramError::Custom(e as u32))
}

fn record_pda(vote: &Pubkey) -> Pubkey {
    Pubkey::find_program_address(
        &[vote.as_ref(), program::SEED_VOTE_KEY_SUFFIX],
        &PROGRAM_ID,
    )
    .0
}

fn claim_pda(pk_hash: &[u8; 32]) -> Pubkey {
    Pubkey::find_program_address(&[program::SEED_KEY_CLAIM, pk_hash], &PROGRAM_ID).0
}

fn scratch_pda(payer: &Pubkey, vote: &Pubkey) -> Pubkey {
    Pubkey::find_program_address(
        &[program::SEED_PREPARE, payer.as_ref(), vote.as_ref()],
        &PROGRAM_ID,
    )
    .0
}

fn system_account(lamports: u64) -> Account {
    Account {
        lamports,
        data: vec![],
        owner: SYSTEM_PROGRAM_ID,
        executable: false,
        rent_epoch: 0,
    }
}

fn vote_account_with_version(version: u32, node: Pubkey, withdrawer: Pubkey) -> Account {
    let len = match version {
        1 => 3731,
        2 | 3 => 3762,
        4 => 951,
        _ => 3762,
    };
    let mut data = vec![0u8; len];
    data[0..4].copy_from_slice(&version.to_le_bytes());
    data[4..36].copy_from_slice(node.as_ref());
    data[36..68].copy_from_slice(withdrawer.as_ref());
    Account {
        lamports: 1_000_000_000,
        data,
        owner: VOTE_PROGRAM_ID,
        executable: false,
        rent_epoch: 0,
    }
}

fn buffer_account(data: Vec<u8>) -> Account {
    Account {
        lamports: 1_000_000_000,
        data,
        owner: Pubkey::new_unique(),
        executable: false,
        rent_epoch: 0,
    }
}

fn epoch_stakes_account(epoch: u64, entries: &[(Pubkey, u64)]) -> Account {
    let n = entries.len();
    let total: u64 = entries.iter().map(|e| e.1).sum();
    let mut data = vec![0u8; 24 + 40 * n];
    data[0..8].copy_from_slice(&epoch.to_le_bytes());
    data[8..16].copy_from_slice(&total.to_le_bytes());
    data[16..18].copy_from_slice(&(n as u16).to_le_bytes());
    for (i, (addr, stake)) in entries.iter().enumerate() {
        data[24 + 8 * i..24 + 8 * i + 8].copy_from_slice(&stake.to_le_bytes());
        let a = 24 + 8 * n + 32 * i;
        data[a..a + 32].copy_from_slice(addr.as_ref());
    }
    Account {
        lamports: 1_000_000_000,
        data,
        owner: ES_PROGRAM_ID,
        executable: false,
        rent_epoch: 0,
    }
}

struct PqKeypair {
    sk: SigningKey<MlDsa44>,
    pk: [u8; program::ML_DSA_44_PK_LEN],
    pk_hash: [u8; 32],
}

impl PqKeypair {
    fn from_seed(seed_byte: u8) -> Self {
        let seed_bytes = [seed_byte; 32];
        let seed = ml_dsa::Seed::try_from(seed_bytes.as_slice()).unwrap();
        let sk = SigningKey::<MlDsa44>::from_seed(&seed);
        let pk_enc = sk.verifying_key().encode();
        let pk: [u8; program::ML_DSA_44_PK_LEN] = pk_enc.as_slice().try_into().unwrap();
        let pk_hash = program::sha256(&pk);
        Self { sk, pk, pk_hash }
    }

    fn sign_pop(&self, vote: &Pubkey, ctx: &[u8]) -> [u8; program::ML_DSA_44_SIG_LEN] {
        let mut msg = vec![0u8; 32 + program::ML_DSA_44_PK_LEN];
        msg[..32].copy_from_slice(vote.as_ref());
        msg[32..].copy_from_slice(&self.pk);
        let sig = self.sk.expanded_key().sign_deterministic(&msg, ctx).unwrap();
        sig.encode().as_slice().try_into().unwrap()
    }
}

fn grow_scratch_ix(payer: Pubkey, vote: Pubkey, scratch: Pubkey, target_len: u32) -> Instruction {
    let mut data = vec![program::instructions::discriminator::GROW_SCRATCH];
    data.extend_from_slice(&target_len.to_le_bytes());
    Instruction::new_with_bytes(
        PROGRAM_ID,
        &data,
        vec![
            AccountMeta::new(payer, true),
            AccountMeta::new_readonly(vote, false),
            AccountMeta::new(scratch, false),
            AccountMeta::new_readonly(keyed_account_for_system_program().0, false),
        ],
    )
}

fn prepare_key_ix(
    payer: Pubkey,
    vote: Pubkey,
    scratch: Pubkey,
    buffer: Pubkey,
    offset: u32,
) -> Instruction {
    let mut data = vec![program::instructions::discriminator::PREPARE_KEY];
    data.extend_from_slice(&offset.to_le_bytes());
    Instruction::new_with_bytes(
        PROGRAM_ID,
        &data,
        vec![
            AccountMeta::new_readonly(payer, true),
            AccountMeta::new_readonly(vote, false),
            AccountMeta::new(scratch, false),
            AccountMeta::new_readonly(buffer, false),
        ],
    )
}

#[allow(clippy::too_many_arguments)]
fn register_key_ix(
    payer: Pubkey,
    vote: Pubkey,
    withdrawer: Pubkey,
    record: Pubkey,
    claim: Pubkey,
    scratch: Pubkey,
    buffer: Pubkey,
    offset: u32,
) -> Instruction {
    let mut data = vec![program::instructions::discriminator::REGISTER_KEY];
    data.extend_from_slice(&offset.to_le_bytes());
    Instruction::new_with_bytes(
        PROGRAM_ID,
        &data,
        vec![
            AccountMeta::new(payer, true),
            AccountMeta::new_readonly(vote, false),
            AccountMeta::new_readonly(withdrawer, true),
            AccountMeta::new(record, false),
            AccountMeta::new(claim, false),
            AccountMeta::new(scratch, false),
            AccountMeta::new_readonly(buffer, false),
            AccountMeta::new_readonly(keyed_account_for_system_program().0, false),
        ],
    )
}

fn unregister_key_ix(vote: Pubkey, withdrawer: Pubkey, record: Pubkey) -> Instruction {
    Instruction::new_with_bytes(
        PROGRAM_ID,
        &[program::instructions::discriminator::UNREGISTER_KEY],
        vec![
            AccountMeta::new_readonly(vote, false),
            AccountMeta::new_readonly(withdrawer, true),
            AccountMeta::new(record, false),
        ],
    )
}

fn close_reg_ix(
    vote: Pubkey,
    withdrawer: Pubkey,
    record: Pubkey,
    recipient: Pubkey,
) -> Instruction {
    Instruction::new_with_bytes(
        PROGRAM_ID,
        &[program::instructions::discriminator::CLOSE_REGISTRATION],
        vec![
            AccountMeta::new_readonly(vote, false),
            AccountMeta::new_readonly(withdrawer, true),
            AccountMeta::new(record, false),
            AccountMeta::new(recipient, false),
        ],
    )
}

fn release_claim_ix(record: Pubkey, claim: Pubkey, recipient: Pubkey) -> Instruction {
    Instruction::new_with_bytes(
        PROGRAM_ID,
        &[program::instructions::discriminator::RELEASE_KEY_CLAIM],
        vec![
            AccountMeta::new_readonly(record, false),
            AccountMeta::new(claim, false),
            AccountMeta::new(recipient, false),
        ],
    )
}

fn grow_snapshot_ix(payer: Pubkey, target_len: u32) -> Instruction {
    let mut data = vec![program::instructions::discriminator::GROW_SNAPSHOT];
    data.extend_from_slice(&target_len.to_le_bytes());
    Instruction::new_with_bytes(
        PROGRAM_ID,
        &data,
        vec![
            AccountMeta::new(payer, true),
            AccountMeta::new(CURRENT_SNAP, false),
            AccountMeta::new(PREVIOUS_SNAP, false),
            AccountMeta::new_readonly(keyed_account_for_system_program().0, false),
        ],
    )
}

fn sync_batch_ix(remaining_records: &[Pubkey]) -> Instruction {
    let mut metas = vec![
        AccountMeta::new_readonly(ES_CURRENT, false),
        AccountMeta::new(CURRENT_SNAP, false),
        AccountMeta::new(PREVIOUS_SNAP, false),
    ];
    for r in remaining_records {
        metas.push(AccountMeta::new_readonly(*r, false));
    }
    Instruction::new_with_bytes(
        PROGRAM_ID,
        &[program::instructions::discriminator::SYNC_EPOCH_BATCH],
        metas,
    )
}

/// Helper: run GrowScratch (3 calls for 20,616 B) + PrepareKey, returning
/// (payer_acc, scratch_acc, buffer_acc, cu_grow_list, cu_prepare).
fn grow_and_prepare(
    mollusk: &Mollusk,
    payer: Pubkey,
    mut payer_acc: Account,
    vote: Pubkey,
    mut scratch_acc: Account,
    buf_prefix: &[u8],
    pk: &[u8; program::ML_DSA_44_PK_LEN],
    sig: &[u8; program::ML_DSA_44_SIG_LEN],
) -> (Account, Account, Pubkey, Account, Vec<u64>, u64) {
    let scratch = scratch_pda(&payer, &vote);
    let target = program::PREPARE_SCRATCH_LEN as u32;
    let sys = keyed_account_for_system_program();
    let mut grow_cus = Vec::new();

    while scratch_acc.data.len() < target as usize || scratch_acc.owner != PROGRAM_ID {
        let r = mollusk.process_instruction(
            &grow_scratch_ix(payer, vote, scratch, target),
            &[
                (payer, payer_acc.clone()),
                (vote, vote_account_with_version(2, Pubkey::new_unique(), Pubkey::new_unique())),
                (scratch, scratch_acc.clone()),
                sys.clone(),
            ],
        );
        assert_eq!(r.program_result, ProgramResult::Success, "GrowScratch failed");
        payer_acc = r.resulting_accounts[0].1.clone();
        scratch_acc = r.resulting_accounts[2].1.clone();
        grow_cus.push(r.compute_units_consumed);
    }
    assert_eq!(scratch_acc.data.len(), program::PREPARE_SCRATCH_LEN);

    let mut payload = buf_prefix.to_vec();
    payload.extend_from_slice(pk);
    payload.extend_from_slice(sig);
    let buffer = Pubkey::new_unique();
    let buffer_acc = buffer_account(payload);

    let r = mollusk.process_instruction(
        &prepare_key_ix(payer, vote, scratch, buffer, buf_prefix.len() as u32),
        &[
            (payer, payer_acc.clone()),
            (vote, system_account(1)),
            (scratch, scratch_acc.clone()),
            (buffer, buffer_acc.clone()),
        ],
    );
    assert_eq!(r.program_result, ProgramResult::Success, "PrepareKey failed");
    scratch_acc = r.resulting_accounts[2].1.clone();
    let prep_cu = r.compute_units_consumed;
    (payer_acc, scratch_acc, buffer, buffer_acc, grow_cus, prep_cu)
}

#[test]
fn pda_constants_match_canonical() {
    let (c, cb) = Pubkey::find_program_address(&[b"pq_epoch", b"current"], &PROGRAM_ID);
    let (p, pb) = Pubkey::find_program_address(&[b"pq_epoch", b"previous"], &PROGRAM_ID);
    assert_eq!((c, cb), (CURRENT_SNAP, program::CURRENT_SNAP_BUMP));
    assert_eq!((p, pb), (PREVIOUS_SNAP, program::PREVIOUS_SNAP_BUMP));
}

#[test]
fn full_registration_lifecycle_and_cu_report() {
    let mut mollusk = mollusk();
    mollusk.sysvars_mut().clock.epoch = 10;

    let payer = Pubkey::new_unique();
    let vote = Pubkey::new_unique();
    let withdrawer = Pubkey::new_unique();
    let node = Pubkey::new_unique();
    let kp1 = PqKeypair::from_seed(1);
    let kp2 = PqKeypair::from_seed(2);
    let record = record_pda(&vote);
    let claim1 = claim_pda(&kp1.pk_hash);
    let claim2 = claim_pda(&kp2.pk_hash);
    let scratch = scratch_pda(&payer, &vote);
    let sys = keyed_account_for_system_program();

    let vote_acc = vote_account_with_version(2, node, withdrawer);
    let payer_acc = system_account(10_000_000_000);
    // Pre-fund 1-lamport dust on scratch, record, and claim1 to prove dust-proofing!
    let scratch_acc = system_account(1);
    let record_acc = system_account(1);
    let claim1_acc = system_account(1);

    // 1. Register key1 at epoch 10 (with 37-byte loader-v3 buffer prefix).
    let sig1 = kp1.sign_pop(&vote, program::SIMD_0772_POP_CONTEXT);
    let (payer_acc, scratch_acc, buffer, buffer_acc, grow_cus, prep_cu) = grow_and_prepare(
        &mollusk,
        payer,
        payer_acc,
        vote,
        scratch_acc,
        &[0xAA; 37],
        &kp1.pk,
        &sig1,
    );
    println!("CU GrowScratch (3 steps from 1-lamport dust): {grow_cus:?}");
    println!("CU PrepareKey (ML-DSA-44 SHAKE): {prep_cu}");

    let r = mollusk.process_instruction(
        &register_key_ix(payer, vote, withdrawer, record, claim1, scratch, buffer, 37),
        &[
            (payer, payer_acc.clone()),
            (vote, vote_acc.clone()),
            (withdrawer, system_account(0)),
            (record, record_acc),
            (claim1, claim1_acc),
            (scratch, scratch_acc),
            (buffer, buffer_acc),
            sys.clone(),
        ],
    );
    assert_eq!(r.program_result, ProgramResult::Success);
    println!("CU RegisterKey (first reg, dust-proof record+claim, close scratch): {}", r.compute_units_consumed);

    let mut payer_acc = r.resulting_accounts[0].1.clone();
    let mut record_acc = r.resulting_accounts[3].1.clone();
    let claim1_acc = r.resulting_accounts[4].1.clone();
    let closed_scratch = r.resulting_accounts[5].1.clone();
    assert_eq!(closed_scratch.lamports, 0);
    assert!(closed_scratch.data.is_empty());
    assert_eq!(closed_scratch.owner, SYSTEM_PROGRAM_ID);
    assert_eq!(record_acc.data.len(), program::VOTE_KEY_RECORD_LEN);
    assert_eq!(claim1_acc.data.len(), program::KEY_CLAIM_LEN);
    assert!(program::VoteKeyRecord::key_for_epoch(&record_acc.data, 10).unwrap().is_none());
    assert!(program::VoteKeyRecord::key_for_epoch(&record_acc.data, 11).unwrap().is_none());
    assert_eq!(
        program::VoteKeyRecord::key_for_epoch(&record_acc.data, 12).unwrap(),
        Some(&kp1.pk)
    );

    // 2. DuplicateKey rejection: a second vote account cannot claim kp1.
    let vote2 = Pubkey::new_unique();
    let withdrawer2 = Pubkey::new_unique();
    let vote2_acc = vote_account_with_version(2, Pubkey::new_unique(), withdrawer2);
    let record2 = record_pda(&vote2);
    let scratch2 = scratch_pda(&payer, &vote2);
    let sig1_v2 = kp1.sign_pop(&vote2, program::SIMD_0772_POP_CONTEXT);
    let (payer_acc2, scratch2_acc, buf2, buf2_acc, _, _) = grow_and_prepare(
        &mollusk,
        payer,
        payer_acc.clone(),
        vote2,
        system_account(0),
        &[],
        &kp1.pk,
        &sig1_v2,
    );
    let r = mollusk.process_instruction(
        &register_key_ix(payer, vote2, withdrawer2, record2, claim1, scratch2, buf2, 0),
        &[
            (payer, payer_acc2),
            (vote2, vote2_acc),
            (withdrawer2, system_account(0)),
            (record2, system_account(0)),
            (claim1, claim1_acc.clone()),
            (scratch2, scratch2_acc),
            (buf2, buf2_acc),
            sys.clone(),
        ],
    );
    assert_eq!(r.program_result, err(program::Error::DuplicateKey));

    // 3. Premature CloseRegistration & ReleaseKeyClaim fail while pending.
    let recipient = Pubkey::new_unique();
    let r = mollusk.process_instruction(
        &close_reg_ix(vote, withdrawer, record, recipient),
        &[
            (vote, vote_acc.clone()),
            (withdrawer, system_account(0)),
            (record, record_acc.clone()),
            (recipient, system_account(0)),
        ],
    );
    assert_eq!(r.program_result, err(program::Error::RecordNotClosable));

    let r = mollusk.process_instruction(
        &release_claim_ix(record, claim1, recipient),
        &[
            (record, record_acc.clone()),
            (claim1, claim1_acc.clone()),
            (recipient, system_account(0)),
        ],
    );
    assert_eq!(r.program_result, err(program::Error::KeyStillInUse));

    // 4. Advance to epoch 12 (kp1 active) and rotate to kp2 (active at 14).
    mollusk.sysvars_mut().clock.epoch = 12;
    let sig2 = kp2.sign_pop(&vote, program::SIMD_0772_POP_CONTEXT);
    let (payer_acc_tmp, scratch_acc, buf, buf_acc, _, _) = grow_and_prepare(
        &mollusk,
        payer,
        payer_acc,
        vote,
        system_account(0),
        &[],
        &kp2.pk,
        &sig2,
    );
    payer_acc = payer_acc_tmp;
    let r = mollusk.process_instruction(
        &register_key_ix(payer, vote, withdrawer, record, claim2, scratch, buf, 0),
        &[
            (payer, payer_acc.clone()),
            (vote, vote_acc.clone()),
            (withdrawer, system_account(0)),
            (record, record_acc.clone()),
            (claim2, system_account(0)),
            (scratch, scratch_acc),
            (buf, buf_acc),
            sys.clone(),
        ],
    );
    assert_eq!(r.program_result, ProgramResult::Success);
    payer_acc = r.resulting_accounts[0].1.clone();
    record_acc = r.resulting_accounts[3].1.clone();
    let claim2_acc = r.resulting_accounts[4].1.clone();

    // Still kp1 during epoch 12 and 13; kp2 at epoch 14; kp1 retained as previous for epoch 13!
    assert_eq!(program::VoteKeyRecord::key_for_epoch(&record_acc.data, 12).unwrap(), Some(&kp1.pk));
    assert_eq!(program::VoteKeyRecord::key_for_epoch(&record_acc.data, 13).unwrap(), Some(&kp1.pk));
    assert_eq!(program::VoteKeyRecord::key_for_epoch(&record_acc.data, 14).unwrap(), Some(&kp2.pk));

    // 5. At epoch 14 & 15, kp1 is previous-epoch protected (ReleaseKeyClaim must fail).
    mollusk.sysvars_mut().clock.epoch = 15;
    let r = mollusk.process_instruction(
        &release_claim_ix(record, claim1, recipient),
        &[
            (record, record_acc.clone()),
            (claim1, claim1_acc.clone()),
            (recipient, system_account(0)),
        ],
    );
    assert_eq!(r.program_result, err(program::Error::KeyStillInUse));

    // At epoch 16, kp1 is no longer needed for E or E-1 -> ReleaseKeyClaim succeeds!
    mollusk.sysvars_mut().clock.epoch = 16;
    let r = mollusk.process_instruction(
        &release_claim_ix(record, claim1, recipient),
        &[
            (record, record_acc.clone()),
            (claim1, claim1_acc),
            (recipient, system_account(0)),
        ],
    );
    assert_eq!(r.program_result, ProgramResult::Success);
    println!("CU ReleaseKeyClaim: {}", r.compute_units_consumed);
    assert_eq!(r.resulting_accounts[1].1.lamports, 0);
    assert!(r.resulting_accounts[1].1.data.is_empty());

    // 6. Unregister kp2 at epoch 16 -> pending unregister at epoch 18.
    let r = mollusk.process_instruction(
        &unregister_key_ix(vote, withdrawer, record),
        &[
            (vote, vote_acc.clone()),
            (withdrawer, system_account(0)),
            (record, record_acc.clone()),
        ],
    );
    assert_eq!(r.program_result, ProgramResult::Success);
    println!("CU UnregisterKey: {}", r.compute_units_consumed);
    record_acc = r.resulting_accounts[2].1.clone();

    // Still active at 16 and 17!
    assert_eq!(program::VoteKeyRecord::key_for_epoch(&record_acc.data, 16).unwrap(), Some(&kp2.pk));
    assert_eq!(program::VoteKeyRecord::key_for_epoch(&record_acc.data, 17).unwrap(), Some(&kp2.pk));
    assert!(program::VoteKeyRecord::key_for_epoch(&record_acc.data, 18).unwrap().is_none());

    // At epoch 17, pending unregister activates next epoch (18) and MUST BE LOCKED against last-slot cancel!
    mollusk.sysvars_mut().clock.epoch = 17;
    let (payer_acc_tmp, scratch_acc_locked, buf_locked, buf_locked_acc, _, _) = grow_and_prepare(
        &mollusk,
        payer,
        payer_acc,
        vote,
        system_account(0),
        &[],
        &kp2.pk,
        &sig2,
    );
    payer_acc = payer_acc_tmp;
    let r_locked = mollusk.process_instruction(
        &register_key_ix(payer, vote, withdrawer, record, claim2, scratch, buf_locked, 0),
        &[
            (payer, payer_acc.clone()),
            (vote, vote_acc.clone()),
            (withdrawer, system_account(0)),
            (record, record_acc.clone()),
            (claim2, claim2_acc.clone()),
            (scratch, scratch_acc_locked),
            (buf_locked, buf_locked_acc),
            sys.clone(),
        ],
    );
    assert_eq!(r_locked.program_result, err(program::Error::PendingTransitionLocked));

    // Same-epoch cancel (back at epoch 16, before E+1 lock window) DOES cancel pending unregister cleanly!
    mollusk.sysvars_mut().clock.epoch = 16;
    let (payer_acc_tmp, scratch_acc, buf, buf_acc, _, _) = grow_and_prepare(
        &mollusk,
        payer,
        payer_acc,
        vote,
        system_account(0),
        &[],
        &kp2.pk,
        &sig2,
    );
    payer_acc = payer_acc_tmp;
    let r = mollusk.process_instruction(
        &register_key_ix(payer, vote, withdrawer, record, claim2, scratch, buf, 0),
        &[
            (payer, payer_acc),
            (vote, vote_acc.clone()),
            (withdrawer, system_account(0)),
            (record, record_acc),
            (claim2, claim2_acc.clone()),
            (scratch, scratch_acc),
            (buf, buf_acc),
            sys,
        ],
    );
    assert_eq!(r.program_result, ProgramResult::Success);
    record_acc = r.resulting_accounts[3].1.clone();
    let hdr = program::VoteKeyRecord::from_bytes(&record_acc.data).unwrap();
    assert_eq!(hdr.flags & (program::FLAG_HAS_PENDING | program::FLAG_PENDING_UNREGISTER), 0);
    assert_eq!(program::VoteKeyRecord::key_for_epoch(&record_acc.data, 18).unwrap(), Some(&kp2.pk));

    // Unregister again at epoch 18 -> inactive at 20, closable at 22 (after E-1=20/21).
    mollusk.sysvars_mut().clock.epoch = 18;
    let r = mollusk.process_instruction(
        &unregister_key_ix(vote, withdrawer, record),
        &[
            (vote, vote_acc.clone()),
            (withdrawer, system_account(0)),
            (record, record_acc),
        ],
    );
    assert_eq!(r.program_result, ProgramResult::Success);
    record_acc = r.resulting_accounts[2].1.clone();

    // At epoch 20 and 21, previous_key (kp2) is still protected!
    mollusk.sysvars_mut().clock.epoch = 21;
    let r = mollusk.process_instruction(
        &close_reg_ix(vote, withdrawer, record, recipient),
        &[
            (vote, vote_acc.clone()),
            (withdrawer, system_account(0)),
            (record, record_acc.clone()),
            (recipient, system_account(0)),
        ],
    );
    assert_eq!(r.program_result, err(program::Error::RecordNotClosable));

    // Aliasing recipient == record rejected!
    mollusk.sysvars_mut().clock.epoch = 22;
    let r = mollusk.process_instruction(
        &close_reg_ix(vote, withdrawer, record, record),
        &[
            (vote, vote_acc.clone()),
            (withdrawer, system_account(0)),
            (record, record_acc.clone()),
        ],
    );
    assert_ne!(r.program_result, ProgramResult::Success);

    // At epoch 22, CloseRegistration succeeds!
    let r = mollusk.process_instruction(
        &close_reg_ix(vote, withdrawer, record, recipient),
        &[
            (vote, vote_acc),
            (withdrawer, system_account(0)),
            (record, record_acc),
            (recipient, system_account(0)),
        ],
    );
    assert_eq!(r.program_result, ProgramResult::Success);
    println!("CU CloseRegistration: {}", r.compute_units_consumed);
    let closed_record = r.resulting_accounts[2].1.clone();
    assert_eq!(closed_record.lamports, 0);
    assert!(closed_record.data.is_empty());
    assert_eq!(closed_record.owner, SYSTEM_PROGRAM_ID);

    // ReleaseKeyClaim succeeds on closed record!
    let r = mollusk.process_instruction(
        &release_claim_ix(record, claim2, recipient),
        &[
            (record, closed_record),
            (claim2, claim2_acc),
            (recipient, system_account(0)),
        ],
    );
    assert_eq!(r.program_result, ProgramResult::Success);
    assert_eq!(r.resulting_accounts[1].1.lamports, 0);
}

#[test]
fn rejects_bad_pop_wrong_context_wrong_withdrawer_uninit_vote() {
    let mut mollusk = mollusk();
    mollusk.sysvars_mut().clock.epoch = 10;
    let payer = Pubkey::new_unique();
    let vote = Pubkey::new_unique();
    let withdrawer = Pubkey::new_unique();
    let node = Pubkey::new_unique();
    let kp = PqKeypair::from_seed(7);
    let record = record_pda(&vote);
    let claim = claim_pda(&kp.pk_hash);
    let scratch = scratch_pda(&payer, &vote);
    let sys = keyed_account_for_system_program();
    let vote_acc = vote_account_with_version(2, node, withdrawer);

    // Bad signature (1 bit flipped).
    let mut bad_sig = kp.sign_pop(&vote, program::SIMD_0772_POP_CONTEXT);
    bad_sig[0] ^= 1;
    let (payer_acc, scratch_acc, buf, buf_acc, _, _) = grow_and_prepare(
        &mollusk,
        payer,
        system_account(10_000_000_000),
        vote,
        system_account(0),
        &[],
        &kp.pk,
        &bad_sig,
    );
    let r = mollusk.process_instruction(
        &register_key_ix(payer, vote, withdrawer, record, claim, scratch, buf, 0),
        &[
            (payer, payer_acc.clone()),
            (vote, vote_acc.clone()),
            (withdrawer, system_account(0)),
            (record, system_account(0)),
            (claim, system_account(0)),
            (scratch, scratch_acc.clone()),
            (buf, buf_acc),
            sys.clone(),
        ],
    );
    assert_eq!(r.program_result, err(program::Error::InvalidSignature));

    // Wrong PoP context.
    let wrong_ctx_sig = kp.sign_pop(&vote, b"WRONG_CONTEXT_12");
    let mut wrong_payload = kp.pk.to_vec();
    wrong_payload.extend_from_slice(&wrong_ctx_sig);
    let r = mollusk.process_instruction(
        &register_key_ix(payer, vote, withdrawer, record, claim, scratch, buf, 0),
        &[
            (payer, payer_acc.clone()),
            (vote, vote_acc.clone()),
            (withdrawer, system_account(0)),
            (record, system_account(0)),
            (claim, system_account(0)),
            (scratch, scratch_acc.clone()),
            (buf, buffer_account(wrong_payload)),
            sys.clone(),
        ],
    );
    assert_eq!(r.program_result, err(program::Error::InvalidSignature));

    // Wrong authorized withdrawer.
    let good_sig = kp.sign_pop(&vote, program::SIMD_0772_POP_CONTEXT);
    let mut good_payload = kp.pk.to_vec();
    good_payload.extend_from_slice(&good_sig);
    let wrong_w = Pubkey::new_unique();
    let r = mollusk.process_instruction(
        &register_key_ix(payer, vote, wrong_w, record, claim, scratch, buf, 0),
        &[
            (payer, payer_acc.clone()),
            (vote, vote_acc),
            (wrong_w, system_account(0)),
            (record, system_account(0)),
            (claim, system_account(0)),
            (scratch, scratch_acc.clone()),
            (buf, buffer_account(good_payload.clone())),
            sys.clone(),
        ],
    );
    assert_eq!(r.program_result, err(program::Error::InvalidWithdrawer));

    // Uninitialized vote account (version 0 with zero node_pubkey).
    let uninit_vote = vote_account_with_version(0, Pubkey::new_from_array([0u8; 32]), withdrawer);
    let r = mollusk.process_instruction(
        &register_key_ix(payer, vote, withdrawer, record, claim, scratch, buf, 0),
        &[
            (payer, payer_acc),
            (vote, uninit_vote),
            (withdrawer, system_account(0)),
            (record, system_account(0)),
            (claim, system_account(0)),
            (scratch, scratch_acc),
            (buf, buffer_account(good_payload)),
            sys,
        ],
    );
    assert_eq!(r.program_result, err(program::Error::InvalidVoteAccount));
}

#[test]
fn sync_epoch_batch_thresholds_and_rotation() {
    let mut mollusk = mollusk();
    let payer = Pubkey::new_unique();
    let sys = keyed_account_for_system_program();

    // Dust-proof GrowSnapshot on 1-lamport pre-funded PDAs!
    let target = (program::SNAPSHOT_HEADER_LEN + 32 * 5) as u32;
    let r = mollusk.process_instruction(
        &grow_snapshot_ix(payer, target),
        &[
            (payer, system_account(10_000_000_000)),
            (CURRENT_SNAP, system_account(1)),
            (PREVIOUS_SNAP, system_account(1)),
            sys,
        ],
    );
    assert_eq!(r.program_result, ProgramResult::Success);
    println!("CU GrowSnapshot ({target} B each, dust-proof): {}", r.compute_units_consumed);
    let mut cur_snap = r.resulting_accounts[1].1.clone();
    let mut prev_snap = r.resulting_accounts[2].1.clone();

    // 5 validators totaling 100 stake: [30, 30, 7, 13, 20]
    let votes: Vec<Pubkey> = (0..5).map(|_| Pubkey::new_unique()).collect();
    let stakes = [30u64, 30, 7, 13, 20];
    let entries: Vec<(Pubkey, u64)> = votes.iter().copied().zip(stakes).collect();
    let kps: Vec<PqKeypair> = (10..15).map(PqKeypair::from_seed).collect();

    // Helper to build a VoteKeyRecord account with an active key since epoch 5.
    let make_record = |vote: &Pubkey, kp: &PqKeypair| {
        let mut data = vec![0u8; program::VOTE_KEY_RECORD_LEN];
        data[0..4].copy_from_slice(&program::PQF1_DISC.to_le_bytes());
        data[4..8].copy_from_slice(&program::FLAG_HAS_ACTIVE.to_le_bytes());
        data[8..16].copy_from_slice(&5u64.to_le_bytes());
        data[program::VKR_OFFSET_VOTE_ACCOUNT..program::VKR_OFFSET_VOTE_ACCOUNT + 32]
            .copy_from_slice(vote.as_ref());
        data[program::VKR_OFFSET_ACTIVE_KEY..program::VKR_OFFSET_ACTIVE_KEY + program::ML_DSA_44_PK_LEN]
            .copy_from_slice(&kp.pk);
        Account {
            lamports: 1_000_000_000,
            data,
            owner: PROGRAM_ID,
            executable: false,
            rent_epoch: 0,
        }
    };

    let rec_pdas: Vec<Pubkey> = votes.iter().map(record_pda).collect();
    let mut rec_accs: Vec<Account> = (0..5)
        .map(|i| {
            // Register indices 0, 1, 2, 4 (30+30+7+20 = 87 >= 80%!)
            if i == 3 {
                system_account(0)
            } else {
                make_record(&votes[i], &kps[i])
            }
        })
        .collect();

    // Sync epoch 20 across two batches: [0..2], then [2..5].
    let es20 = epoch_stakes_account(20, &entries);
    mollusk.sysvars_mut().clock.epoch = 20;

    let r1 = mollusk.process_instruction(
        &sync_batch_ix(&rec_pdas[0..2]),
        &[
            (ES_CURRENT, es20.clone()),
            (CURRENT_SNAP, cur_snap),
            (PREVIOUS_SNAP, prev_snap),
            (rec_pdas[0], rec_accs[0].clone()),
            (rec_pdas[1], rec_accs[1].clone()),
        ],
    );
    assert_eq!(r1.program_result, ProgramResult::Success);
    println!("CU SyncEpochBatch (batch 1, 2 regs): {}", r1.compute_units_consumed);
    cur_snap = r1.resulting_accounts[1].1.clone();
    prev_snap = r1.resulting_accounts[2].1.clone();
    let snap = program::EpochSnapshot::from_bytes(&cur_snap.data).unwrap();
    assert_eq!(snap.epoch, 20);
    assert_eq!(snap.synced_count, 2);
    assert_eq!(snap.registered_stake, 60);
    assert_eq!(snap.flags, 0);

    let r2 = mollusk.process_instruction(
        &sync_batch_ix(&rec_pdas[2..5]),
        &[
            (ES_CURRENT, es20.clone()),
            (CURRENT_SNAP, cur_snap),
            (PREVIOUS_SNAP, prev_snap),
            (rec_pdas[2], rec_accs[2].clone()),
            (rec_pdas[3], rec_accs[3].clone()),
            (rec_pdas[4], rec_accs[4].clone()),
        ],
    );
    assert_eq!(r2.program_result, ProgramResult::Success);
    println!("CU SyncEpochBatch (batch 2, 2 regs + 1 unreg + finalize): {}", r2.compute_units_consumed);
    cur_snap = r2.resulting_accounts[1].1.clone();
    prev_snap = r2.resulting_accounts[2].1.clone();
    let snap = program::EpochSnapshot::from_bytes(&cur_snap.data).unwrap();
    assert_eq!(snap.synced_count, 5);
    assert_eq!(snap.registered_count, 4);
    assert_eq!(snap.registered_stake, 87);
    assert_eq!(
        snap.flags,
        program::SNAP_COMPLETE
            | program::SNAP_AG_SLOW_60
            | program::SNAP_SUPERMAJORITY_67
            | program::SNAP_AG_FAST_80
    );
    assert_eq!(&cur_snap.data[48..80], &kps[0].pk_hash);
    assert_eq!(&cur_snap.data[48 + 32 * 3..48 + 32 * 4], &[0u8; 32]);

    // AlreadySynced rejected!
    let r_dup = mollusk.process_instruction(
        &sync_batch_ix(&rec_pdas[0..1]),
        &[
            (ES_CURRENT, es20),
            (CURRENT_SNAP, cur_snap.clone()),
            (PREVIOUS_SNAP, prev_snap.clone()),
            (rec_pdas[0], rec_accs[0].clone()),
        ],
    );
    assert_eq!(r_dup.program_result, err(program::Error::AlreadySynced));

    // Rotate to epoch 21 (consecutive) with only index 0 and 1 registered (60/100 = exactly 60%!).
    rec_accs[2] = system_account(0);
    rec_accs[4] = system_account(0);
    let es21 = epoch_stakes_account(21, &entries);
    mollusk.sysvars_mut().clock.epoch = 21;
    let mut accounts = vec![
        (ES_CURRENT, es21),
        (CURRENT_SNAP, cur_snap),
        (PREVIOUS_SNAP, prev_snap),
    ];
    for i in 0..5 {
        accounts.push((rec_pdas[i], rec_accs[i].clone()));
    }
    let r3 = mollusk.process_instruction(&sync_batch_ix(&rec_pdas), &accounts);
    assert_eq!(r3.program_result, ProgramResult::Success);
    println!("CU SyncEpochBatch (rotate + 5 entries in 1 batch): {}", r3.compute_units_consumed);
    cur_snap = r3.resulting_accounts[1].1.clone();
    prev_snap = r3.resulting_accounts[2].1.clone();

    // Epoch 20 rotated cleanly into previous_snap!
    let p_hdr = program::EpochSnapshot::from_bytes(&prev_snap.data).unwrap();
    assert_eq!(p_hdr.epoch, 20);
    assert_eq!(p_hdr.registered_stake, 87);
    assert_ne!(p_hdr.flags & program::SNAP_COMPLETE, 0);

    // Epoch 21 has exactly 60% -> AG_SLOW_60 only (not >2/3, not >=80%)!
    let c_hdr = program::EpochSnapshot::from_bytes(&cur_snap.data).unwrap();
    assert_eq!(c_hdr.epoch, 21);
    assert_eq!(c_hdr.registered_stake, 60);
    assert_eq!(c_hdr.flags, program::SNAP_COMPLETE | program::SNAP_AG_SLOW_60);

    // Skip epoch 22 -> epoch 23 zeroes previous_snap!
    let es23 = epoch_stakes_account(23, &entries);
    // Clock 25 (> es_epoch + 1) must be rejected as StaleEpoch to uphold anti-erasure guarantees.
    mollusk.sysvars_mut().clock.epoch = 25;
    let mut accounts_stale = vec![
        (ES_CURRENT, es23.clone()),
        (CURRENT_SNAP, cur_snap.clone()),
        (PREVIOUS_SNAP, prev_snap.clone()),
    ];
    for i in 0..5 {
        accounts_stale.push((rec_pdas[i], rec_accs[i].clone()));
    }
    let r_stale = mollusk.process_instruction(&sync_batch_ix(&rec_pdas), &accounts_stale);
    assert_eq!(r_stale.program_result, err(program::Error::StaleEpoch));

    mollusk.sysvars_mut().clock.epoch = 23;
    let mut accounts23 = vec![
        (ES_CURRENT, es23),
        (CURRENT_SNAP, cur_snap),
        (PREVIOUS_SNAP, prev_snap),
    ];
    for i in 0..5 {
        accounts23.push((rec_pdas[i], rec_accs[i].clone()));
    }
    let r4 = mollusk.process_instruction(&sync_batch_ix(&rec_pdas), &accounts23);
    assert_eq!(r4.program_result, ProgramResult::Success);
    let prev_after_skip = r4.resulting_accounts[2].1.clone();
    assert!(prev_after_skip.data.iter().all(|&b| b == 0));
}
