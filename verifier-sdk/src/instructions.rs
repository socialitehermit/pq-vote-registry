//! Instruction builders for `pq-vote-registry` (discriminators `0..=8`)
//! and SIMD-0772 message builders.

use crate::{
    EPOCH_STAKES_CURRENT, EPOCH_STAKES_PREVIOUS, ML_DSA_44_PK_LEN,
    derive_epoch_snapshot_current_pda, derive_epoch_snapshot_previous_pda, derive_key_claim_pda,
    derive_prepare_scratch_pda, derive_vote_key_record_pda,
};
use solana_instruction::{AccountMeta, Instruction};
use solana_pubkey::Pubkey;

pub const SYSTEM_PROGRAM_ID: Pubkey = Pubkey::from_str_const("11111111111111111111111111111111");

// Instruction discriminators
pub const IX_GROW_SCRATCH: u8 = 0;
pub const IX_PREPARE_KEY: u8 = 1;
pub const IX_REGISTER_KEY: u8 = 2;
pub const IX_UNREGISTER_KEY: u8 = 3;
pub const IX_CLOSE_REGISTRATION: u8 = 4;
pub const IX_RELEASE_KEY_CLAIM: u8 = 5;
pub const IX_GROW_SNAPSHOT: u8 = 6;
pub const IX_SYNC_EPOCH_BATCH: u8 = 7;
pub const IX_CLOSE_SCRATCH: u8 = 8;

pub const POP_MESSAGE_LEN: usize = 32 + ML_DSA_44_PK_LEN; // 1,344 B
pub const VOTE_MESSAGE_LEN: usize = 8 + 32; // 40 B

// ---------------------------------------------------------------------------
// SIMD-0772 Message Builders
// ---------------------------------------------------------------------------

/// Build the SIMD-0772 Proof-of-Possession message: `vote_account (32) || pk (1,312)` = `1,344 B`.
/// Signed and verified under context `SIMD_0772_POP_CONTEXT` (`b"ALPENGLOW_PQ_POP"`).
pub fn pop_message(vote_account: &[u8; 32], pk: &[u8; ML_DSA_44_PK_LEN]) -> [u8; POP_MESSAGE_LEN] {
    let mut msg = [0u8; POP_MESSAGE_LEN];
    msg[0..32].copy_from_slice(vote_account);
    msg[32..POP_MESSAGE_LEN].copy_from_slice(pk);
    msg
}

/// Build the SIMD-0772 finalization vote message: `slot_le (8) || block_id (32)` = `40 B`.
/// Signed and verified under context `SIMD_0772_VOTE_CONTEXT` (`b"ALPENGLOW_PQF"`).
pub fn vote_message(slot: u64, block_id: &[u8; 32]) -> [u8; VOTE_MESSAGE_LEN] {
    let mut msg = [0u8; VOTE_MESSAGE_LEN];
    msg[0..8].copy_from_slice(&slot.to_le_bytes());
    msg[8..VOTE_MESSAGE_LEN].copy_from_slice(block_id);
    msg
}

// ---------------------------------------------------------------------------
// Instruction builders (discriminators 0..=8, exact account order matching program)
// ---------------------------------------------------------------------------

/// `0`: `GrowScratch(target_len: u32)`.
/// Accounts: `[payer(s,w), vote_account, scratch(w), system_program]`.
pub fn grow_scratch(
    program_id: &Pubkey,
    payer: &Pubkey,
    vote_account: &Pubkey,
    target_len: u32,
) -> Instruction {
    let (scratch, _) = derive_prepare_scratch_pda(program_id, payer, vote_account);
    let mut data = Vec::with_capacity(5);
    data.push(IX_GROW_SCRATCH);
    data.extend_from_slice(&target_len.to_le_bytes());
    Instruction {
        program_id: *program_id,
        accounts: vec![
            AccountMeta::new(*payer, true),
            AccountMeta::new_readonly(*vote_account, false),
            AccountMeta::new(scratch, false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
        ],
        data,
    }
}

/// `1`: `PrepareKey(offset: u32)`.
/// Accounts: `[payer(s), vote_account, scratch(w), buffer]`.
pub fn prepare_key(
    program_id: &Pubkey,
    payer: &Pubkey,
    vote_account: &Pubkey,
    payload_buffer: &Pubkey,
    offset: u32,
) -> Instruction {
    let (scratch, _) = derive_prepare_scratch_pda(program_id, payer, vote_account);
    let mut data = Vec::with_capacity(5);
    data.push(IX_PREPARE_KEY);
    data.extend_from_slice(&offset.to_le_bytes());
    Instruction {
        program_id: *program_id,
        accounts: vec![
            AccountMeta::new_readonly(*payer, true),
            AccountMeta::new_readonly(*vote_account, false),
            AccountMeta::new(scratch, false),
            AccountMeta::new_readonly(*payload_buffer, false),
        ],
        data,
    }
}

/// `2`: `RegisterKey(offset: u32)`.
/// Accounts: `[payer(s,w), vote_account, authorized_withdrawer(s), record(w), key_claim(w), scratch(w), buffer, system_program]`.
pub fn register_key(
    program_id: &Pubkey,
    payer: &Pubkey,
    authorized_withdrawer: &Pubkey,
    vote_account: &Pubkey,
    payload_buffer: &Pubkey,
    ml_dsa_44_pubkey: &[u8; ML_DSA_44_PK_LEN],
    offset: u32,
) -> Instruction {
    let (record, _) = derive_vote_key_record_pda(program_id, vote_account);
    let (key_claim, _) = derive_key_claim_pda(program_id, ml_dsa_44_pubkey);
    let (scratch, _) = derive_prepare_scratch_pda(program_id, payer, vote_account);
    let mut data = Vec::with_capacity(5);
    data.push(IX_REGISTER_KEY);
    data.extend_from_slice(&offset.to_le_bytes());
    Instruction {
        program_id: *program_id,
        accounts: vec![
            AccountMeta::new(*payer, true),
            AccountMeta::new_readonly(*vote_account, false),
            AccountMeta::new_readonly(*authorized_withdrawer, true),
            AccountMeta::new(record, false),
            AccountMeta::new(key_claim, false),
            AccountMeta::new(scratch, false),
            AccountMeta::new_readonly(*payload_buffer, false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
        ],
        data,
    }
}

/// `3`: `UnregisterKey`.
/// Accounts: `[vote_account, authorized_withdrawer(s), record(w)]`.
pub fn unregister_key(
    program_id: &Pubkey,
    authorized_withdrawer: &Pubkey,
    vote_account: &Pubkey,
) -> Instruction {
    let (record, _) = derive_vote_key_record_pda(program_id, vote_account);
    Instruction {
        program_id: *program_id,
        accounts: vec![
            AccountMeta::new_readonly(*vote_account, false),
            AccountMeta::new_readonly(*authorized_withdrawer, true),
            AccountMeta::new(record, false),
        ],
        data: vec![IX_UNREGISTER_KEY],
    }
}

/// `4`: `CloseRegistration`.
/// Accounts: `[vote_account, authorized_withdrawer(s), record(w), recipient(w)]`.
pub fn close_registration(
    program_id: &Pubkey,
    authorized_withdrawer: &Pubkey,
    recipient: &Pubkey,
    vote_account: &Pubkey,
) -> Instruction {
    let (record, _) = derive_vote_key_record_pda(program_id, vote_account);
    Instruction {
        program_id: *program_id,
        accounts: vec![
            AccountMeta::new_readonly(*vote_account, false),
            AccountMeta::new_readonly(*authorized_withdrawer, true),
            AccountMeta::new(record, false),
            AccountMeta::new(*recipient, false),
        ],
        data: vec![IX_CLOSE_REGISTRATION],
    }
}

/// `5`: `ReleaseKeyClaim`.
/// Accounts: `[record, key_claim(w), recipient(w)]`.
pub fn release_key_claim(
    program_id: &Pubkey,
    recipient: &Pubkey,
    vote_account: &Pubkey,
    ml_dsa_44_pubkey: &[u8; ML_DSA_44_PK_LEN],
) -> Instruction {
    let (record, _) = derive_vote_key_record_pda(program_id, vote_account);
    let (key_claim, _) = derive_key_claim_pda(program_id, ml_dsa_44_pubkey);
    Instruction {
        program_id: *program_id,
        accounts: vec![
            AccountMeta::new_readonly(record, false),
            AccountMeta::new(key_claim, false),
            AccountMeta::new(*recipient, false),
        ],
        data: vec![IX_RELEASE_KEY_CLAIM],
    }
}

/// `6`: `GrowSnapshot(target_len: u32)`.
/// Accounts: `[payer(s,w), current_snap(w), previous_snap(w), system_program]`.
pub fn grow_snapshot(program_id: &Pubkey, payer: &Pubkey, target_len: u32) -> Instruction {
    let (current_snap, _) = derive_epoch_snapshot_current_pda(program_id);
    let (previous_snap, _) = derive_epoch_snapshot_previous_pda(program_id);
    let mut data = Vec::with_capacity(5);
    data.push(IX_GROW_SNAPSHOT);
    data.extend_from_slice(&target_len.to_le_bytes());
    Instruction {
        program_id: *program_id,
        accounts: vec![
            AccountMeta::new(*payer, true),
            AccountMeta::new(current_snap, false),
            AccountMeta::new(previous_snap, false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
        ],
        data,
    }
}

/// `7`: `SyncEpochBatch`.
/// Accounts: `[EPOCH_STAKES_CURRENT, current_snap(w), previous_snap(w), records...]`.
pub fn sync_epoch_batch(program_id: &Pubkey, records: &[Pubkey]) -> Instruction {
    let (current_snap, _) = derive_epoch_snapshot_current_pda(program_id);
    let (previous_snap, _) = derive_epoch_snapshot_previous_pda(program_id);
    let mut accounts = Vec::with_capacity(3 + records.len());
    accounts.push(AccountMeta::new_readonly(EPOCH_STAKES_CURRENT, false));
    accounts.push(AccountMeta::new(current_snap, false));
    accounts.push(AccountMeta::new(previous_snap, false));
    for r in records {
        accounts.push(AccountMeta::new_readonly(*r, false));
    }
    Instruction {
        program_id: *program_id,
        accounts,
        data: vec![IX_SYNC_EPOCH_BATCH],
    }
}

/// `7`: `SyncEpochBatch` (backfill `previous_snap` from `EPOCH_STAKES_PREVIOUS`).
/// Accounts: `[EPOCH_STAKES_PREVIOUS, current_snap(w), previous_snap(w), records...]`.
pub fn sync_previous_epoch_batch(program_id: &Pubkey, records: &[Pubkey]) -> Instruction {
    let (current_snap, _) = derive_epoch_snapshot_current_pda(program_id);
    let (previous_snap, _) = derive_epoch_snapshot_previous_pda(program_id);
    let mut accounts = Vec::with_capacity(3 + records.len());
    accounts.push(AccountMeta::new_readonly(EPOCH_STAKES_PREVIOUS, false));
    accounts.push(AccountMeta::new(current_snap, false));
    accounts.push(AccountMeta::new(previous_snap, false));
    for r in records {
        accounts.push(AccountMeta::new_readonly(*r, false));
    }
    Instruction {
        program_id: *program_id,
        accounts,
        data: vec![IX_SYNC_EPOCH_BATCH],
    }
}

/// `8`: `CloseScratch`.
/// Accounts: `[payer(s,w), vote_account, scratch(w)]`.
pub fn close_scratch(
    program_id: &Pubkey,
    payer: &Pubkey,
    vote_account: &Pubkey,
) -> Instruction {
    let (scratch, _) = derive_prepare_scratch_pda(program_id, payer, vote_account);
    Instruction {
        program_id: *program_id,
        accounts: vec![
            AccountMeta::new(*payer, true),
            AccountMeta::new_readonly(*vote_account, false),
            AccountMeta::new(scratch, false),
        ],
        data: vec![IX_CLOSE_SCRATCH],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_builders_exact_lengths() {
        let vote_acct = [0x11u8; 32];
        let pk = [0x22u8; ML_DSA_44_PK_LEN];
        let pop = pop_message(&vote_acct, &pk);
        assert_eq!(pop.len(), 1344);
        assert_eq!(&pop[..32], &vote_acct);
        assert_eq!(&pop[32..], &pk);

        let slot = 42_000_000u64;
        let block_id = [0x33u8; 32];
        let vote = vote_message(slot, &block_id);
        assert_eq!(vote.len(), 40);
        assert_eq!(&vote[..8], &slot.to_le_bytes());
        assert_eq!(&vote[8..], &block_id);
    }

    #[test]
    fn all_nine_instruction_discriminators() {
        let pid = Pubkey::new_unique();
        let payer = Pubkey::new_unique();
        let withdrawer = Pubkey::new_unique();
        let vote_acct = Pubkey::new_unique();
        let buf = Pubkey::new_unique();
        let pk = [0xABu8; ML_DSA_44_PK_LEN];

        assert_eq!(grow_scratch(&pid, &payer, &vote_acct, 20_616).data[0], 0);
        assert_eq!(prepare_key(&pid, &payer, &vote_acct, &buf, 0).data[0], 1);
        assert_eq!(register_key(&pid, &payer, &withdrawer, &vote_acct, &buf, &pk, 0).data[0], 2);
        assert_eq!(unregister_key(&pid, &withdrawer, &vote_acct).data[0], 3);
        assert_eq!(close_registration(&pid, &withdrawer, &payer, &vote_acct).data[0], 4);
        assert_eq!(release_key_claim(&pid, &payer, &vote_acct, &pk).data[0], 5);
        assert_eq!(grow_snapshot(&pid, &payer, 22_128).data[0], 6);
        assert_eq!(sync_epoch_batch(&pid, &[Pubkey::new_unique()]).data[0], 7);
        assert_eq!(close_scratch(&pid, &payer, &vote_acct).data[0], 8);
    }
}
