//! SIMD-0772 Two-Epoch Quantum Finality Verifier SDK.
//!
//! Integrates with `blueshift-gg/epoch-stakes-program`
//! (`Stakes3chUwJJn6hX3Ts5oBP9nJCjd6HRRLyFa1mzYH`) and
//! `blueshift-gg/solana-ml-dsa` (FIPS 204 ML-DSA-44).

pub mod costs;
pub mod crypto;
pub mod finality;
pub mod instructions;
pub mod state;

use sha2::{Digest, Sha256};
use solana_pubkey::Pubkey;

// ---------------------------------------------------------------------------
// External IDs & SIMD-0772 constants
// ---------------------------------------------------------------------------

pub const PROGRAM_ID: Pubkey =
    Pubkey::from_str_const("Ay4UUwLaScy5HgToKFy2z76dCqAvoPAdnggYWDMyvdgy");
pub const CURRENT_SNAP: Pubkey =
    Pubkey::from_str_const("ADYo8JrKthwMvdWvXu5dD3BatbYUDXxrCuQ9Z2XCxCiQ");
pub const PREVIOUS_SNAP: Pubkey =
    Pubkey::from_str_const("991tgEna1z9KZqW5VgscfQXUyriGQBorjxQAPqaSEw6j");

pub const VOTE_PROGRAM_ID: Pubkey =
    Pubkey::from_str_const("Vote111111111111111111111111111111111111111");
pub const EPOCH_STAKES_PROGRAM_ID: Pubkey =
    Pubkey::from_str_const("Stakes3chUwJJn6hX3Ts5oBP9nJCjd6HRRLyFa1mzYH");
pub const EPOCH_STAKES_CURRENT: Pubkey =
    Pubkey::from_str_const("9rWmn3hLqDRk1o336UPsqCi7hsBys2mAdRcDtMPWDQVa");
pub const EPOCH_STAKES_PREVIOUS: Pubkey =
    Pubkey::from_str_const("526DWBGBhZJDnsXDNJGHsroXbtQ9TN82WCNLZN4efk7Y");

pub const SIMD_0772_POP_CONTEXT: &[u8] = b"ALPENGLOW_PQ_POP";
pub const SIMD_0772_VOTE_CONTEXT: &[u8] = b"ALPENGLOW_PQF";

pub const ML_DSA_44_PK_LEN: usize = 1312;
pub const ML_DSA_44_SIG_LEN: usize = 2420;
pub const ML_DSA_44_PREPARED_LEN: usize = 20_544;

pub const ACTIVATION_DELAY_EPOCHS: u64 = 2;

// Account discriminants (LE u32)
pub const PQF1_DISC: u32 = 0x3146_5150;
pub const PQKC_DISC: u32 = 0x434B_5150;
pub const PQPR_DISC: u32 = 0x5250_5150;
pub const PQES_DISC: u32 = 0x5345_5150;

// PDA seeds
pub const SEED_VOTE_KEY_RECORD: &[u8] = b"pq_finalization_vote_pubkey";
pub const SEED_KEY_CLAIM: &[u8] = b"pq_key_claim";
pub const SEED_PREPARE_SCRATCH: &[u8] = b"pq_prepare";
pub const SEED_EPOCH_SNAPSHOT: &[u8] = b"pq_epoch";
pub const SEED_CURRENT: &[u8] = b"current";
pub const SEED_PREVIOUS: &[u8] = b"previous";

// Compile-time checks for contract invariants.
const _: () = {
    assert!(SIMD_0772_POP_CONTEXT.len() == 16);
    assert!(SIMD_0772_VOTE_CONTEXT.len() == 13);
};

// ---------------------------------------------------------------------------
// Shared SHA-256 & PDA derivation helpers
// ---------------------------------------------------------------------------

/// Compute SHA-256 digest of `data`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// Derive the `VoteKeyRecord` PDA: `[vote_account, b"pq_finalization_vote_pubkey"]`.
pub fn derive_vote_key_record_pda(program_id: &Pubkey, vote_account: &Pubkey) -> (Pubkey, u8) {
    Pubkey::find_program_address(&[vote_account.as_ref(), SEED_VOTE_KEY_RECORD], program_id)
}

/// Derive the `KeyClaim` PDA: `[b"pq_key_claim", sha256(ml_dsa_44_pubkey)]`.
pub fn derive_key_claim_pda(
    program_id: &Pubkey,
    ml_dsa_44_pubkey: &[u8; ML_DSA_44_PK_LEN],
) -> (Pubkey, u8) {
    let pk_hash = sha256(ml_dsa_44_pubkey);
    derive_key_claim_pda_from_hash(program_id, &pk_hash)
}

/// Derive the `KeyClaim` PDA from an already-computed `sha256(ml_dsa_44_pubkey)`.
pub fn derive_key_claim_pda_from_hash(program_id: &Pubkey, pk_hash: &[u8; 32]) -> (Pubkey, u8) {
    Pubkey::find_program_address(&[SEED_KEY_CLAIM, pk_hash], program_id)
}

/// Derive the `PrepareScratch` PDA: `[b"pq_prepare", payer, vote_account]`.
pub fn derive_prepare_scratch_pda(
    program_id: &Pubkey,
    payer: &Pubkey,
    vote_account: &Pubkey,
) -> (Pubkey, u8) {
    Pubkey::find_program_address(
        &[SEED_PREPARE_SCRATCH, payer.as_ref(), vote_account.as_ref()],
        program_id,
    )
}

/// Derive the current `EpochSnapshot` PDA: `[b"pq_epoch", b"current"]`.
pub fn derive_epoch_snapshot_current_pda(program_id: &Pubkey) -> (Pubkey, u8) {
    Pubkey::find_program_address(&[SEED_EPOCH_SNAPSHOT, SEED_CURRENT], program_id)
}

/// Derive the previous `EpochSnapshot` PDA: `[b"pq_epoch", b"previous"]`.
pub fn derive_epoch_snapshot_previous_pda(program_id: &Pubkey) -> (Pubkey, u8) {
    Pubkey::find_program_address(&[SEED_EPOCH_SNAPSHOT, SEED_PREVIOUS], program_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_stakes_pdas_match_canonical() {
        let (curr, curr_bump) =
            Pubkey::find_program_address(&[b"stake", b"current"], &EPOCH_STAKES_PROGRAM_ID);
        let (prev, prev_bump) =
            Pubkey::find_program_address(&[b"stake", b"previous"], &EPOCH_STAKES_PROGRAM_ID);
        assert_eq!(curr, EPOCH_STAKES_CURRENT);
        assert_eq!(curr_bump, 255);
        assert_eq!(prev, EPOCH_STAKES_PREVIOUS);
        assert_eq!(prev_bump, 252);

        let (snap_cur, snap_cur_bump) = derive_epoch_snapshot_current_pda(&PROGRAM_ID);
        let (snap_prev, snap_prev_bump) = derive_epoch_snapshot_previous_pda(&PROGRAM_ID);
        assert_eq!(snap_cur, CURRENT_SNAP);
        assert_eq!(snap_cur_bump, 255);
        assert_eq!(snap_prev, PREVIOUS_SNAP);
        assert_eq!(snap_prev_bump, 255);
    }
}
