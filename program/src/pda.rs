//! External program IDs, SIMD-0772 constants, PDA seeds, pinned snapshot
//! PDAs, and hashing / PDA-derivation helpers.

use {crate::ID, codama_macros::CodamaPda, pinocchio::Address};

// External program & account IDs.
pub const VOTE_PROGRAM_ID: Address =
    Address::from_str_const("Vote111111111111111111111111111111111111111");
pub const EPOCH_STAKES_PROGRAM_ID: Address =
    Address::from_str_const("Stakes3chUwJJn6hX3Ts5oBP9nJCjd6HRRLyFa1mzYH");
pub const EPOCH_STAKES_CURRENT: Address =
    Address::from_str_const("9rWmn3hLqDRk1o336UPsqCi7hsBys2mAdRcDtMPWDQVa");
pub const EPOCH_STAKES_PREVIOUS: Address =
    Address::from_str_const("526DWBGBhZJDnsXDNJGHsroXbtQ9TN82WCNLZN4efk7Y");

// SIMD-0772 constants.
pub const SIMD_0772_POP_CONTEXT: &[u8] = b"ALPENGLOW_PQ_POP";
pub const ML_DSA_44_PK_LEN: usize = 1312;
pub const ML_DSA_44_SIG_LEN: usize = 2420;
pub const ML_DSA_44_PREPARED_LEN: usize = 20_544;
pub const ACTIVATION_DELAY_EPOCHS: u64 = 2;
pub const MAX_GROWTH: usize = 10_240;

// PDA seeds.
pub const SEED_VOTE_KEY_SUFFIX: &[u8] = b"pq_finalization_vote_pubkey";
pub const SEED_KEY_CLAIM: &[u8] = b"pq_key_claim";
pub const SEED_PREPARE: &[u8] = b"pq_prepare";
pub const SEED_EPOCH_PREFIX: &[u8] = b"pq_epoch";
pub const SEED_CURRENT: &[u8] = b"current";
pub const SEED_PREVIOUS: &[u8] = b"previous";

// Canonical bumps for the two EpochSnapshot PDAs.
pub const CURRENT_SNAP_BUMP: u8 = 255;
pub const PREVIOUS_SNAP_BUMP: u8 = 253;

/// `["pq_epoch", "current"]` PDA.
pub const CURRENT_SNAP: Address =
    Address::from_str_const("DDagTMqeQX1f5M1tQrYVBBHpkEJoE9oMRQcvumqCjXJT");

/// `["pq_epoch", "previous"]` PDA.
pub const PREVIOUS_SNAP: Address =
    Address::from_str_const("DvFqdotuKvZCRDW6Vd63qR5ymNjMHEHJhtHX3Z8PpYjj");

const _: () = {
    assert!(bytes_eq(
        &CURRENT_SNAP,
        &Address::derive_address_const(
            &[SEED_EPOCH_PREFIX, SEED_CURRENT],
            Some(CURRENT_SNAP_BUMP),
            &ID,
        ),
    ));
    assert!(bytes_eq(
        &PREVIOUS_SNAP,
        &Address::derive_address_const(
            &[SEED_EPOCH_PREFIX, SEED_PREVIOUS],
            Some(PREVIOUS_SNAP_BUMP),
            &ID,
        ),
    ));
};

const fn bytes_eq(a: &Address, b: &Address) -> bool {
    let (a, b) = (a.as_array(), b.as_array());
    let mut i = 0;
    while i < 32 {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Everything needed to verify and sign for one of the two snapshot PDAs.
pub struct SnapshotPda {
    pub address: Address,
    pub seed: &'static [u8],
    pub bump: u8,
}

pub const CURRENT_SNAP_PDA: SnapshotPda = SnapshotPda {
    address: CURRENT_SNAP,
    seed: SEED_CURRENT,
    bump: CURRENT_SNAP_BUMP,
};

pub const PREVIOUS_SNAP_PDA: SnapshotPda = SnapshotPda {
    address: PREVIOUS_SNAP,
    seed: SEED_PREVIOUS,
    bump: PREVIOUS_SNAP_BUMP,
};

/// Current epoch PQ key snapshot.
#[derive(CodamaPda)]
#[codama(name = "currentSnapshot")]
#[codama(seed(type = string(utf8), value = "pq_epoch"))]
#[codama(seed(type = string(utf8), value = "current"))]
pub struct CurrentSnapshotPda;

/// Previous epoch PQ key snapshot.
#[derive(CodamaPda)]
#[codama(name = "previousSnapshot")]
#[codama(seed(type = string(utf8), value = "pq_epoch"))]
#[codama(seed(type = string(utf8), value = "previous"))]
pub struct PreviousSnapshotPda;

/// Per-vote-account SIMD-0772 PQ vote key record.
#[derive(CodamaPda)]
#[codama(name = "voteKeyRecord")]
#[codama(seed(type = public_key, name = "voteAccount"))]
#[codama(seed(type = string(utf8), value = "pq_finalization_vote_pubkey"))]
pub struct VoteKeyRecordPda;

/// Global uniqueness claim for an ML-DSA-44 public key hash.
#[derive(CodamaPda)]
#[codama(name = "keyClaim")]
#[codama(seed(type = string(utf8), value = "pq_key_claim"))]
#[codama(seed(type = fixed_size(bytes, 32), name = "pkSha256"))]
pub struct KeyClaimPda;

/// Per-payer/vote scratch buffer holding a prepared ML-DSA-44 verifying key.
#[derive(CodamaPda)]
#[codama(name = "prepareScratch")]
#[codama(seed(type = string(utf8), value = "pq_prepare"))]
#[codama(seed(type = public_key, name = "payer"))]
#[codama(seed(type = public_key, name = "voteAccount"))]
pub struct PrepareScratchPda;

/// SHA-256 via `sol_sha256` syscall on-chain, `solana_sha256_hasher` on host.
#[cfg(target_os = "solana")]
#[inline(always)]
pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    #[repr(C)]
    struct SolBytes {
        addr: *const u8,
        len: u64,
    }
    unsafe extern "C" {
        fn sol_sha256(vals: *const SolBytes, val_len: u64, hash_result: *mut u8) -> u64;
    }
    let slice = SolBytes {
        addr: bytes.as_ptr(),
        len: bytes.len() as u64,
    };
    let mut out = [0u8; 32];
    unsafe {
        sol_sha256(&slice, 1, out.as_mut_ptr());
    }
    out
}

#[cfg(not(target_os = "solana"))]
pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    solana_sha256_hasher::hash(bytes).to_bytes()
}

/// Derive canonical `VoteKeyRecord` PDA: `[vote_account, b"pq_finalization_vote_pubkey"]`.
#[inline(always)]
pub fn find_vote_key_record_pda(vote_account: &[u8; 32]) -> (Address, u8) {
    Address::find_program_address(&[vote_account.as_ref(), SEED_VOTE_KEY_SUFFIX], &ID)
}

/// Derive canonical `KeyClaim` PDA: `[b"pq_key_claim", pk_sha256]`.
#[inline(always)]
pub fn find_key_claim_pda(pk_sha256: &[u8; 32]) -> (Address, u8) {
    Address::find_program_address(&[SEED_KEY_CLAIM, pk_sha256.as_ref()], &ID)
}

/// Derive canonical `PrepareScratch` PDA: `[b"pq_prepare", payer, vote_account]`.
#[inline(always)]
pub fn find_prepare_scratch_pda(payer: &[u8; 32], vote_account: &[u8; 32]) -> (Address, u8) {
    Address::find_program_address(
        &[SEED_PREPARE, payer.as_ref(), vote_account.as_ref()],
        &ID,
    )
}
