//! Exact SIMD-0772 Two-Epoch Quantum Finality Verifier.
//!
//! Rules enforced:
//! 1. Verifies each vote's FIPS 204 ML-DSA-44 signature under context
//!    `b"ALPENGLOW_PQF"` over `slot_le(8) || block_id(32)` using `solana-ml-dsa`.
//!    Precomputed caches (`PreparedVerifyingKey<false>`) are keyed by `sha256(pk)`,
//!    never by `vote_account`, preventing stale-cache or rotated-key confusion.
//! 2. Verifies `sha256(pk)` against `EpochSnapshot` when snapshot hashes are provided.
//! 3. Enforces key uniqueness across the admitted set: if two or more distinct
//!    vote accounts share an ML-DSA-44 public key (authenticated via snapshot
//!    hashes when present, plus direct collision detection over snapshot hashes),
//!    **all** of them are excluded.
//! 4. Deduplicates repeated `(vote_account, slot, block_id, sha256(sig))` votes so
//!    stake is never double-counted and retransmitted rotated-key votes are counted
//!    as duplicates rather than invalid signatures.
//! 5. Computes the intersection `S` of distinct admitted vote accounts present in
//!    both epoch `E` and epoch `E + 1` with valid votes for `(slot, block_id)`.
//!    Validators who rotated keys across `E -> E+1` must sign with BOTH `pk_e` and
//!    `pk_e1` to enter `S`.
//! 6. Checks exact integer thresholds:
//!    `5 * stake(E, S) >= 3 * total(E)` AND `5 * stake(E + 1, S) >= 3 * total(E + 1)`.
//! 7. Detects equivocation (`(slot, block_id_a != block_id_b)` by the same vote
//!    account under `pk_e`, under `pk_e1`, or across the `pk_e`/`pk_e1` rotation
//!    boundary, requiring both conflicting signatures to verify) and excludes
//!    equivocators from quorum.
//! 8. Tracks multi-epoch finality continuity (`FinalityTracker`): enforces strict
//!    slot monotonicity across epochs (blocking cross-epoch vote-bundle replay),
//!    withholds post-quantum finality past any epoch missing a direct PQ proof, and
//!    advances automatically when late proofs close the gap.

use crate::crypto::{verify_vote, verify_with_prepared_context};
use crate::instructions::vote_message;
use crate::state::{EpochSnapshot, EpochStakes};
use crate::{ML_DSA_44_PK_LEN, ML_DSA_44_SIG_LEN, SIMD_0772_VOTE_CONTEXT, sha256};
use solana_ml_dsa::ml_dsa_44::PreparedVerifyingKey;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ops::Bound;

/// Standard Solana mainnet epoch length (432,000 slots).
pub const MAINNET_SLOTS_PER_EPOCH: u64 = 432_000;

// ---------------------------------------------------------------------------
// Core types
// ---------------------------------------------------------------------------

/// A validator's signed SIMD-0772 finalization vote.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinalityVote {
    pub vote_account: [u8; 32],
    pub slot: u64,
    pub block_id: [u8; 32],
    pub signature: [u8; ML_DSA_44_SIG_LEN],
}

/// Stake distribution and registered ML-DSA-44 keys for a single epoch.
#[derive(Clone, Debug)]
pub struct EpochInputs {
    pub epoch: u64,
    pub total_stake: u64,
    pub stakes: BTreeMap<[u8; 32], u64>,
    pub keys: BTreeMap<[u8; 32], [u8; ML_DSA_44_PK_LEN]>,
    /// Optional committed `sha256(ml_dsa_44_pk)` map derived from `EpochSnapshot`.
    pub snapshot_hashes: Option<BTreeMap<[u8; 32], [u8; 32]>>,
    /// Optional inclusive `[first_slot, last_slot]` bounds for `epoch` to bind
    /// `slot` strictly to `epoch_e`.
    pub slot_range: Option<(u64, u64)>,
}

impl EpochInputs {
    /// Checked constructor returning `Err(FinalityError::StakeOverflow)` if the
    /// sum of stakes overflows `u64`.
    pub fn try_new(
        epoch: u64,
        stakes: BTreeMap<[u8; 32], u64>,
        keys: BTreeMap<[u8; 32], [u8; ML_DSA_44_PK_LEN]>,
    ) -> Result<Self, FinalityError> {
        let total_stake = stakes
            .values()
            .try_fold(0u64, |acc, &s| acc.checked_add(s))
            .ok_or(FinalityError::StakeOverflow { epoch })?;
        Ok(Self {
            epoch,
            total_stake,
            stakes,
            keys,
            snapshot_hashes: None,
            slot_range: None,
        })
    }

    pub fn new(
        epoch: u64,
        stakes: BTreeMap<[u8; 32], u64>,
        keys: BTreeMap<[u8; 32], [u8; ML_DSA_44_PK_LEN]>,
    ) -> Self {
        Self::try_new(epoch, stakes, keys).expect("epoch total stake overflows u64")
    }

    /// Bind this epoch to an explicit inclusive `[first_slot, last_slot]` range.
    pub fn with_slot_range(mut self, first_slot: u64, last_slot: u64) -> Self {
        self.slot_range = Some((first_slot, last_slot));
        self
    }

    /// Bind this epoch to standard mainnet slot boundaries (`epoch * 432_000 ..= (epoch + 1) * 432_000 - 1`).
    pub fn with_mainnet_schedule(self) -> Self {
        let first = self.epoch.saturating_mul(MAINNET_SLOTS_PER_EPOCH);
        let last = first
            .saturating_add(MAINNET_SLOTS_PER_EPOCH)
            .saturating_sub(1);
        self.with_slot_range(first, last)
    }

    /// Build `EpochInputs` from decoded on-chain `EpochStakes` and `EpochSnapshot` accounts.
    pub fn from_onchain_accounts(
        epoch_stakes: &EpochStakes,
        snapshot: Option<&EpochSnapshot>,
        keys: BTreeMap<[u8; 32], [u8; ML_DSA_44_PK_LEN]>,
    ) -> Result<Self, FinalityError> {
        if epoch_stakes.addresses.len() != epoch_stakes.stakes.len() {
            return Err(FinalityError::InvalidEpochStakes {
                epoch: epoch_stakes.epoch,
            });
        }
        let mut stakes = BTreeMap::new();
        let mut sum: u64 = 0;
        for (addr, &stake) in epoch_stakes.addresses.iter().zip(&epoch_stakes.stakes) {
            if stakes.insert(*addr, stake).is_some() {
                return Err(FinalityError::DuplicateStakeEntry {
                    epoch: epoch_stakes.epoch,
                    vote_account: *addr,
                });
            }
            sum = sum
                .checked_add(stake)
                .ok_or(FinalityError::StakeOverflow {
                    epoch: epoch_stakes.epoch,
                })?;
        }
        if sum != epoch_stakes.total_stake {
            return Err(FinalityError::TotalStakeMismatch {
                epoch: epoch_stakes.epoch,
                header_total: epoch_stakes.total_stake,
                sum_total: sum,
            });
        }

        let snapshot_hashes = match snapshot {
            Some(snap) => {
                if snap.epoch != epoch_stakes.epoch {
                    return Err(FinalityError::SnapshotEpochMismatch {
                        expected: epoch_stakes.epoch,
                        actual: snap.epoch,
                    });
                }
                if !snap.is_complete() {
                    return Err(FinalityError::SnapshotIncomplete { epoch: snap.epoch });
                }
                if snap.key_hashes.len() != epoch_stakes.addresses.len() {
                    return Err(FinalityError::SnapshotLengthMismatch {
                        expected: epoch_stakes.addresses.len(),
                        actual: snap.key_hashes.len(),
                    });
                }
                let mut map = BTreeMap::new();
                for (addr, hash) in epoch_stakes.addresses.iter().zip(&snap.key_hashes) {
                    if *hash != [0u8; 32] {
                        map.insert(*addr, *hash);
                    }
                }
                Some(map)
            }
            None => None,
        };

        Ok(Self {
            epoch: epoch_stakes.epoch,
            total_stake: epoch_stakes.total_stake,
            stakes,
            keys,
            snapshot_hashes,
            slot_range: None,
        })
    }

    /// Attach snapshot hash commitments aligned with `epoch_stakes`.
    pub fn with_snapshot(
        mut self,
        epoch_stakes: &EpochStakes,
        snapshot: &EpochSnapshot,
    ) -> Result<Self, FinalityError> {
        if self.epoch != epoch_stakes.epoch {
            return Err(FinalityError::SnapshotEpochMismatch {
                expected: self.epoch,
                actual: epoch_stakes.epoch,
            });
        }
        let built = Self::from_onchain_accounts(epoch_stakes, Some(snapshot), BTreeMap::new())?;
        self.snapshot_hashes = built.snapshot_hashes;
        Ok(self)
    }

    pub fn stake_of(&self, vote_account: &[u8; 32]) -> u64 {
        self.stakes.get(vote_account).copied().unwrap_or(0)
    }
}

/// Cryptographically verifiable proof that a vote account equivocated on `slot`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EquivocationProof {
    pub vote_account: [u8; 32],
    pub slot: u64,
    pub block_id_a: [u8; 32],
    pub sig_a: [u8; ML_DSA_44_SIG_LEN],
    pub block_id_b: [u8; 32],
    pub sig_b: [u8; ML_DSA_44_SIG_LEN],
}

impl EquivocationProof {
    /// Independently verify that both conflicting signatures are valid under `pk`.
    pub fn verify(&self, pk: &[u8; ML_DSA_44_PK_LEN]) -> bool {
        self.verify_with_keys(pk, pk)
    }

    /// Independently verify conflicting signatures across a key rotation (`pk_a`
    /// signed `block_id_a` and `pk_b` signed `block_id_b`).
    pub fn verify_with_keys(
        &self,
        pk_a: &[u8; ML_DSA_44_PK_LEN],
        pk_b: &[u8; ML_DSA_44_PK_LEN],
    ) -> bool {
        if self.block_id_a == self.block_id_b {
            return false;
        }
        verify_vote(pk_a, self.slot, &self.block_id_a, &self.sig_a).is_ok()
            && verify_vote(pk_b, self.slot, &self.block_id_b, &self.sig_b).is_ok()
    }
}

/// Detailed verification report for a two-epoch finality check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerificationReport {
    pub slot: u64,
    pub block_id: [u8; 32],
    pub epoch_e: u64,
    pub epoch_e1: u64,
    pub total_stake_e: u64,
    pub total_stake_e1: u64,
    pub admitted_stake_e: u64,
    pub admitted_stake_e1: u64,
    pub meets_threshold_e: bool,
    pub meets_threshold_e1: bool,
    pub finalized: bool,
    pub admitted_voters: BTreeSet<[u8; 32]>,
    pub excluded_shared_keys: BTreeSet<[u8; 32]>,
    pub rejected_snapshot_mismatches: BTreeSet<[u8; 32]>,
    pub rejected_invalid_signatures: usize,
    pub duplicate_votes_ignored: usize,
    pub wrong_target_votes: usize,
    pub missing_key_or_stake_votes: usize,
    pub equivocations: Vec<EquivocationProof>,
}

/// Proof accepted by [`verify_two_epoch_finality`] and consumed by [`FinalityTracker`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedTwoEpochFinality {
    pub report: VerificationReport,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FinalityError {
    NonConsecutiveEpochs {
        epoch_e: u64,
        epoch_e1: u64,
    },
    ZeroTotalStake {
        epoch: u64,
    },
    StakeOverflow {
        epoch: u64,
    },
    InvalidEpochStakes {
        epoch: u64,
    },
    DuplicateStakeEntry {
        epoch: u64,
        vote_account: [u8; 32],
    },
    TotalStakeMismatch {
        epoch: u64,
        header_total: u64,
        sum_total: u64,
    },
    SlotOutOfEpochRange {
        epoch: u64,
        slot: u64,
        first_slot: u64,
        last_slot: u64,
    },
    SnapshotEpochMismatch {
        expected: u64,
        actual: u64,
    },
    SnapshotIncomplete {
        epoch: u64,
    },
    SnapshotLengthMismatch {
        expected: usize,
        actual: usize,
    },
    InsufficientStake(Box<VerificationReport>),
    ConflictingEpochProof {
        epoch: u64,
        existing_slot: u64,
        existing_block_id: [u8; 32],
        new_slot: u64,
        new_block_id: [u8; 32],
    },
    NonMonotonicEpochSlot {
        epoch: u64,
        slot: u64,
        other_epoch: u64,
        other_slot: u64,
    },
    EpochBeforeStart {
        start_epoch: u64,
        epoch: u64,
    },
}

impl core::fmt::Display for FinalityError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NonConsecutiveEpochs { epoch_e, epoch_e1 } => {
                write!(f, "epochs must be consecutive: got {epoch_e} and {epoch_e1}")
            }
            Self::ZeroTotalStake { epoch } => write!(f, "epoch {epoch} has zero total stake"),
            Self::StakeOverflow { epoch } => write!(f, "epoch {epoch} stake sum overflows u64"),
            Self::InvalidEpochStakes { epoch } => {
                write!(f, "epoch {epoch} stakes arrays have mismatched lengths")
            }
            Self::DuplicateStakeEntry { epoch, .. } => {
                write!(f, "duplicate vote account in epoch {epoch} stakes")
            }
            Self::TotalStakeMismatch {
                epoch,
                header_total,
                sum_total,
            } => write!(
                f,
                "epoch {epoch} total_stake mismatch: header={header_total}, sum={sum_total}"
            ),
            Self::SlotOutOfEpochRange {
                epoch,
                slot,
                first_slot,
                last_slot,
            } => write!(
                f,
                "slot {slot} outside epoch {epoch} range [{first_slot}, {last_slot}]"
            ),
            Self::SnapshotEpochMismatch { expected, actual } => {
                write!(f, "snapshot epoch mismatch: expected {expected}, got {actual}")
            }
            Self::SnapshotIncomplete { epoch } => {
                write!(f, "epoch snapshot for epoch {epoch} is not complete")
            }
            Self::SnapshotLengthMismatch { expected, actual } => {
                write!(f, "snapshot key_hashes length mismatch: expected {expected}, got {actual}")
            }
            Self::InsufficientStake(r) => write!(
                f,
                "two-epoch 60% threshold not met for slot {} (E={}: {}/{}, E+1={}: {}/{})",
                r.slot,
                r.epoch_e,
                r.admitted_stake_e,
                r.total_stake_e,
                r.epoch_e1,
                r.admitted_stake_e1,
                r.total_stake_e1
            ),
            Self::ConflictingEpochProof {
                epoch,
                existing_slot,
                new_slot,
                ..
            } => write!(
                f,
                "conflicting finality proof for epoch {epoch}: existing slot {existing_slot} vs new slot {new_slot}"
            ),
            Self::NonMonotonicEpochSlot {
                epoch,
                slot,
                other_epoch,
                other_slot,
            } => write!(
                f,
                "non-monotonic epoch slot: epoch {epoch} slot {slot} violates order against epoch {other_epoch} slot {other_slot}"
            ),
            Self::EpochBeforeStart { start_epoch, epoch } => {
                write!(f, "epoch {epoch} precedes tracker start epoch {start_epoch}")
            }
        }
    }
}

impl std::error::Error for FinalityError {}

// ---------------------------------------------------------------------------
// Exact integer threshold & key-uniqueness helpers
// ---------------------------------------------------------------------------

/// Exact SIMD-0772 threshold: `5 * stake >= 3 * total` with `total > 0`.
#[inline]
pub fn meets_slow_quorum(stake: u64, total: u64) -> bool {
    total > 0 && (stake as u128) * 5 >= (total as u128) * 3
}

fn check_snapshot_binding(
    epoch: &EpochInputs,
    vote_account: &[u8; 32],
    pk: &[u8; ML_DSA_44_PK_LEN],
) -> bool {
    match &epoch.snapshot_hashes {
        None => true,
        Some(hashes) => match hashes.get(vote_account) {
            Some(expected) => &sha256(pk) == expected,
            None => false,
        },
    }
}

/// Find all vote accounts that share an ML-DSA-44 public key (or committed
/// snapshot key hash) with at least one other distinct vote account in
/// `epoch_e` or `epoch_e1` (including cross-epoch key sharing).
///
/// When `snapshot_hashes` are present, only witness keys authenticated by the
/// snapshot are considered (blocking unauthenticated witness poisoning), AND
/// all non-zero snapshot hashes themselves are checked directly (blocking
/// witness-omission bypasses).
pub fn find_shared_key_exclusions(
    epoch_e: &EpochInputs,
    epoch_e1: &EpochInputs,
) -> BTreeSet<[u8; 32]> {
    let mut hash_owners: HashMap<[u8; 32], BTreeSet<[u8; 32]>> = HashMap::new();

    for epoch in [epoch_e, epoch_e1] {
        if let Some(snap_hashes) = &epoch.snapshot_hashes {
            for (vote_acct, pk_hash) in snap_hashes {
                if *pk_hash != [0u8; 32] {
                    hash_owners.entry(*pk_hash).or_default().insert(*vote_acct);
                }
            }
        }
        for (vote_acct, pk) in &epoch.keys {
            if check_snapshot_binding(epoch, vote_acct, pk) {
                hash_owners.entry(sha256(pk)).or_default().insert(*vote_acct);
            }
        }
    }

    let mut excluded = BTreeSet::new();
    for owners in hash_owners.values() {
        if owners.len() > 1 {
            excluded.extend(owners.iter().copied());
        }
    }
    excluded
}

// ---------------------------------------------------------------------------
// Equivocation detection
// ---------------------------------------------------------------------------

/// Stateful equivocation detector across one or many vote bundles.
///
/// Only emits an [`EquivocationProof`] when **both** conflicting signatures
/// cryptographically verify against the vote account's active ML-DSA-44 key.
#[derive(Default)]
pub struct EquivocationDetector {
    seen: HashMap<(u64, [u8; 32]), ([u8; 32], [u8; ML_DSA_44_SIG_LEN])>,
    emitted: HashSet<(u64, [u8; 32], [u8; 32], [u8; 32])>,
}

impl EquivocationDetector {
    pub fn new() -> Self {
        Self::default()
    }

    /// Inspect `vote` against `pk`. Returns `Some(EquivocationProof)` if a
    /// conflicting valid vote was previously observed for the same `(slot, vote_account)`.
    pub fn observe(
        &mut self,
        vote: &FinalityVote,
        pk: &[u8; ML_DSA_44_PK_LEN],
    ) -> Option<EquivocationProof> {
        if verify_vote(pk, vote.slot, &vote.block_id, &vote.signature).is_err() {
            return None;
        }
        let key = (vote.slot, vote.vote_account);
        match self.seen.get(&key) {
            None => {
                self.seen.insert(key, (vote.block_id, vote.signature));
                None
            }
            Some((existing_block, existing_sig)) => {
                if *existing_block == vote.block_id {
                    None
                } else if self
                    .emitted
                    .insert((vote.slot, vote.vote_account, *existing_block, vote.block_id))
                {
                    Some(EquivocationProof {
                        vote_account: vote.vote_account,
                        slot: vote.slot,
                        block_id_a: *existing_block,
                        sig_a: *existing_sig,
                        block_id_b: vote.block_id,
                        sig_b: vote.signature,
                    })
                } else {
                    None
                }
            }
        }
    }
}

/// Detect all equivocations within a single slice of votes using `keys`.
pub fn detect_equivocations(
    votes: &[FinalityVote],
    keys: &BTreeMap<[u8; 32], [u8; ML_DSA_44_PK_LEN]>,
) -> Vec<EquivocationProof> {
    let mut detector = EquivocationDetector::new();
    let mut proofs = Vec::new();
    for vote in votes {
        if let Some(pk) = keys.get(&vote.vote_account)
            && let Some(proof) = detector.observe(vote, pk)
        {
            proofs.push(proof);
        }
    }
    proofs
}

// ---------------------------------------------------------------------------
// Two-epoch verification
// ---------------------------------------------------------------------------

/// Verify a SIMD-0772 two-epoch finality proof and return the full report
/// regardless of whether the 60% threshold was met.
pub fn verify_two_epoch_finality_report(
    slot: u64,
    block_id: [u8; 32],
    epoch_e: &EpochInputs,
    epoch_e1: &EpochInputs,
    votes: &[FinalityVote],
) -> Result<VerificationReport, FinalityError> {
    verify_inner(slot, block_id, epoch_e, epoch_e1, votes, None)
}

/// Verify a SIMD-0772 two-epoch finality proof using precomputed
/// [`PreparedVerifyingKey<false>`] caches **keyed by `sha256(pk)`**.
pub fn verify_two_epoch_finality_prepared_report(
    slot: u64,
    block_id: [u8; 32],
    epoch_e: &EpochInputs,
    epoch_e1: &EpochInputs,
    votes: &[FinalityVote],
    prepared_keys_by_pk_hash: &HashMap<[u8; 32], PreparedVerifyingKey<false>>,
) -> Result<VerificationReport, FinalityError> {
    verify_inner(
        slot,
        block_id,
        epoch_e,
        epoch_e1,
        votes,
        Some(prepared_keys_by_pk_hash),
    )
}

/// Verify a SIMD-0772 two-epoch finality proof, returning `Err(InsufficientStake)`
/// if either epoch's intersection stake falls below 60%.
pub fn verify_two_epoch_finality(
    slot: u64,
    block_id: [u8; 32],
    epoch_e: &EpochInputs,
    epoch_e1: &EpochInputs,
    votes: &[FinalityVote],
) -> Result<VerifiedTwoEpochFinality, FinalityError> {
    let report = verify_two_epoch_finality_report(slot, block_id, epoch_e, epoch_e1, votes)?;
    if report.finalized {
        Ok(VerifiedTwoEpochFinality { report })
    } else {
        Err(FinalityError::InsufficientStake(Box::new(report)))
    }
}

/// Same as [`verify_two_epoch_finality`] but uses precomputed
/// `PreparedVerifyingKey<false>` caches **keyed by `sha256(pk)`**.
pub fn verify_two_epoch_finality_prepared(
    slot: u64,
    block_id: [u8; 32],
    epoch_e: &EpochInputs,
    epoch_e1: &EpochInputs,
    votes: &[FinalityVote],
    prepared_keys_by_pk_hash: &HashMap<[u8; 32], PreparedVerifyingKey<false>>,
) -> Result<VerifiedTwoEpochFinality, FinalityError> {
    let report = verify_two_epoch_finality_prepared_report(
        slot,
        block_id,
        epoch_e,
        epoch_e1,
        votes,
        prepared_keys_by_pk_hash,
    )?;
    if report.finalized {
        Ok(VerifiedTwoEpochFinality { report })
    } else {
        Err(FinalityError::InsufficientStake(Box::new(report)))
    }
}

fn verify_inner(
    slot: u64,
    block_id: [u8; 32],
    epoch_e: &EpochInputs,
    epoch_e1: &EpochInputs,
    votes: &[FinalityVote],
    prepared_keys_by_pk_hash: Option<&HashMap<[u8; 32], PreparedVerifyingKey<false>>>,
) -> Result<VerificationReport, FinalityError> {
    if epoch_e.epoch.checked_add(1) != Some(epoch_e1.epoch) {
        return Err(FinalityError::NonConsecutiveEpochs {
            epoch_e: epoch_e.epoch,
            epoch_e1: epoch_e1.epoch,
        });
    }
    if epoch_e.total_stake == 0 {
        return Err(FinalityError::ZeroTotalStake {
            epoch: epoch_e.epoch,
        });
    }
    if epoch_e1.total_stake == 0 {
        return Err(FinalityError::ZeroTotalStake {
            epoch: epoch_e1.epoch,
        });
    }
    if let Some((first_slot, last_slot)) = epoch_e.slot_range
        && (slot < first_slot || slot > last_slot)
    {
        return Err(FinalityError::SlotOutOfEpochRange {
            epoch: epoch_e.epoch,
            slot,
            first_slot,
            last_slot,
        });
    }

    let excluded_shared_keys = find_shared_key_exclusions(epoch_e, epoch_e1);
    let target_msg = vote_message(slot, &block_id);

    let verify_sig =
        |pk: &[u8; ML_DSA_44_PK_LEN], msg: &[u8], sig: &[u8; ML_DSA_44_SIG_LEN]| -> bool {
            if let Some(cache) = prepared_keys_by_pk_hash
                && let Some(prep) = cache.get(&sha256(pk))
            {
                return verify_with_prepared_context(prep, msg, SIMD_0772_VOTE_CONTEXT, sig)
                    .is_ok();
            }
            crate::crypto::verify_with_context(pk, msg, SIMD_0772_VOTE_CONTEXT, sig).is_ok()
        };

    let mut admitted_voters = BTreeSet::new();
    let mut rejected_snapshot_mismatches = BTreeSet::new();
    let mut rejected_invalid_signatures = 0usize;
    let mut duplicate_votes_ignored = 0usize;
    let mut wrong_target_votes = 0usize;
    let mut missing_key_or_stake_votes = 0usize;
    let mut equivocations = Vec::new();
    let mut emitted_equivocations: HashSet<([u8; 32], [u8; 32], [u8; 32])> = HashSet::new();
    let mut equivocating_accounts = BTreeSet::new();

    // First verified vote per `vote_account` for `slot` (covers both `pk_e` and `pk_e1`
    // so both same-key and cross-rotation-key double-signing are caught).
    let mut verified_for_slot: HashMap<[u8; 32], ([u8; 32], [u8; ML_DSA_44_SIG_LEN])> =
        HashMap::new();
    let mut record_verified_vote =
        |acct: [u8; 32], blk: [u8; 32], sig: [u8; ML_DSA_44_SIG_LEN]| {
            match verified_for_slot.get(&acct) {
                Some((prev_block, prev_sig)) if *prev_block != blk => {
                    equivocating_accounts.insert(acct);
                    if emitted_equivocations.insert((acct, *prev_block, blk)) {
                        equivocations.push(EquivocationProof {
                            vote_account: acct,
                            slot,
                            block_id_a: *prev_block,
                            sig_a: *prev_sig,
                            block_id_b: blk,
                            sig_b: sig,
                        });
                    }
                }
                None => {
                    verified_for_slot.insert(acct, (blk, sig));
                }
                _ => {}
            }
        };

    let mut verified_e: BTreeSet<[u8; 32]> = BTreeSet::new();
    let mut verified_e1: BTreeSet<[u8; 32]> = BTreeSet::new();
    let mut seen_target_sigs: HashSet<([u8; 32], [u8; 32])> = HashSet::new();

    for vote in votes {
        // Must have stake and active key in epoch E.
        let Some(pk_e) = epoch_e.keys.get(&vote.vote_account) else {
            missing_key_or_stake_votes += 1;
            continue;
        };
        let stake_e = epoch_e.stake_of(&vote.vote_account);
        if stake_e == 0 {
            missing_key_or_stake_votes += 1;
            continue;
        }
        if excluded_shared_keys.contains(&vote.vote_account) {
            continue;
        }
        // Snapshot hash commitment check for epoch E.
        if !check_snapshot_binding(epoch_e, &vote.vote_account, pk_e) {
            rejected_snapshot_mismatches.insert(vote.vote_account);
            continue;
        }

        // Handle votes targeting a different slot.
        if vote.slot != slot {
            wrong_target_votes += 1;
            continue;
        }

        // Resolve optional E+1 key and check its snapshot binding when staked.
        let stake_e1 = epoch_e1.stake_of(&vote.vote_account);
        let pk_e1_raw = epoch_e1.keys.get(&vote.vote_account);
        let pk_e1_valid = match pk_e1_raw {
            Some(k1) if stake_e1 > 0 => {
                if check_snapshot_binding(epoch_e1, &vote.vote_account, k1) {
                    Some(k1)
                } else {
                    rejected_snapshot_mismatches.insert(vote.vote_account);
                    None
                }
            }
            _ => None,
        };
        let rotated = pk_e1_valid.is_some_and(|k1| k1 != pk_e);

        // Check conflicting block_id for the same slot (equivocation under pk_e OR pk_e1).
        if vote.block_id != block_id {
            wrong_target_votes += 1;
            let other_msg = vote_message(vote.slot, &vote.block_id);
            let valid_under_e = verify_sig(pk_e, &other_msg, &vote.signature);
            let valid_under_e1 = !valid_under_e
                && rotated
                && pk_e1_valid.is_some_and(|k1| verify_sig(k1, &other_msg, &vote.signature));
            if valid_under_e || valid_under_e1 {
                record_verified_vote(vote.vote_account, vote.block_id, vote.signature);
            }
            continue;
        }

        // Exact duplicate `(vote_account, sha256(sig))` deduplication.
        let sig_hash = sha256(&vote.signature);
        if !seen_target_sigs.insert((vote.vote_account, sig_hash)) {
            duplicate_votes_ignored += 1;
            continue;
        }

        let already_e = verified_e.contains(&vote.vote_account);
        let already_e1 = verified_e1.contains(&vote.vote_account);
        if already_e && (!rotated || already_e1) {
            duplicate_votes_ignored += 1;
            continue;
        }

        // Verify under pk_e if not yet verified for E.
        let mut matched_any = false;
        if !already_e && verify_sig(pk_e, &target_msg, &vote.signature) {
            matched_any = true;
            verified_e.insert(vote.vote_account);
            record_verified_vote(vote.vote_account, vote.block_id, vote.signature);
        }

        // Check admission into epoch E+1 (intersection S).
        if let Some(k1) = pk_e1_valid {
            if !rotated {
                if matched_any {
                    verified_e1.insert(vote.vote_account);
                }
            } else if !already_e1 && !matched_any && verify_sig(k1, &target_msg, &vote.signature) {
                matched_any = true;
                verified_e1.insert(vote.vote_account);
                record_verified_vote(vote.vote_account, vote.block_id, vote.signature);
            }
        }

        if !matched_any {
            rejected_invalid_signatures += 1;
            continue;
        }

        if verified_e.contains(&vote.vote_account) && verified_e1.contains(&vote.vote_account) {
            admitted_voters.insert(vote.vote_account);
        }
    }

    // Never credit stake to a proven equivocator in this slot.
    for acct in &equivocating_accounts {
        admitted_voters.remove(acct);
    }

    let admitted_stake_e: u64 = admitted_voters
        .iter()
        .try_fold(0u64, |acc, v| acc.checked_add(epoch_e.stake_of(v)))
        .ok_or(FinalityError::StakeOverflow {
            epoch: epoch_e.epoch,
        })?;
    let admitted_stake_e1: u64 = admitted_voters
        .iter()
        .try_fold(0u64, |acc, v| acc.checked_add(epoch_e1.stake_of(v)))
        .ok_or(FinalityError::StakeOverflow {
            epoch: epoch_e1.epoch,
        })?;
    let meets_threshold_e = meets_slow_quorum(admitted_stake_e, epoch_e.total_stake);
    let meets_threshold_e1 = meets_slow_quorum(admitted_stake_e1, epoch_e1.total_stake);

    Ok(VerificationReport {
        slot,
        block_id,
        epoch_e: epoch_e.epoch,
        epoch_e1: epoch_e1.epoch,
        total_stake_e: epoch_e.total_stake,
        total_stake_e1: epoch_e1.total_stake,
        admitted_stake_e,
        admitted_stake_e1,
        meets_threshold_e,
        meets_threshold_e1,
        finalized: meets_threshold_e && meets_threshold_e1,
        admitted_voters,
        excluded_shared_keys,
        rejected_snapshot_mismatches,
        rejected_invalid_signatures,
        duplicate_votes_ignored,
        wrong_target_votes,
        missing_key_or_stake_votes,
        equivocations,
    })
}

// ---------------------------------------------------------------------------
// Multi-epoch finality continuity tracker (SIMD-0772)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinalizedCheckpoint {
    pub epoch: u64,
    pub slot: u64,
    pub block_id: [u8; 32],
}

/// Exact SIMD-0772 "Reporting finality across epochs" tracker.
///
/// Post-quantum finality is only reported through the highest epoch `H` such
/// that **every** epoch in `start_epoch..=H` has a direct post-quantum finality
/// proof with strictly increasing slots (`prev_epoch.slot < epoch.slot < next_epoch.slot`).
/// If epoch `E + 1` lacks a proof, proofs for `E + 2`, `E + 3`, ... are
/// buffered and withheld until `E + 1`'s proof arrives.
#[derive(Clone, Debug)]
pub struct FinalityTracker {
    start_epoch: u64,
    proven: BTreeMap<u64, FinalizedCheckpoint>,
}

impl FinalityTracker {
    pub fn new(start_epoch: u64) -> Self {
        Self {
            start_epoch,
            proven: BTreeMap::new(),
        }
    }

    pub fn start_epoch(&self) -> u64 {
        self.start_epoch
    }

    /// Record a verified two-epoch finality proof covering `proof.report.epoch_e`.
    pub fn record_verified(
        &mut self,
        proof: &VerifiedTwoEpochFinality,
    ) -> Result<Option<u64>, FinalityError> {
        self.record_epoch_proof(
            proof.report.epoch_e,
            proof.report.slot,
            proof.report.block_id,
        )
    }

    /// Record a direct post-quantum proof for `epoch` and return the updated
    /// `highest_continuous_epoch()`.
    pub fn record_epoch_proof(
        &mut self,
        epoch: u64,
        slot: u64,
        block_id: [u8; 32],
    ) -> Result<Option<u64>, FinalityError> {
        if epoch < self.start_epoch {
            return Err(FinalityError::EpochBeforeStart {
                start_epoch: self.start_epoch,
                epoch,
            });
        }
        if let Some(existing) = self.proven.get(&epoch) {
            if existing.slot != slot || existing.block_id != block_id {
                return Err(FinalityError::ConflictingEpochProof {
                    epoch,
                    existing_slot: existing.slot,
                    existing_block_id: existing.block_id,
                    new_slot: slot,
                    new_block_id: block_id,
                });
            }
            return Ok(self.highest_continuous_epoch());
        }
        // Enforce strict slot monotonicity against neighboring proven epochs so
        // an older epoch's vote bundle can never be replayed to bridge an epoch gap.
        if let Some((&prev_epoch, prev_cp)) = self.proven.range(..epoch).next_back()
            && prev_cp.slot >= slot
        {
            return Err(FinalityError::NonMonotonicEpochSlot {
                epoch,
                slot,
                other_epoch: prev_epoch,
                other_slot: prev_cp.slot,
            });
        }
        if let Some((&next_epoch, next_cp)) = self
            .proven
            .range((Bound::Excluded(epoch), Bound::Unbounded))
            .next()
            && slot >= next_cp.slot
        {
            return Err(FinalityError::NonMonotonicEpochSlot {
                epoch,
                slot,
                other_epoch: next_epoch,
                other_slot: next_cp.slot,
            });
        }

        self.proven.insert(
            epoch,
            FinalizedCheckpoint {
                epoch,
                slot,
                block_id,
            },
        );
        Ok(self.highest_continuous_epoch())
    }

    /// Highest epoch `H >= start_epoch` such that every epoch in
    /// `start_epoch..=H` has a direct post-quantum proof.
    pub fn highest_continuous_epoch(&self) -> Option<u64> {
        let mut cursor = self.start_epoch;
        let mut highest = None;
        while self.proven.contains_key(&cursor) {
            highest = Some(cursor);
            match cursor.checked_add(1) {
                Some(next) => cursor = next,
                None => break,
            }
        }
        highest
    }

    pub fn is_epoch_finalized(&self, epoch: u64) -> bool {
        self.highest_continuous_epoch()
            .is_some_and(|h| epoch >= self.start_epoch && epoch <= h)
    }

    /// Return all missing epochs strictly between `start_epoch` and the highest buffered proof.
    pub fn missing_epochs(&self) -> Vec<u64> {
        let Some(&max_proven) = self.proven.keys().next_back() else {
            return Vec::new();
        };
        (self.start_epoch..=max_proven)
            .filter(|e| !self.proven.contains_key(e))
            .collect()
    }

    pub fn get_checkpoint(&self, epoch: u64) -> Option<&FinalizedCheckpoint> {
        self.proven.get(&epoch)
    }
}
