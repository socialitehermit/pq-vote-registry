//! Account decoders for `pq-vote-registry` and
//! `blueshift-gg/epoch-stakes-program`.

use crate::{
    ML_DSA_44_PK_LEN, ML_DSA_44_PREPARED_LEN, PQES_DISC, PQF1_DISC, PQKC_DISC, PQPR_DISC,
};

// ---------------------------------------------------------------------------
// Fixed account layout lengths
// ---------------------------------------------------------------------------

pub const VOTE_KEY_RECORD_LEN: usize = 4_008;
pub const KEY_CLAIM_LEN: usize = 40;
pub const PREPARE_SCRATCH_LEN: usize = 20_616;
pub const EPOCH_SNAPSHOT_HEADER_LEN: usize = 48;
pub const EPOCH_STAKES_HEADER_LEN: usize = 24;
pub const EPOCH_STAKES_ENTRY_LEN: usize = 40;

// VoteKeyRecord flag bits
pub const FLAG_HAS_ACTIVE: u32 = 1;
pub const FLAG_HAS_PREVIOUS: u32 = 2;
pub const FLAG_HAS_PENDING: u32 = 4;
pub const FLAG_PENDING_UNREGISTER: u32 = 8;

// PrepareScratch flag bits
pub const SCRATCH_FLAG_PREPARED: u32 = 1;

// EpochSnapshot flag bits
pub const SNAPSHOT_FLAG_COMPLETE: u16 = 1;
pub const SNAPSHOT_FLAG_AG_SLOW_60: u16 = 2;
pub const SNAPSHOT_FLAG_SUPERMAJORITY_67: u16 = 4;
pub const SNAPSHOT_FLAG_AG_FAST_80: u16 = 8;

const _: () = {
    assert!(72 + 3 * ML_DSA_44_PK_LEN == VOTE_KEY_RECORD_LEN);
    assert!(72 + ML_DSA_44_PREPARED_LEN == PREPARE_SCRATCH_LEN);
};

// ---------------------------------------------------------------------------
// Error type
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// Account buffer is shorter than the required header or payload.
    TooShort { expected: usize, actual: usize },
    /// Leading 4-byte LE discriminant did not match the expected value.
    InvalidDiscriminant { expected: u32, actual: u32 },
    /// EpochStakes account has `count == 0` (empty / invalidated).
    EmptyEpochStakes,
}

impl core::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::TooShort { expected, actual } => {
                write!(f, "account data too short: expected >= {expected}, got {actual}")
            }
            Self::InvalidDiscriminant { expected, actual } => {
                write!(f, "invalid discriminant: expected 0x{expected:08x}, got 0x{actual:08x}")
            }
            Self::EmptyEpochStakes => f.write_str("epoch stakes account is empty (count == 0)"),
        }
    }
}

impl std::error::Error for DecodeError {}

#[inline]
fn read_u16(data: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(data[offset..offset + 2].try_into().unwrap())
}

#[inline]
fn read_u32(data: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(data[offset..offset + 4].try_into().unwrap())
}

#[inline]
fn read_u64(data: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(data[offset..offset + 8].try_into().unwrap())
}

#[inline]
fn read_32(data: &[u8], offset: usize) -> [u8; 32] {
    data[offset..offset + 32].try_into().unwrap()
}

// ---------------------------------------------------------------------------
// VoteKeyRecord (4,008 B)
// ---------------------------------------------------------------------------

/// Decoded `VoteKeyRecord` account (`4,008 B`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VoteKeyRecord {
    pub flags: u32,
    pub active_since_epoch: u64,
    /// Inclusive lower bound for `previous_key` validity (`epoch >= previous_since_epoch`).
    pub previous_since_epoch: u64,
    /// Exclusive upper bound for `previous_key` validity (`epoch < previous_until_epoch`).
    pub previous_until_epoch: u64,
    pub pending_activate_epoch: u64,
    pub vote_account: [u8; 32],
    pub active_key: [u8; ML_DSA_44_PK_LEN],
    pub previous_key: [u8; ML_DSA_44_PK_LEN],
    pub pending_key: [u8; ML_DSA_44_PK_LEN],
}

impl VoteKeyRecord {
    /// Decode a `VoteKeyRecord` (`4,008 B`).
    pub fn decode(data: &[u8]) -> Result<Self, DecodeError> {
        if data.len() < VOTE_KEY_RECORD_LEN {
            return Err(DecodeError::TooShort {
                expected: VOTE_KEY_RECORD_LEN,
                actual: data.len(),
            });
        }
        let disc = read_u32(data, 0);
        if disc != PQF1_DISC {
            return Err(DecodeError::InvalidDiscriminant {
                expected: PQF1_DISC,
                actual: disc,
            });
        }
        let mut active_key = [0u8; ML_DSA_44_PK_LEN];
        let mut previous_key = [0u8; ML_DSA_44_PK_LEN];
        let mut pending_key = [0u8; ML_DSA_44_PK_LEN];
        active_key.copy_from_slice(&data[72..1384]);
        previous_key.copy_from_slice(&data[1384..2696]);
        pending_key.copy_from_slice(&data[2696..4008]);

        Ok(Self {
            flags: read_u32(data, 4),
            active_since_epoch: read_u64(data, 8),
            previous_since_epoch: read_u64(data, 16),
            previous_until_epoch: read_u64(data, 24),
            pending_activate_epoch: read_u64(data, 32),
            vote_account: read_32(data, 40),
            active_key,
            previous_key,
            pending_key,
        })
    }

    /// Encode this record into the exact 4,008-byte on-chain wire layout.
    pub fn encode(&self) -> [u8; VOTE_KEY_RECORD_LEN] {
        let mut out = [0u8; VOTE_KEY_RECORD_LEN];
        out[0..4].copy_from_slice(&PQF1_DISC.to_le_bytes());
        out[4..8].copy_from_slice(&self.flags.to_le_bytes());
        out[8..16].copy_from_slice(&self.active_since_epoch.to_le_bytes());
        out[16..24].copy_from_slice(&self.previous_since_epoch.to_le_bytes());
        out[24..32].copy_from_slice(&self.previous_until_epoch.to_le_bytes());
        out[32..40].copy_from_slice(&self.pending_activate_epoch.to_le_bytes());
        out[40..72].copy_from_slice(&self.vote_account);
        out[72..1384].copy_from_slice(&self.active_key);
        out[1384..2696].copy_from_slice(&self.previous_key);
        out[2696..4008].copy_from_slice(&self.pending_key);
        out
    }

    pub fn has_active(&self) -> bool {
        self.flags & FLAG_HAS_ACTIVE != 0
    }

    pub fn has_previous(&self) -> bool {
        self.flags & FLAG_HAS_PREVIOUS != 0
    }

    pub fn has_pending(&self) -> bool {
        self.flags & FLAG_HAS_PENDING != 0
    }

    pub fn is_pending_unregister(&self) -> bool {
        self.flags & FLAG_PENDING_UNREGISTER != 0
    }

    /// Return the effective ML-DSA-44 public key for `epoch`, invariant under
    /// `apply_roll_forward`: delayed activation (`pending_activate_epoch`),
    /// pending unregistration, active window (`epoch >= active_since_epoch`),
    /// and previous key window (`previous_since_epoch <= epoch < previous_until_epoch`).
    pub fn key_for_epoch(&self, epoch: u64) -> Option<&[u8; ML_DSA_44_PK_LEN]> {
        if self.has_pending() && epoch >= self.pending_activate_epoch {
            if self.is_pending_unregister() {
                return None;
            }
            return Some(&self.pending_key);
        }
        if self.has_active() && epoch >= self.active_since_epoch {
            return Some(&self.active_key);
        }
        if self.has_previous()
            && epoch >= self.previous_since_epoch
            && epoch < self.previous_until_epoch
        {
            return Some(&self.previous_key);
        }
        None
    }
}

// ---------------------------------------------------------------------------
// KeyClaim (40 B)
// ---------------------------------------------------------------------------

/// Decoded `KeyClaim` account (`40 B`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyClaim {
    pub reserved: u32,
    pub vote_account: [u8; 32],
}

impl KeyClaim {
    pub fn decode(data: &[u8]) -> Result<Self, DecodeError> {
        if data.len() < KEY_CLAIM_LEN {
            return Err(DecodeError::TooShort {
                expected: KEY_CLAIM_LEN,
                actual: data.len(),
            });
        }
        let disc = read_u32(data, 0);
        if disc != PQKC_DISC {
            return Err(DecodeError::InvalidDiscriminant {
                expected: PQKC_DISC,
                actual: disc,
            });
        }
        Ok(Self {
            reserved: read_u32(data, 4),
            vote_account: read_32(data, 8),
        })
    }

    pub fn encode(&self) -> [u8; KEY_CLAIM_LEN] {
        let mut out = [0u8; KEY_CLAIM_LEN];
        out[0..4].copy_from_slice(&PQKC_DISC.to_le_bytes());
        out[4..8].copy_from_slice(&self.reserved.to_le_bytes());
        out[8..40].copy_from_slice(&self.vote_account);
        out
    }
}

// ---------------------------------------------------------------------------
// PrepareScratch (20,616 B)
// ---------------------------------------------------------------------------

/// Decoded `PrepareScratch` header (`72 B`) + borrowed `prepared_key` (`20,544 B`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrepareScratchHeader {
    pub flags: u32,
    pub vote_account: [u8; 32],
    pub pk_sha256: [u8; 32],
}

impl PrepareScratchHeader {
    /// Decode the header and validate the full 20,616-byte account size.
    pub fn decode(data: &[u8]) -> Result<(Self, &[u8; ML_DSA_44_PREPARED_LEN]), DecodeError> {
        if data.len() < PREPARE_SCRATCH_LEN {
            return Err(DecodeError::TooShort {
                expected: PREPARE_SCRATCH_LEN,
                actual: data.len(),
            });
        }
        let disc = read_u32(data, 0);
        if disc != PQPR_DISC {
            return Err(DecodeError::InvalidDiscriminant {
                expected: PQPR_DISC,
                actual: disc,
            });
        }
        let header = Self {
            flags: read_u32(data, 4),
            vote_account: read_32(data, 8),
            pk_sha256: read_32(data, 40),
        };
        let prepared: &[u8; ML_DSA_44_PREPARED_LEN] =
            data[72..PREPARE_SCRATCH_LEN].try_into().unwrap();
        Ok((header, prepared))
    }

    pub fn is_prepared(&self) -> bool {
        self.flags & SCRATCH_FLAG_PREPARED != 0
    }
}

// ---------------------------------------------------------------------------
// EpochSnapshot (48 + 32 * count B)
// ---------------------------------------------------------------------------

/// Decoded `EpochSnapshot` account (`48 + 32 * count B`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochSnapshot {
    pub count: u16,
    pub synced_count: u16,
    pub epoch: u64,
    pub total_stake: u64,
    pub registered_stake: u64,
    pub registered_count: u16,
    pub flags: u16,
    pub reserved: [u8; 12],
    pub key_hashes: Vec<[u8; 32]>,
}

impl EpochSnapshot {
    /// Decode an `EpochSnapshot` (`48 + 32 * count B`).
    pub fn decode(data: &[u8]) -> Result<Self, DecodeError> {
        if data.len() < EPOCH_SNAPSHOT_HEADER_LEN {
            return Err(DecodeError::TooShort {
                expected: EPOCH_SNAPSHOT_HEADER_LEN,
                actual: data.len(),
            });
        }
        let disc = read_u32(data, 0);
        if disc != PQES_DISC {
            return Err(DecodeError::InvalidDiscriminant {
                expected: PQES_DISC,
                actual: disc,
            });
        }
        let count = read_u16(data, 4);
        let expected_len = EPOCH_SNAPSHOT_HEADER_LEN + 32 * count as usize;
        if data.len() < expected_len {
            return Err(DecodeError::TooShort {
                expected: expected_len,
                actual: data.len(),
            });
        }
        let mut reserved = [0u8; 12];
        reserved.copy_from_slice(&data[36..48]);
        let key_hashes = (0..count as usize)
            .map(|i| read_32(data, EPOCH_SNAPSHOT_HEADER_LEN + 32 * i))
            .collect();

        Ok(Self {
            count,
            synced_count: read_u16(data, 6),
            epoch: read_u64(data, 8),
            total_stake: read_u64(data, 16),
            registered_stake: read_u64(data, 24),
            registered_count: read_u16(data, 32),
            flags: read_u16(data, 34),
            reserved,
            key_hashes,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let count = u16::try_from(self.key_hashes.len()).expect("key_hashes len exceeds u16::MAX");
        let mut out = Vec::with_capacity(EPOCH_SNAPSHOT_HEADER_LEN + 32 * count as usize);
        out.extend_from_slice(&PQES_DISC.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&self.synced_count.to_le_bytes());
        out.extend_from_slice(&self.epoch.to_le_bytes());
        out.extend_from_slice(&self.total_stake.to_le_bytes());
        out.extend_from_slice(&self.registered_stake.to_le_bytes());
        out.extend_from_slice(&self.registered_count.to_le_bytes());
        out.extend_from_slice(&self.flags.to_le_bytes());
        out.extend_from_slice(&self.reserved);
        for h in &self.key_hashes {
            out.extend_from_slice(h);
        }
        out
    }

    pub fn is_complete(&self) -> bool {
        self.flags & SNAPSHOT_FLAG_COMPLETE != 0
    }

    pub fn meets_ag_slow_60(&self) -> bool {
        self.flags & SNAPSHOT_FLAG_AG_SLOW_60 != 0
    }

    pub fn meets_supermajority_67(&self) -> bool {
        self.flags & SNAPSHOT_FLAG_SUPERMAJORITY_67 != 0
    }

    pub fn meets_ag_fast_80(&self) -> bool {
        self.flags & SNAPSHOT_FLAG_AG_FAST_80 != 0
    }
}

// ---------------------------------------------------------------------------
// blueshift-gg/epoch-stakes-program layout (24 + 40 * n B, no discriminator)
// ---------------------------------------------------------------------------

/// Stake thresholds matching `blueshift-gg/epoch-stakes-program`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Threshold {
    /// Strictly more than 2/3 of total stake (TowerBFT supermajority).
    Supermajority,
    /// At least 60% of total stake (Alpenglow slow / SIMD-0772).
    AlpenglowSlow,
    /// At least 80% of total stake (Alpenglow fast).
    AlpenglowFast,
}

impl Threshold {
    /// Exact integer threshold check using `u128` (no overflow, no floating point).
    pub fn is_met(self, stake: u64, total: u64) -> bool {
        if total == 0 {
            return false;
        }
        let (s, t) = (stake as u128, total as u128);
        match self {
            Threshold::Supermajority => s * 3 > t * 2,
            Threshold::AlpenglowSlow => s * 5 >= t * 3,
            Threshold::AlpenglowFast => s * 5 >= t * 4,
        }
    }
}

/// Decoded `epoch-stakes-program` `current` / `previous` account (`24 + 40 * n B`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochStakes {
    pub epoch: u64,
    pub total_stake: u64,
    pub supermajority_index: u16,
    pub ag_slow_index: u16,
    pub ag_fast_index: u16,
    pub stakes: Vec<u64>,
    pub addresses: Vec<[u8; 32]>,
}

impl EpochStakes {
    /// Decode an `EpochStakes` account matching `epoch_stakes_sdk::state::EpochStakes::decode`.
    pub fn decode(data: &[u8]) -> Result<Self, DecodeError> {
        if data.len() < EPOCH_STAKES_HEADER_LEN {
            return Err(DecodeError::TooShort {
                expected: EPOCH_STAKES_HEADER_LEN,
                actual: data.len(),
            });
        }
        let count = read_u16(data, 16) as usize;
        if count == 0 {
            return Err(DecodeError::EmptyEpochStakes);
        }
        let expected_len = EPOCH_STAKES_HEADER_LEN + count * EPOCH_STAKES_ENTRY_LEN;
        if data.len() < expected_len {
            return Err(DecodeError::TooShort {
                expected: expected_len,
                actual: data.len(),
            });
        }
        let stakes = (0..count)
            .map(|i| read_u64(data, EPOCH_STAKES_HEADER_LEN + 8 * i))
            .collect();
        let addr_base = EPOCH_STAKES_HEADER_LEN + 8 * count;
        let addresses = (0..count)
            .map(|i| read_32(data, addr_base + 32 * i))
            .collect();

        Ok(Self {
            epoch: read_u64(data, 0),
            total_stake: read_u64(data, 8),
            supermajority_index: read_u16(data, 18),
            ag_slow_index: read_u16(data, 20),
            ag_fast_index: read_u16(data, 22),
            stakes,
            addresses,
        })
    }

    pub fn index_of(&self, vote_account: &[u8; 32]) -> Option<usize> {
        self.addresses.iter().position(|a| a == vote_account)
    }

    pub fn stake_of(&self, vote_account: &[u8; 32]) -> u64 {
        self.index_of(vote_account).map_or(0, |i| self.stakes[i])
    }

    pub fn threshold_index(&self, threshold: Threshold) -> usize {
        match threshold {
            Threshold::Supermajority => self.supermajority_index as usize,
            Threshold::AlpenglowSlow => self.ag_slow_index as usize,
            Threshold::AlpenglowFast => self.ag_fast_index as usize,
        }
    }

    /// Encode an `EpochStakes` account from `(vote_account, stake)` pairs,
    /// sorted canonically `(stake desc, address asc)`.
    pub fn from_stakes(epoch: u64, mut entries: Vec<([u8; 32], u64)>) -> Self {
        entries.retain(|(_, s)| *s > 0);
        entries.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let total_stake: u64 = entries
            .iter()
            .try_fold(0u64, |acc, (_, s)| acc.checked_add(*s))
            .expect("total epoch stake overflows u64");

        let first_crossing = |t: Threshold| -> u16 {
            let mut cum: u64 = 0;
            for (i, (_, s)) in entries.iter().enumerate() {
                cum += *s;
                if t.is_met(cum, total_stake) {
                    return u16::try_from(i).expect("validator count exceeds u16::MAX");
                }
            }
            u16::try_from(entries.len().saturating_sub(1)).expect("validator count exceeds u16::MAX")
        };

        let supermajority_index = first_crossing(Threshold::Supermajority);
        let ag_slow_index = first_crossing(Threshold::AlpenglowSlow);
        let ag_fast_index = first_crossing(Threshold::AlpenglowFast);
        let (addresses, stakes): (Vec<_>, Vec<_>) = entries.into_iter().unzip();
        Self {
            epoch,
            total_stake,
            supermajority_index,
            ag_slow_index,
            ag_fast_index,
            stakes,
            addresses,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let count = u16::try_from(self.stakes.len()).expect("stakes len exceeds u16::MAX") as usize;
        let mut out = Vec::with_capacity(EPOCH_STAKES_HEADER_LEN + count * EPOCH_STAKES_ENTRY_LEN);
        out.extend_from_slice(&self.epoch.to_le_bytes());
        out.extend_from_slice(&self.total_stake.to_le_bytes());
        out.extend_from_slice(&(count as u16).to_le_bytes());
        out.extend_from_slice(&self.supermajority_index.to_le_bytes());
        out.extend_from_slice(&self.ag_slow_index.to_le_bytes());
        out.extend_from_slice(&self.ag_fast_index.to_le_bytes());
        for s in &self.stakes {
            out.extend_from_slice(&s.to_le_bytes());
        }
        for a in &self.addresses {
            out.extend_from_slice(a);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vote_key_record_round_trip_and_key_for_epoch() {
        let mut active = [0u8; ML_DSA_44_PK_LEN];
        let mut prev = [0u8; ML_DSA_44_PK_LEN];
        let mut pending = [0u8; ML_DSA_44_PK_LEN];
        active[0] = 0xAA;
        prev[0] = 0xBB;
        pending[0] = 0xCC;

        let rec = VoteKeyRecord {
            flags: FLAG_HAS_ACTIVE | FLAG_HAS_PREVIOUS | FLAG_HAS_PENDING,
            active_since_epoch: 10,
            previous_since_epoch: 8,
            previous_until_epoch: 10,
            pending_activate_epoch: 12,
            vote_account: [7u8; 32],
            active_key: active,
            previous_key: prev,
            pending_key: pending,
        };
        let encoded = rec.encode();
        assert_eq!(encoded.len(), VOTE_KEY_RECORD_LEN);
        let decoded = VoteKeyRecord::decode(&encoded).unwrap();
        assert_eq!(decoded, rec);

        assert_eq!(decoded.key_for_epoch(7), None);
        assert_eq!(decoded.key_for_epoch(8), Some(&prev));
        assert_eq!(decoded.key_for_epoch(9), Some(&prev));
        assert_eq!(decoded.key_for_epoch(10), Some(&active));
        assert_eq!(decoded.key_for_epoch(11), Some(&active));
        assert_eq!(decoded.key_for_epoch(12), Some(&pending));

        let unreg = VoteKeyRecord {
            flags: FLAG_HAS_ACTIVE | FLAG_HAS_PENDING | FLAG_PENDING_UNREGISTER,
            ..rec
        };
        assert_eq!(unreg.key_for_epoch(11), Some(&active));
        assert_eq!(unreg.key_for_epoch(12), None);
    }

    #[test]
    fn key_claim_and_snapshot_round_trip() {
        let claim = KeyClaim {
            reserved: 0,
            vote_account: [9u8; 32],
        };
        let claim_bytes = claim.encode();
        assert_eq!(claim_bytes.len(), KEY_CLAIM_LEN);
        assert_eq!(KeyClaim::decode(&claim_bytes).unwrap(), claim);

        let snap = EpochSnapshot {
            count: 2,
            synced_count: 2,
            epoch: 1124,
            total_stake: 1000,
            registered_stake: 600,
            registered_count: 1,
            flags: SNAPSHOT_FLAG_COMPLETE | SNAPSHOT_FLAG_AG_SLOW_60,
            reserved: [0u8; 12],
            key_hashes: vec![[1u8; 32], [2u8; 32]],
        };
        let snap_bytes = snap.encode();
        assert_eq!(snap_bytes.len(), 48 + 64);
        let decoded = EpochSnapshot::decode(&snap_bytes).unwrap();
        assert_eq!(decoded, snap);
        assert!(decoded.is_complete());
        assert!(decoded.meets_ag_slow_60());
        assert!(!decoded.meets_supermajority_67());
    }

    #[test]
    fn rejects_short_and_bad_disc() {
        assert!(matches!(
            VoteKeyRecord::decode(&[0u8; 10]),
            Err(DecodeError::TooShort { .. })
        ));
        let mut bad = [0u8; VOTE_KEY_RECORD_LEN];
        bad[0..4].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
        assert!(matches!(
            VoteKeyRecord::decode(&bad),
            Err(DecodeError::InvalidDiscriminant { .. })
        ));
    }
}
