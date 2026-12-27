//! Exact `#[repr(C)]`, little-endian, 8-byte aligned account layouts for all
//! four program-owned account types, plus pure state-transition logic and
//! Solana vote account validation.

use {
    crate::{
        ACTIVATION_DELAY_EPOCHS, ML_DSA_44_PK_LEN, ML_DSA_44_PREPARED_LEN, VOTE_PROGRAM_ID,
        error::Error,
    },
    codama_macros::CodamaAccount,
    core::mem::{align_of, offset_of, size_of},
    pinocchio::{AccountView, error::ProgramError},
};

// Little-endian u32 account discriminants.
pub const PQF1_DISC: u32 = 0x3146_5150;
pub const PQKC_DISC: u32 = 0x434B_5150;
pub const PQPR_DISC: u32 = 0x5250_5150;
pub const PQES_DISC: u32 = 0x5345_5150;

// `VoteKeyRecord.flags` bits.
pub const FLAG_HAS_ACTIVE: u32 = 1;
pub const FLAG_HAS_PREVIOUS: u32 = 2;
pub const FLAG_HAS_PENDING: u32 = 4;
pub const FLAG_PENDING_UNREGISTER: u32 = 8;

// `PrepareScratch.flags` bits.
pub const SCRATCH_PREPARED: u32 = 1;

// `EpochSnapshot.flags` bits.
pub const SNAP_COMPLETE: u16 = 1;
pub const SNAP_AG_SLOW_60: u16 = 2;
pub const SNAP_SUPERMAJORITY_67: u16 = 4;
pub const SNAP_AG_FAST_80: u16 = 8;

// Fixed account sizes.
pub const VOTE_KEY_RECORD_LEN: usize = 4_008;
pub const KEY_CLAIM_LEN: usize = 40;
pub const PREPARE_SCRATCH_HEADER_LEN: usize = 72;
pub const PREPARE_SCRATCH_LEN: usize = PREPARE_SCRATCH_HEADER_LEN + ML_DSA_44_PREPARED_LEN;
pub const SNAPSHOT_HEADER_LEN: usize = 48;

// `EpochStakes` external layout offsets (`blueshift-gg/epoch-stakes-program`).
pub const ES_HEADER_LEN: usize = 24;
pub const ES_ENTRY_LEN: usize = 40;
pub const ES_OFFSET_EPOCH: usize = 0;
pub const ES_OFFSET_TOTAL_STAKE: usize = 8;
pub const ES_OFFSET_COUNT: usize = 16;

/// `VoteKeyRecord` (`4,008` bytes).
///
/// Tracks the active, previous, and pending ML-DSA-44 keys for a vote account.
#[derive(CodamaAccount)]
#[codama(discriminator(field = "discriminant"))]
#[codama(field(
    after,
    "active_key",
    fixed_size(bytes, 1312),
    docs = ["Currently active ML-DSA-44 public key."]
))]
#[codama(field(
    after,
    "previous_key",
    fixed_size(bytes, 1312),
    docs = ["Previous ML-DSA-44 public key retained for epoch E-1."]
))]
#[codama(field(
    after,
    "pending_key",
    fixed_size(bytes, 1312),
    docs = ["Pending ML-DSA-44 public key awaiting activation at `pending_activate_epoch`."]
))]
#[repr(C)]
pub struct VoteKeyRecord {
    #[codama(default_value = 826691920)]
    pub discriminant: u32,
    pub flags: u32,
    pub active_since_epoch: u64,
    pub previous_since_epoch: u64,
    pub previous_until_epoch: u64,
    pub pending_activate_epoch: u64,
    #[codama(type = public_key)]
    pub vote_account: [u8; 32],
}

pub const VKR_OFFSET_DISC: usize = offset_of!(VoteKeyRecord, discriminant);
pub const VKR_OFFSET_FLAGS: usize = offset_of!(VoteKeyRecord, flags);
pub const VKR_OFFSET_ACTIVE_SINCE: usize = offset_of!(VoteKeyRecord, active_since_epoch);
pub const VKR_OFFSET_PREVIOUS_SINCE: usize = offset_of!(VoteKeyRecord, previous_since_epoch);
pub const VKR_OFFSET_PREVIOUS_UNTIL: usize = offset_of!(VoteKeyRecord, previous_until_epoch);
pub const VKR_OFFSET_PENDING_ACTIVATE: usize = offset_of!(VoteKeyRecord, pending_activate_epoch);
pub const VKR_OFFSET_VOTE_ACCOUNT: usize = offset_of!(VoteKeyRecord, vote_account);
pub const VKR_HEADER_LEN: usize = size_of::<VoteKeyRecord>();
pub const VKR_OFFSET_ACTIVE_KEY: usize = VKR_HEADER_LEN;
pub const VKR_OFFSET_PREVIOUS_KEY: usize = VKR_OFFSET_ACTIVE_KEY + ML_DSA_44_PK_LEN;
pub const VKR_OFFSET_PENDING_KEY: usize = VKR_OFFSET_PREVIOUS_KEY + ML_DSA_44_PK_LEN;

const _: () = {
    assert!(PQF1_DISC == 826_691_920);
    assert!(VKR_HEADER_LEN == 72);
    assert!(VKR_OFFSET_ACTIVE_KEY == 72);
    assert!(VKR_OFFSET_PREVIOUS_KEY == 1384);
    assert!(VKR_OFFSET_PENDING_KEY == 2696);
    assert!(VKR_OFFSET_PENDING_KEY + ML_DSA_44_PK_LEN == VOTE_KEY_RECORD_LEN);
    assert!(align_of::<VoteKeyRecord>() == 8);
};

/// In-memory view of a `VoteKeyRecord`'s header rolled forward to `epoch`.
/// Avoids copying 4 KB onto the SBPF stack.
#[derive(Clone, Copy, Debug)]
pub struct RolledRecord {
    pub flags: u32,
    pub active_since_epoch: u64,
    pub previous_since_epoch: u64,
    pub previous_until_epoch: u64,
    pub pending_activate_epoch: u64,
    /// Slot offset (within record data) holding the logical active key, if any.
    pub active_key_offset: Option<usize>,
    /// Slot offset (within record data) holding the logical previous key, if any.
    pub previous_key_offset: Option<usize>,
    /// Slot offset (within record data) holding the logical pending key, if any.
    pub pending_key_offset: Option<usize>,
}

impl VoteKeyRecord {
    #[inline(always)]
    pub fn from_bytes(data: &[u8]) -> Result<&Self, ProgramError> {
        if data.len() < VOTE_KEY_RECORD_LEN || data.as_ptr().align_offset(align_of::<Self>()) != 0 {
            return Err(Error::InvalidAccount.into());
        }
        // SAFETY: length and alignment checked; all bit patterns valid.
        Ok(unsafe { &*(data.as_ptr() as *const Self) })
    }

    #[inline(always)]
    pub fn from_bytes_mut(data: &mut [u8]) -> Result<&mut Self, ProgramError> {
        if data.len() < VOTE_KEY_RECORD_LEN || data.as_ptr().align_offset(align_of::<Self>()) != 0 {
            return Err(Error::InvalidAccount.into());
        }
        // SAFETY: length and alignment checked; exclusive borrow.
        Ok(unsafe { &mut *(data.as_mut_ptr() as *mut Self) })
    }

    /// Pure in-memory roll-forward to `epoch` without mutating account bytes.
    #[inline(always)]
    pub fn rolled_forward(&self, epoch: u64) -> RolledRecord {
        let mut flags = self.flags;
        let mut active_since_epoch = self.active_since_epoch;
        let mut previous_since_epoch = self.previous_since_epoch;
        let mut previous_until_epoch = self.previous_until_epoch;
        let mut pending_activate_epoch = self.pending_activate_epoch;
        let mut active_key_offset = (flags & FLAG_HAS_ACTIVE != 0).then_some(VKR_OFFSET_ACTIVE_KEY);
        let mut previous_key_offset =
            (flags & FLAG_HAS_PREVIOUS != 0).then_some(VKR_OFFSET_PREVIOUS_KEY);
        let mut pending_key_offset = (flags & FLAG_HAS_PENDING != 0
            && flags & FLAG_PENDING_UNREGISTER == 0)
            .then_some(VKR_OFFSET_PENDING_KEY);

        if flags & FLAG_HAS_PENDING != 0 && epoch >= pending_activate_epoch {
            if flags & FLAG_HAS_ACTIVE != 0 {
                previous_key_offset = active_key_offset;
                previous_since_epoch = active_since_epoch;
                previous_until_epoch = pending_activate_epoch;
                flags |= FLAG_HAS_PREVIOUS;
            }
            if flags & FLAG_PENDING_UNREGISTER != 0 {
                active_key_offset = None;
                flags &= !FLAG_HAS_ACTIVE;
            } else {
                active_key_offset = pending_key_offset;
                flags |= FLAG_HAS_ACTIVE;
            }
            active_since_epoch = pending_activate_epoch;
            pending_key_offset = None;
            pending_activate_epoch = 0;
            flags &= !(FLAG_HAS_PENDING | FLAG_PENDING_UNREGISTER);
        }

        RolledRecord {
            flags,
            active_since_epoch,
            previous_since_epoch,
            previous_until_epoch,
            pending_activate_epoch,
            active_key_offset,
            previous_key_offset,
            pending_key_offset,
        }
    }

    /// Persist any matured pending state change for `epoch` into `data`.
    #[inline(always)]
    pub fn apply_roll_forward(data: &mut [u8], epoch: u64) -> Result<(), ProgramError> {
        let header = Self::from_bytes(data)?;
        if header.flags & FLAG_HAS_PENDING == 0 || epoch < header.pending_activate_epoch {
            return Ok(());
        }

        let flags = header.flags;
        let old_active_since = header.active_since_epoch;
        let pending_activate_epoch = header.pending_activate_epoch;
        let mut new_flags = flags;
        let mut new_previous_since = header.previous_since_epoch;
        let mut new_previous_until = header.previous_until_epoch;

        if flags & FLAG_HAS_ACTIVE != 0 {
            // Copy active_key -> previous_key.
            data.copy_within(
                VKR_OFFSET_ACTIVE_KEY..VKR_OFFSET_ACTIVE_KEY + ML_DSA_44_PK_LEN,
                VKR_OFFSET_PREVIOUS_KEY,
            );
            new_previous_since = old_active_since;
            new_previous_until = pending_activate_epoch;
            new_flags |= FLAG_HAS_PREVIOUS;
        }

        if flags & FLAG_PENDING_UNREGISTER != 0 {
            data[VKR_OFFSET_ACTIVE_KEY..VKR_OFFSET_ACTIVE_KEY + ML_DSA_44_PK_LEN].fill(0);
            new_flags &= !FLAG_HAS_ACTIVE;
        } else {
            data.copy_within(
                VKR_OFFSET_PENDING_KEY..VKR_OFFSET_PENDING_KEY + ML_DSA_44_PK_LEN,
                VKR_OFFSET_ACTIVE_KEY,
            );
            new_flags |= FLAG_HAS_ACTIVE;
        }

        data[VKR_OFFSET_PENDING_KEY..VKR_OFFSET_PENDING_KEY + ML_DSA_44_PK_LEN].fill(0);
        new_flags &= !(FLAG_HAS_PENDING | FLAG_PENDING_UNREGISTER);

        let header = Self::from_bytes_mut(data)?;
        header.flags = new_flags;
        header.active_since_epoch = pending_activate_epoch;
        header.previous_since_epoch = new_previous_since;
        header.previous_until_epoch = new_previous_until;
        header.pending_activate_epoch = 0;
        Ok(())
    }

    /// Pure lookup rule `key_for_epoch(epoch)`:
    /// roll forward in-memory if `has_pending && epoch >= pending_activate_epoch`;
    /// then if `has_active && epoch >= active_since_epoch` return `Some(active_key)`,
    /// else if `has_previous && epoch >= previous_since_epoch && epoch < previous_until_epoch`
    /// return `Some(previous_key)`, else `None`.
    #[inline(always)]
    pub fn key_for_epoch(data: &[u8], epoch: u64) -> Result<Option<&[u8; ML_DSA_44_PK_LEN]>, ProgramError> {
        let rolled = Self::from_bytes(data)?.rolled_forward(epoch);
        let offset = if rolled.flags & FLAG_HAS_ACTIVE != 0 && epoch >= rolled.active_since_epoch {
            rolled.active_key_offset
        } else if rolled.flags & FLAG_HAS_PREVIOUS != 0
            && epoch >= rolled.previous_since_epoch
            && epoch < rolled.previous_until_epoch
        {
            rolled.previous_key_offset
        } else {
            None
        };
        Ok(offset.map(|off| data[off..off + ML_DSA_44_PK_LEN].try_into().unwrap()))
    }
}

impl RolledRecord {
    #[inline(always)]
    pub fn has_active(&self) -> bool {
        self.flags & FLAG_HAS_ACTIVE != 0
    }

    #[inline(always)]
    pub fn has_previous(&self) -> bool {
        self.flags & FLAG_HAS_PREVIOUS != 0
    }

    #[inline(always)]
    pub fn has_pending(&self) -> bool {
        self.flags & FLAG_HAS_PENDING != 0
    }

    #[inline(always)]
    pub fn is_previous_protected(&self, clock_epoch: u64) -> bool {
        self.has_previous()
            && clock_epoch < self.previous_until_epoch.saturating_add(ACTIVATION_DELAY_EPOCHS)
    }
}

/// `KeyClaim` (`40` bytes).
#[derive(CodamaAccount)]
#[codama(discriminator(field = "discriminant"))]
#[repr(C)]
pub struct KeyClaim {
    #[codama(default_value = 1129009488)]
    pub discriminant: u32,
    pub reserved: u32,
    #[codama(type = public_key)]
    pub vote_account: [u8; 32],
}

pub const KC_OFFSET_DISC: usize = offset_of!(KeyClaim, discriminant);
pub const KC_OFFSET_VOTE_ACCOUNT: usize = offset_of!(KeyClaim, vote_account);

const _: () = {
    assert!(PQKC_DISC == 1_129_009_488);
    assert!(size_of::<KeyClaim>() == KEY_CLAIM_LEN);
    assert!(KEY_CLAIM_LEN % 8 == 0);
    assert!(align_of::<KeyClaim>() == 4);
};

impl KeyClaim {
    #[inline(always)]
    pub fn from_bytes(data: &[u8]) -> Result<&Self, ProgramError> {
        if data.len() < KEY_CLAIM_LEN || data.as_ptr().align_offset(align_of::<Self>()) != 0 {
            return Err(Error::InvalidAccount.into());
        }
        Ok(unsafe { &*(data.as_ptr() as *const Self) })
    }

    #[inline(always)]
    pub fn from_bytes_mut(data: &mut [u8]) -> Result<&mut Self, ProgramError> {
        if data.len() < KEY_CLAIM_LEN || data.as_ptr().align_offset(align_of::<Self>()) != 0 {
            return Err(Error::InvalidAccount.into());
        }
        Ok(unsafe { &mut *(data.as_mut_ptr() as *mut Self) })
    }
}

/// `PrepareScratch` (`20,616` bytes).
#[derive(CodamaAccount)]
#[codama(discriminator(field = "discriminant"))]
#[codama(field(
    after,
    "prepared_key",
    fixed_size(bytes, 20544),
    docs = ["Prepared ML-DSA-44 verifying key bytes (`PreparedVerifyingKey::<false>`)."]
))]
#[repr(C)]
pub struct PrepareScratch {
    #[codama(default_value = 1380995408)]
    pub discriminant: u32,
    pub flags: u32,
    #[codama(type = public_key)]
    pub vote_account: [u8; 32],
    #[codama(type = fixed_size(bytes, 32))]
    pub pk_sha256: [u8; 32],
}

pub const PS_OFFSET_DISC: usize = offset_of!(PrepareScratch, discriminant);
pub const PS_OFFSET_FLAGS: usize = offset_of!(PrepareScratch, flags);
pub const PS_OFFSET_VOTE_ACCOUNT: usize = offset_of!(PrepareScratch, vote_account);
pub const PS_OFFSET_PK_SHA256: usize = offset_of!(PrepareScratch, pk_sha256);
pub const PS_OFFSET_PREPARED_KEY: usize = PREPARE_SCRATCH_HEADER_LEN;

const _: () = {
    assert!(PQPR_DISC == 1_380_995_408);
    assert!(size_of::<PrepareScratch>() == PREPARE_SCRATCH_HEADER_LEN);
    assert!(PS_OFFSET_PREPARED_KEY == 72);
    assert!(PS_OFFSET_PREPARED_KEY % 8 == 0);
    assert!(PREPARE_SCRATCH_LEN == 20_616);
    assert!(align_of::<PrepareScratch>() == 4);
};

impl PrepareScratch {
    #[inline(always)]
    pub fn from_bytes(data: &[u8]) -> Result<&Self, ProgramError> {
        if data.len() < PREPARE_SCRATCH_LEN || data.as_ptr().align_offset(align_of::<Self>()) != 0 {
            return Err(Error::InvalidScratch.into());
        }
        Ok(unsafe { &*(data.as_ptr() as *const Self) })
    }

    #[inline(always)]
    pub fn from_bytes_mut(data: &mut [u8]) -> Result<&mut Self, ProgramError> {
        if data.len() < PREPARE_SCRATCH_LEN || data.as_ptr().align_offset(align_of::<Self>()) != 0 {
            return Err(Error::InvalidScratch.into());
        }
        Ok(unsafe { &mut *(data.as_mut_ptr() as *mut Self) })
    }
}

/// `EpochSnapshot` (`48 + 32 * count` bytes).
#[derive(CodamaAccount)]
#[codama(discriminator(field = "discriminant"))]
#[codama(field(
    after,
    "key_hashes",
    array(
        fixed_size(bytes, 32),
        prefixed_count(post_offset(pre_offset(number(u16), 4, absolute), 0, pre_offset))
    ),
    docs = ["SHA-256 of each validator's active ML-DSA-44 key for `epoch`, or zero if unregistered."]
))]
#[repr(C)]
pub struct EpochSnapshot {
    #[codama(default_value = 1397051728)]
    pub discriminant: u32,
    pub count: u16,
    pub synced_count: u16,
    pub epoch: u64,
    pub total_stake: u64,
    pub registered_stake: u64,
    pub registered_count: u16,
    pub flags: u16,
    pub reserved: [u8; 12],
}

pub const ESNAP_OFFSET_DISC: usize = offset_of!(EpochSnapshot, discriminant);
pub const ESNAP_OFFSET_COUNT: usize = offset_of!(EpochSnapshot, count);
pub const ESNAP_OFFSET_SYNCED_COUNT: usize = offset_of!(EpochSnapshot, synced_count);
pub const ESNAP_OFFSET_EPOCH: usize = offset_of!(EpochSnapshot, epoch);
pub const ESNAP_OFFSET_TOTAL_STAKE: usize = offset_of!(EpochSnapshot, total_stake);
pub const ESNAP_OFFSET_REGISTERED_STAKE: usize = offset_of!(EpochSnapshot, registered_stake);
pub const ESNAP_OFFSET_REGISTERED_COUNT: usize = offset_of!(EpochSnapshot, registered_count);
pub const ESNAP_OFFSET_FLAGS: usize = offset_of!(EpochSnapshot, flags);
pub const ESNAP_OFFSET_KEY_HASHES: usize = SNAPSHOT_HEADER_LEN;

const _: () = {
    assert!(PQES_DISC == 1_397_051_728);
    assert!(size_of::<EpochSnapshot>() == SNAPSHOT_HEADER_LEN);
    assert!(ESNAP_OFFSET_COUNT == 4);
    assert!(ESNAP_OFFSET_EPOCH == 8);
    assert!(ESNAP_OFFSET_TOTAL_STAKE == 16);
    assert!(ESNAP_OFFSET_REGISTERED_STAKE == 24);
    assert!(ESNAP_OFFSET_REGISTERED_COUNT == 32);
    assert!(ESNAP_OFFSET_FLAGS == 34);
    assert!(SNAPSHOT_HEADER_LEN == 48);
    assert!(align_of::<EpochSnapshot>() == 8);
};

impl EpochSnapshot {
    #[inline(always)]
    pub fn from_bytes(data: &[u8]) -> Result<&Self, ProgramError> {
        if data.len() < SNAPSHOT_HEADER_LEN || data.as_ptr().align_offset(align_of::<Self>()) != 0 {
            return Err(Error::InvalidAccount.into());
        }
        Ok(unsafe { &*(data.as_ptr() as *const Self) })
    }

    #[inline(always)]
    pub fn from_bytes_mut(data: &mut [u8]) -> Result<&mut Self, ProgramError> {
        if data.len() < SNAPSHOT_HEADER_LEN || data.as_ptr().align_offset(align_of::<Self>()) != 0 {
            return Err(Error::InvalidAccount.into());
        }
        Ok(unsafe { &mut *(data.as_mut_ptr() as *mut Self) })
    }

    #[inline(always)]
    pub fn used_len(&self) -> usize {
        if self.discriminant != PQES_DISC {
            0
        } else {
            SNAPSHOT_HEADER_LEN + self.count as usize * 32
        }
    }
}

/// Validate a Solana vote account and verify its `authorized_withdrawer`
/// signer matches `vote_account.data[36..68]`.
#[inline(always)]
pub fn verify_vote_account_and_withdrawer(
    vote_account: &AccountView,
    authorized_withdrawer: &AccountView,
) -> Result<(), ProgramError> {
    if !vote_account.owned_by(&VOTE_PROGRAM_ID) {
        return Err(Error::InvalidVoteAccount.into());
    }
    let vote_data = vote_account.try_borrow()?;
    if vote_data.len() < 68 {
        return Err(Error::InvalidVoteAccount.into());
    }
    let version = u32::from_le_bytes(vote_data[0..4].try_into().unwrap());
    // VoteStateVersions: 0 = Uninitialized, 1 = V1_14_11 (3731 B), 2 = V3 (3762 B),
    // 3 = V4 (SIMD-0185, 3762 B), 4 = V5 (SIMD-0701, 951 B).
    // All initialized versions (1..=4) store `node_pubkey` at 4..36 and `authorized_withdrawer` at 36..68.
    let min_len = match version {
        1 => 3731,
        2 | 3 => 3762,
        4 => 951,
        _ => return Err(Error::InvalidVoteAccount.into()),
    };
    if vote_data.len() < min_len {
        return Err(Error::InvalidVoteAccount.into());
    }
    if !authorized_withdrawer.is_signer()
        || authorized_withdrawer.address().as_array() != &vote_data[36..68]
    {
        return Err(Error::InvalidWithdrawer.into());
    }
    Ok(())
}
