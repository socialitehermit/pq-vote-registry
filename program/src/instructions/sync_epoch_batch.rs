//! `7`: `SyncEpochBatch`
//!
//! Accounts: `[epoch_stakes (CURRENT or PREVIOUS), current_snap(w), previous_snap(w), remaining: k VoteKeyRecord PDAs...]`
//! Data: `[7]`

use {
    crate::{
        CURRENT_SNAP, EPOCH_STAKES_CURRENT, EPOCH_STAKES_PREVIOUS, EPOCH_STAKES_PROGRAM_ID,
        ES_ENTRY_LEN, ES_HEADER_LEN, ES_OFFSET_COUNT, ES_OFFSET_EPOCH, ES_OFFSET_TOTAL_STAKE,
        ESNAP_OFFSET_KEY_HASHES, EpochSnapshot, ID, PQF1_DISC, PQES_DISC, PREVIOUS_SNAP,
        SNAP_AG_FAST_80, SNAP_AG_SLOW_60, SNAP_COMPLETE, SNAP_SUPERMAJORITY_67,
        SNAPSHOT_HEADER_LEN, VOTE_KEY_RECORD_LEN, VoteKeyRecord, error::Error,
        find_vote_key_record_pda, sha256,
    },
    codama_macros::CodamaInstruction,
    pinocchio::{
        AccountView, ProgramResult,
        error::ProgramError,
        sysvars::{Sysvar, clock::Clock},
    },
};

/// Permissionlessly sync a sequential batch of validators from
/// `epoch-stakes-program`'s `CURRENT` PDA into `current_snap` (rotating the
/// prior completed epoch into `previous_snap`), OR backfill `previous_snap`
/// directly from `EPOCH_STAKES_PREVIOUS` when `es_prev.epoch + 1 == clock.epoch`.
#[derive(CodamaInstruction)]
#[codama(argument("discriminator", number(u8), value = 7))]
#[codama(discriminator(field = "discriminator"))]
pub struct SyncEpochBatch<'a> {
    #[codama(account(default_value = public_key("9rWmn3hLqDRk1o336UPsqCi7hsBys2mAdRcDtMPWDQVa"), docs = "epoch-stakes-program `CURRENT` (or `PREVIOUS` for E-1 backfill) PDA."))]
    epoch_stakes: &'a mut AccountView,
    #[codama(account(writable, default_value = public_key("DDagTMqeQX1f5M1tQrYVBBHpkEJoE9oMRQcvumqCjXJT"), docs = "`[\"pq_epoch\", \"current\"]` PDA."))]
    current_snap: &'a mut AccountView,
    #[codama(account(writable, default_value = public_key("DvFqdotuKvZCRDW6Vd63qR5ymNjMHEHJhtHX3Z8PpYjj"), docs = "`[\"pq_epoch\", \"previous\"]` PDA."))]
    previous_snap: &'a mut AccountView,
}

impl<'a> TryFrom<(&'a mut [AccountView], &'a [u8])> for SyncEpochBatch<'a> {
    type Error = ProgramError;

    #[inline(always)]
    fn try_from(inputs: (&'a mut [AccountView], &'a [u8])) -> Result<Self, Self::Error> {
        let [epoch_stakes, current_snap, previous_snap, ..] = inputs.0 else {
            return Err(ProgramError::NotEnoughAccountKeys);
        };
        if !inputs.1.is_empty() {
            return Err(ProgramError::InvalidInstructionData);
        }
        let is_current = epoch_stakes.address() == &EPOCH_STAKES_CURRENT;
        let is_previous = epoch_stakes.address() == &EPOCH_STAKES_PREVIOUS;
        if (!is_current && !is_previous) || !epoch_stakes.owned_by(&EPOCH_STAKES_PROGRAM_ID) {
            return Err(Error::InvalidAccount.into());
        }
        if current_snap.address() != &CURRENT_SNAP
            || !current_snap.owned_by(&ID)
            || !current_snap.is_writable()
            || previous_snap.address() != &PREVIOUS_SNAP
            || !previous_snap.owned_by(&ID)
            || !previous_snap.is_writable()
        {
            return Err(Error::InvalidAccount.into());
        }
        Ok(Self {
            epoch_stakes,
            current_snap,
            previous_snap,
        })
    }
}

impl<'a> SyncEpochBatch<'a> {
    #[inline(always)]
    pub fn process(accounts: &'a mut [AccountView], instruction_data: &'a [u8]) -> ProgramResult {
        if accounts.len() < 3 {
            return Err(ProgramError::NotEnoughAccountKeys);
        }
        let (fixed, remaining) = accounts.split_at_mut(3);
        Self::try_from((fixed, instruction_data))?.execute(remaining)
    }

    #[inline(always)]
    pub fn execute(&mut self, remaining: &[AccountView]) -> ProgramResult {
        let is_previous_backfill = self.epoch_stakes.address() == &EPOCH_STAKES_PREVIOUS;

        let es_data = self.epoch_stakes.try_borrow()?;
        if es_data.len() < ES_HEADER_LEN {
            return Err(Error::InvalidAccount.into());
        }
        let es_epoch = u64::from_le_bytes(
            es_data[ES_OFFSET_EPOCH..ES_OFFSET_EPOCH + 8]
                .try_into()
                .unwrap(),
        );
        let clock_epoch = Clock::get()?.epoch;
        if is_previous_backfill {
            // Backfill is valid strictly for E-1 while every VoteKeyRecord's previous_key is protected.
            if es_epoch.checked_add(1) != Some(clock_epoch) {
                return Err(Error::StaleEpoch.into());
            }
        } else if clock_epoch > es_epoch.saturating_add(1) {
            return Err(Error::StaleEpoch.into());
        }

        let es_total_stake = u64::from_le_bytes(
            es_data[ES_OFFSET_TOTAL_STAKE..ES_OFFSET_TOTAL_STAKE + 8]
                .try_into()
                .unwrap(),
        );
        let es_count = u16::from_le_bytes(
            es_data[ES_OFFSET_COUNT..ES_OFFSET_COUNT + 2]
                .try_into()
                .unwrap(),
        );
        if es_count == 0 {
            return Err(Error::InvalidAccount.into());
        }
        let es_n = es_count as usize;
        if es_data.len() < ES_HEADER_LEN + es_n * ES_ENTRY_LEN {
            return Err(Error::InvalidAccount.into());
        }

        let required_snap_len = SNAPSHOT_HEADER_LEN + es_n * 32;
        let mut cur_data = self.current_snap.try_borrow_mut()?;
        let mut prev_data = self.previous_snap.try_borrow_mut()?;
        if cur_data.len() < required_snap_len || prev_data.len() < required_snap_len {
            return Err(Error::AccountTooSmall.into());
        }

        let target_data: &mut [u8] = if is_previous_backfill {
            // Do not backfill previous_snap if current_snap is already beyond es_epoch + 1.
            let cur_hdr = EpochSnapshot::from_bytes(&cur_data)?;
            if cur_hdr.discriminant == PQES_DISC && cur_hdr.epoch > clock_epoch {
                return Err(Error::StaleEpoch.into());
            }
            let (p_disc, p_epoch, p_flags, p_used, p_count, p_total) = {
                let prev = EpochSnapshot::from_bytes(&prev_data)?;
                (
                    prev.discriminant,
                    prev.epoch,
                    prev.flags,
                    prev.used_len().min(prev_data.len()),
                    prev.count,
                    prev.total_stake,
                )
            };
            if p_disc != PQES_DISC || p_epoch < es_epoch {
                prev_data[..p_used.max(SNAPSHOT_HEADER_LEN)].fill(0);
                let prev = EpochSnapshot::from_bytes_mut(&mut prev_data)?;
                prev.discriminant = PQES_DISC;
                prev.count = es_count;
                prev.synced_count = 0;
                prev.epoch = es_epoch;
                prev.total_stake = es_total_stake;
                prev.registered_stake = 0;
                prev.registered_count = 0;
                prev.flags = 0;
                prev.reserved = [0u8; 12];
            } else if p_epoch > es_epoch {
                return Err(Error::StaleEpoch.into());
            } else if p_flags & SNAP_COMPLETE != 0 {
                return Err(Error::AlreadySynced.into());
            } else if p_count != es_count || p_total != es_total_stake {
                return Err(Error::InvalidAccount.into());
            }
            &mut prev_data
        } else {
            // Rotate or reset if moving to a newer epoch (or uninitialized snapshot).
            let (old_disc, old_epoch, old_flags, old_used, old_count, old_total) = {
                let cur = EpochSnapshot::from_bytes(&cur_data)?;
                (
                    cur.discriminant,
                    cur.epoch,
                    cur.flags,
                    cur.used_len().min(cur_data.len()),
                    cur.count,
                    cur.total_stake,
                )
            };
            if old_disc != PQES_DISC || old_epoch < es_epoch {
                let prev_hdr = EpochSnapshot::from_bytes(&prev_data)?;
                let prev_old_used = prev_hdr.used_len().min(prev_data.len());
                let prev_already_has_e_minus_1 = prev_hdr.discriminant == PQES_DISC
                    && prev_hdr.epoch.checked_add(1) == Some(es_epoch);

                if old_disc == PQES_DISC
                    && old_epoch.checked_add(1) == Some(es_epoch)
                    && old_flags & SNAP_COMPLETE != 0
                {
                    if prev_data.len() < old_used {
                        return Err(Error::AccountTooSmall.into());
                    }
                    prev_data[..old_used].copy_from_slice(&cur_data[..old_used]);
                    if prev_old_used > old_used {
                        prev_data[old_used..prev_old_used].fill(0);
                    }
                } else if !prev_already_has_e_minus_1 {
                    prev_data[..prev_old_used.max(SNAPSHOT_HEADER_LEN)].fill(0);
                }

                cur_data[..old_used.max(SNAPSHOT_HEADER_LEN)].fill(0);
                let cur = EpochSnapshot::from_bytes_mut(&mut cur_data)?;
                cur.discriminant = PQES_DISC;
                cur.count = es_count;
                cur.synced_count = 0;
                cur.epoch = es_epoch;
                cur.total_stake = es_total_stake;
                cur.registered_stake = 0;
                cur.registered_count = 0;
                cur.flags = 0;
                cur.reserved = [0u8; 12];
            } else if old_epoch > es_epoch {
                return Err(Error::StaleEpoch.into());
            } else if old_flags & SNAP_COMPLETE != 0 {
                return Err(Error::AlreadySynced.into());
            } else if old_count != es_count || old_total != es_total_stake {
                return Err(Error::InvalidAccount.into());
            }
            &mut cur_data
        };

        let k = remaining.len();
        let snap = EpochSnapshot::from_bytes(target_data)?;
        let start = snap.synced_count as usize;
        if k == 0 || start + k > es_n {
            return Err(Error::InvalidBatch.into());
        }

        let mut registered_stake = snap.registered_stake;
        let mut registered_count = snap.registered_count;
        let addrs_base = ES_HEADER_LEN + 8 * es_n;

        for (j, rec_acc) in remaining.iter().enumerate() {
            let i = start + j;
            let stake = u64::from_le_bytes(
                es_data[ES_HEADER_LEN + 8 * i..ES_HEADER_LEN + 8 * i + 8]
                    .try_into()
                    .unwrap(),
            );
            let vote_addr: &[u8; 32] = es_data[addrs_base + 32 * i..addrs_base + 32 * i + 32]
                .try_into()
                .unwrap();

            let (expected_pda, _bump) = find_vote_key_record_pda(vote_addr);
            if rec_acc.address() != &expected_pda {
                return Err(Error::InvalidAccount.into());
            }

            let hash_slot = &mut target_data
                [ESNAP_OFFSET_KEY_HASHES + 32 * i..ESNAP_OFFSET_KEY_HASHES + 32 * i + 32];
            if rec_acc.owned_by(&ID) && rec_acc.data_len() == VOTE_KEY_RECORD_LEN {
                let rec_data = rec_acc.try_borrow()?;
                let hdr = VoteKeyRecord::from_bytes(&rec_data)?;
                if hdr.discriminant == PQF1_DISC && &hdr.vote_account == vote_addr {
                    if let Some(pk) = VoteKeyRecord::key_for_epoch(&rec_data, es_epoch)? {
                        hash_slot.copy_from_slice(&sha256(pk));
                        registered_stake = registered_stake
                            .checked_add(stake)
                            .ok_or(ProgramError::ArithmeticOverflow)?;
                        registered_count = registered_count
                            .checked_add(1)
                            .ok_or(ProgramError::ArithmeticOverflow)?;
                        continue;
                    }
                }
            }
            hash_slot.fill(0);
        }

        let new_synced = (start + k) as u16;
        let snap = EpochSnapshot::from_bytes_mut(target_data)?;
        snap.synced_count = new_synced;
        snap.registered_stake = registered_stake;
        snap.registered_count = registered_count;

        if new_synced == es_count {
            let mut flags = SNAP_COMPLETE;
            let reg = registered_stake as u128;
            let tot = es_total_stake as u128;
            if tot > 0 {
                if reg * 5 >= tot * 3 {
                    flags |= SNAP_AG_SLOW_60;
                }
                if reg * 3 > tot * 2 {
                    flags |= SNAP_SUPERMAJORITY_67;
                }
                if reg * 5 >= tot * 4 {
                    flags |= SNAP_AG_FAST_80;
                }
            }
            snap.flags = flags;
        }

        Ok(())
    }
}
