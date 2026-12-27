//! `3`: `UnregisterKey`
//!
//! Accounts: `[vote_account, authorized_withdrawer(s), record(w)]`
//! Data: `[3]`

use {
    crate::{
        ACTIVATION_DELAY_EPOCHS, FLAG_HAS_ACTIVE, FLAG_HAS_PENDING, FLAG_PENDING_UNREGISTER, ID,
        ML_DSA_44_PK_LEN, PQF1_DISC, VKR_OFFSET_PENDING_KEY, VOTE_KEY_RECORD_LEN,
        VoteKeyRecord, error::Error, find_vote_key_record_pda,
        verify_vote_account_and_withdrawer,
    },
    codama_macros::CodamaInstruction,
    pinocchio::{
        AccountView, ProgramResult,
        error::ProgramError,
        sysvars::{Sysvar, clock::Clock},
    },
};

/// Schedule deactivation of a vote account's ML-DSA-44 key at `epoch + 2`.
/// Never erases `active_key` or `previous_key` for epochs `E` or `E-1`.
#[derive(CodamaInstruction)]
#[codama(argument("discriminator", number(u8), value = 3))]
#[codama(discriminator(field = "discriminator"))]
pub struct UnregisterKey<'a> {
    #[codama(account(docs = "Initialized Solana vote account."))]
    vote_account: &'a mut AccountView,
    #[codama(account(signer, docs = "Vote account's authorized withdrawer."))]
    authorized_withdrawer: &'a mut AccountView,
    #[codama(account(writable, docs = "`[vote_account, \"pq_finalization_vote_pubkey\"]` PDA."))]
    record: &'a mut AccountView,
}

impl<'a> TryFrom<(&'a mut [AccountView], &'a [u8])> for UnregisterKey<'a> {
    type Error = ProgramError;

    #[inline(always)]
    fn try_from(inputs: (&'a mut [AccountView], &'a [u8])) -> Result<Self, Self::Error> {
        let [vote_account, authorized_withdrawer, record, ..] = inputs.0 else {
            return Err(ProgramError::NotEnoughAccountKeys);
        };
        if !inputs.1.is_empty() {
            return Err(ProgramError::InvalidInstructionData);
        }
        if !record.is_writable()
            || !record.owned_by(&ID)
            || record.data_len() != VOTE_KEY_RECORD_LEN
        {
            return Err(Error::InvalidAccount.into());
        }
        Ok(Self {
            vote_account,
            authorized_withdrawer,
            record,
        })
    }
}

impl<'a> UnregisterKey<'a> {
    #[inline(always)]
    pub fn process(accounts: &'a mut [AccountView], instruction_data: &'a [u8]) -> ProgramResult {
        Self::try_from((accounts, instruction_data))?.execute()
    }

    #[inline(always)]
    pub fn execute(&mut self) -> ProgramResult {
        let vote_key = self.vote_account.address().as_array();
        verify_vote_account_and_withdrawer(self.vote_account, self.authorized_withdrawer)?;

        let (expected_record, _bump) = find_vote_key_record_pda(vote_key);
        if self.record.address() != &expected_record {
            return Err(Error::InvalidAccount.into());
        }

        let epoch = Clock::get()?.epoch;
        let activate_epoch = epoch
            .checked_add(ACTIVATION_DELAY_EPOCHS)
            .ok_or(ProgramError::ArithmeticOverflow)?;

        let mut rec_data = self.record.try_borrow_mut()?;
        let hdr = VoteKeyRecord::from_bytes(&rec_data)?;
        if hdr.discriminant != PQF1_DISC || &hdr.vote_account != vote_key {
            return Err(Error::InvalidAccount.into());
        }
        VoteKeyRecord::apply_roll_forward(&mut rec_data, epoch)?;

        let hdr = VoteKeyRecord::from_bytes(&rec_data)?;
        let has_pending = hdr.flags & FLAG_HAS_PENDING != 0;
        let pending_unreg = hdr.flags & FLAG_PENDING_UNREGISTER != 0;
        if has_pending && hdr.pending_activate_epoch < activate_epoch {
            if pending_unreg {
                // Idempotent no-op if unregister is already locked for next epoch.
                return Ok(());
            }
            return Err(Error::PendingTransitionLocked.into());
        }

        rec_data[VKR_OFFSET_PENDING_KEY..VKR_OFFSET_PENDING_KEY + ML_DSA_44_PK_LEN].fill(0);
        let hdr = VoteKeyRecord::from_bytes_mut(&mut rec_data)?;
        if hdr.flags & FLAG_HAS_ACTIVE == 0 {
            // No active key to protect: cancel any same-epoch pending registration immediately.
            hdr.pending_activate_epoch = 0;
            hdr.flags &= !(FLAG_HAS_PENDING | FLAG_PENDING_UNREGISTER);
        } else {
            hdr.pending_activate_epoch = activate_epoch;
            hdr.flags |= FLAG_HAS_PENDING | FLAG_PENDING_UNREGISTER;
        }
        Ok(())
    }
}
