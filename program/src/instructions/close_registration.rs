//! `4`: `CloseRegistration`
//!
//! Accounts: `[vote_account, authorized_withdrawer(s), record(w), recipient(w)]`
//! Data: `[4]`

use {
    crate::{
        ID, PQF1_DISC, VOTE_KEY_RECORD_LEN, VoteKeyRecord, account::close_pda, error::Error,
        find_vote_key_record_pda, verify_vote_account_and_withdrawer,
    },
    codama_macros::CodamaInstruction,
    pinocchio::{
        AccountView, ProgramResult,
        error::ProgramError,
        sysvars::{Sysvar, clock::Clock},
    },
};

/// Close an inactive `VoteKeyRecord` once neither epoch `E` nor `E-1` can
/// reference any key stored in it.
#[derive(CodamaInstruction)]
#[codama(argument("discriminator", number(u8), value = 4))]
#[codama(discriminator(field = "discriminator"))]
pub struct CloseRegistration<'a> {
    #[codama(account(docs = "Initialized Solana vote account."))]
    vote_account: &'a mut AccountView,
    #[codama(account(signer, docs = "Vote account's authorized withdrawer."))]
    authorized_withdrawer: &'a mut AccountView,
    #[codama(account(writable, docs = "`[vote_account, \"pq_finalization_vote_pubkey\"]` PDA."))]
    record: &'a mut AccountView,
    #[codama(account(writable, docs = "Receives reclaimed rent lamports."))]
    recipient: &'a mut AccountView,
}

impl<'a> TryFrom<(&'a mut [AccountView], &'a [u8])> for CloseRegistration<'a> {
    type Error = ProgramError;

    #[inline(always)]
    fn try_from(inputs: (&'a mut [AccountView], &'a [u8])) -> Result<Self, Self::Error> {
        let [vote_account, authorized_withdrawer, record, recipient, ..] = inputs.0 else {
            return Err(ProgramError::NotEnoughAccountKeys);
        };
        if !inputs.1.is_empty() {
            return Err(ProgramError::InvalidInstructionData);
        }
        if !record.is_writable()
            || !recipient.is_writable()
            || !record.owned_by(&ID)
            || record.data_len() != VOTE_KEY_RECORD_LEN
        {
            return Err(Error::InvalidAccount.into());
        }
        if record.address() == recipient.address() {
            return Err(Error::AliasedAccount.into());
        }
        Ok(Self {
            vote_account,
            authorized_withdrawer,
            record,
            recipient,
        })
    }
}

impl<'a> CloseRegistration<'a> {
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
        {
            let mut rec_data = self.record.try_borrow_mut()?;
            let hdr = VoteKeyRecord::from_bytes(&rec_data)?;
            if hdr.discriminant != PQF1_DISC || &hdr.vote_account != vote_key {
                return Err(Error::InvalidAccount.into());
            }
            VoteKeyRecord::apply_roll_forward(&mut rec_data, epoch)?;
            let rolled = VoteKeyRecord::from_bytes(&rec_data)?.rolled_forward(epoch);
            if rolled.has_active() || rolled.has_pending() || rolled.is_previous_protected(epoch) {
                return Err(Error::RecordNotClosable.into());
            }
        }

        close_pda(self.record, self.recipient)
    }
}
