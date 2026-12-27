//! `8`: `CloseScratch`
//!
//! Accounts: `[payer(s,w), vote_account, scratch(w)]`
//! Data: `[8]`

use {
    crate::{ID, account::close_pda, error::Error, find_prepare_scratch_pda},
    codama_macros::CodamaInstruction,
    pinocchio::{AccountView, ProgramResult, error::ProgramError},
};

/// Close an abandoned or unused `PrepareScratch` PDA and refund all rent
/// lamports back to `payer`.
#[derive(CodamaInstruction)]
#[codama(argument("discriminator", number(u8), value = 8))]
#[codama(discriminator(field = "discriminator"))]
pub struct CloseScratch<'a> {
    #[codama(account(signer, writable, default_value = payer, docs = "Owner of the PrepareScratch PDA and rent recipient."))]
    payer: &'a mut AccountView,
    #[codama(account(docs = "Solana vote account the scratch buffer targeted."))]
    vote_account: &'a mut AccountView,
    #[codama(account(writable, docs = "`[\"pq_prepare\", payer, vote_account]` PDA to close."))]
    scratch: &'a mut AccountView,
}

impl<'a> TryFrom<(&'a mut [AccountView], &'a [u8])> for CloseScratch<'a> {
    type Error = ProgramError;

    #[inline(always)]
    fn try_from(inputs: (&'a mut [AccountView], &'a [u8])) -> Result<Self, Self::Error> {
        let [payer, vote_account, scratch, ..] = inputs.0 else {
            return Err(ProgramError::NotEnoughAccountKeys);
        };
        if !inputs.1.is_empty() {
            return Err(ProgramError::InvalidInstructionData);
        }
        if !payer.is_signer()
            || !payer.is_writable()
            || !scratch.is_writable()
            || !scratch.owned_by(&ID)
        {
            return Err(Error::InvalidScratch.into());
        }
        if payer.address() == scratch.address() {
            return Err(Error::AliasedAccount.into());
        }
        Ok(Self {
            payer,
            vote_account,
            scratch,
        })
    }
}

impl<'a> CloseScratch<'a> {
    #[inline(always)]
    pub fn process(accounts: &'a mut [AccountView], instruction_data: &'a [u8]) -> ProgramResult {
        Self::try_from((accounts, instruction_data))?.execute()
    }

    #[inline(always)]
    pub fn execute(&mut self) -> ProgramResult {
        let (expected, _bump) = find_prepare_scratch_pda(
            self.payer.address().as_array(),
            self.vote_account.address().as_array(),
        );
        if self.scratch.address() != &expected {
            return Err(Error::InvalidScratch.into());
        }
        close_pda(self.scratch, self.payer)
    }
}
