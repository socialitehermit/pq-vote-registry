//! `0`: `GrowScratch`
//!
//! Accounts: `[payer(s,w), vote_account, scratch(w), system_program]`
//! Data: `[0, target_len: u32 LE]`

use {
    crate::{
        PREPARE_SCRATCH_HEADER_LEN, PREPARE_SCRATCH_LEN, SEED_PREPARE,
        account::grow_pda, error::Error, find_prepare_scratch_pda,
    },
    codama_macros::CodamaInstruction,
    pinocchio::{
        AccountView, ProgramResult,
        cpi::Seed,
        error::ProgramError,
        sysvars::{Sysvar, rent::Rent},
    },
};

/// Create and/or grow a `PrepareScratch` PDA towards `target_len` bytes
/// (up to 10 KiB per call, dust-proof `Transfer + Allocate + Assign`).
#[derive(CodamaInstruction)]
#[codama(argument("discriminator", number(u8), value = 0))]
#[codama(discriminator(field = "discriminator"))]
pub struct GrowScratch<'a> {
    #[codama(account(signer, writable, default_value = payer, docs = "Pays rent for scratch space."))]
    payer: &'a mut AccountView,
    #[codama(account(docs = "Solana vote account this scratch buffer targets."))]
    vote_account: &'a mut AccountView,
    #[codama(account(writable, docs = "`[\"pq_prepare\", payer, vote_account]` PDA."))]
    scratch: &'a mut AccountView,
    #[allow(dead_code)]
    #[codama(account(default_value = program("system")))]
    system_program: &'a mut AccountView,
    #[codama(type = number(u32))]
    target_len: usize,
}

impl<'a> TryFrom<(&'a mut [AccountView], &'a [u8])> for GrowScratch<'a> {
    type Error = ProgramError;

    #[inline(always)]
    fn try_from(inputs: (&'a mut [AccountView], &'a [u8])) -> Result<Self, Self::Error> {
        let [payer, vote_account, scratch, system_program, ..] = inputs.0 else {
            return Err(ProgramError::NotEnoughAccountKeys);
        };
        if !payer.is_signer() || !payer.is_writable() || !scratch.is_writable() {
            return Err(Error::InvalidAccount.into());
        }
        let target_bytes: [u8; 4] = inputs
            .1
            .try_into()
            .map_err(|_| ProgramError::InvalidInstructionData)?;
        let target_len = u32::from_le_bytes(target_bytes) as usize;
        if !(PREPARE_SCRATCH_HEADER_LEN..=PREPARE_SCRATCH_LEN).contains(&target_len) {
            return Err(ProgramError::InvalidInstructionData);
        }

        Ok(Self {
            payer,
            vote_account,
            scratch,
            system_program,
            target_len,
        })
    }
}

impl<'a> GrowScratch<'a> {
    #[inline(always)]
    pub fn process(accounts: &'a mut [AccountView], instruction_data: &'a [u8]) -> ProgramResult {
        Self::try_from((accounts, instruction_data))?.execute()
    }

    #[inline(always)]
    pub fn execute(&mut self) -> ProgramResult {
        let (expected, bump) =
            find_prepare_scratch_pda(self.payer.address().as_array(), self.vote_account.address().as_array());
        if self.scratch.address() != &expected {
            return Err(Error::InvalidAccount.into());
        }
        let bump_bytes = [bump];
        let seeds = [
            Seed::from(SEED_PREPARE),
            Seed::from(self.payer.address().as_array().as_slice()),
            Seed::from(self.vote_account.address().as_array().as_slice()),
            Seed::from(&bump_bytes),
        ];
        let rent = Rent::get()?;
        grow_pda(self.payer, self.scratch, &seeds, self.target_len, &rent)
    }
}
