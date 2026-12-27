//! `1`: `PrepareKey`
//!
//! Accounts: `[payer(s), vote_account, scratch(w), buffer]`
//! Data: `[1, offset: u32 LE]`

use {
    crate::{
        ID, ML_DSA_44_PK_LEN, PQPR_DISC, PREPARE_SCRATCH_LEN, PS_OFFSET_PREPARED_KEY,
        PrepareScratch, SCRATCH_PREPARED, error::Error, find_prepare_scratch_pda, sha256,
    },
    codama_macros::CodamaInstruction,
    pinocchio::{AccountView, ProgramResult, error::ProgramError},
    solana_ml_dsa::ml_dsa_44::{PreparedVerifyingKey, VerifyingKey},
};

/// Expand an ML-DSA-44 public key from `buffer[offset..offset+1312]` into a
/// `PrepareScratch` PDA so `RegisterKey` fits inside 1.4M CU.
#[derive(CodamaInstruction)]
#[codama(argument("discriminator", number(u8), value = 1))]
#[codama(discriminator(field = "discriminator"))]
pub struct PrepareKey<'a> {
    #[codama(account(signer, default_value = payer, docs = "Owner of the PrepareScratch PDA."))]
    payer: &'a mut AccountView,
    #[codama(account(docs = "Solana vote account this key will be registered for."))]
    vote_account: &'a mut AccountView,
    #[codama(account(writable, docs = "`[\"pq_prepare\", payer, vote_account]` PDA (20,616 B)."))]
    scratch: &'a mut AccountView,
    #[codama(account(docs = "Any account holding the 1,312 B ML-DSA-44 public key at `offset`."))]
    buffer: &'a mut AccountView,
    #[codama(type = number(u32))]
    offset: usize,
}

impl<'a> TryFrom<(&'a mut [AccountView], &'a [u8])> for PrepareKey<'a> {
    type Error = ProgramError;

    #[inline(always)]
    fn try_from(inputs: (&'a mut [AccountView], &'a [u8])) -> Result<Self, Self::Error> {
        let [payer, vote_account, scratch, buffer, ..] = inputs.0 else {
            return Err(ProgramError::NotEnoughAccountKeys);
        };
        if !payer.is_signer() || !scratch.is_writable() || !scratch.owned_by(&ID) {
            return Err(Error::InvalidScratch.into());
        }
        if scratch.data_len() != PREPARE_SCRATCH_LEN {
            return Err(Error::InvalidScratch.into());
        }
        if scratch.address() == buffer.address() {
            return Err(Error::AliasedAccount.into());
        }

        let offset_bytes: [u8; 4] = inputs
            .1
            .try_into()
            .map_err(|_| ProgramError::InvalidInstructionData)?;
        let offset = u32::from_le_bytes(offset_bytes) as usize;

        Ok(Self {
            payer,
            vote_account,
            scratch,
            buffer,
            offset,
        })
    }
}

impl<'a> PrepareKey<'a> {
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

        let buf_data = self.buffer.try_borrow()?;
        let end = self
            .offset
            .checked_add(ML_DSA_44_PK_LEN)
            .ok_or(Error::InvalidBuffer)?;
        let pk = buf_data.get(self.offset..end).ok_or(Error::InvalidBuffer)?;
        let pk_hash = sha256(pk);

        let mut scratch_data = self.scratch.try_borrow_mut()?;
        // Clear header before populating.
        let header = PrepareScratch::from_bytes_mut(&mut scratch_data)?;
        header.discriminant = PQPR_DISC;
        header.flags = 0;
        header.vote_account = *self.vote_account.address().as_array();
        header.pk_sha256 = pk_hash;

        prepare_into_slice(pk, &mut scratch_data[PS_OFFSET_PREPARED_KEY..PREPARE_SCRATCH_LEN])?;

        let header = PrepareScratch::from_bytes_mut(&mut scratch_data)?;
        header.flags = SCRATCH_PREPARED;
        Ok(())
    }
}

#[inline(never)]
fn prepare_into_slice(pk: &[u8], out: &mut [u8]) -> ProgramResult {
    let vk = VerifyingKey::<false>::ref_from_bytes(pk).map_err(|_| Error::InvalidBuffer)?;
    let prepared = PreparedVerifyingKey::<false>::mut_from_bytes(out)
        .map_err(|_| Error::InvalidScratch)?;
    vk.prepare_into(prepared);
    Ok(())
}
