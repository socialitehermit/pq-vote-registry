//! `6`: `GrowSnapshot`
//!
//! Accounts: `[payer(s,w), current_snap(w), previous_snap(w), system_program]`
//! Data: `[6, target_len: u32 LE]`

use {
    crate::{
        CURRENT_SNAP_PDA, PREVIOUS_SNAP_PDA, SEED_EPOCH_PREFIX, SNAPSHOT_HEADER_LEN,
        account::grow_pda, error::Error,
    },
    codama_macros::CodamaInstruction,
    pinocchio::{
        AccountView, ProgramResult,
        cpi::Seed,
        error::ProgramError,
        sysvars::{Sysvar, rent::Rent},
    },
};

/// Permissionlessly create and/or grow both `EpochSnapshot` PDAs towards
/// `target_len` bytes (up to 10 KiB each per call, dust-proof).
#[derive(CodamaInstruction)]
#[codama(argument("discriminator", number(u8), value = 6))]
#[codama(discriminator(field = "discriminator"))]
pub struct GrowSnapshot<'a> {
    #[codama(account(signer, writable, default_value = payer, docs = "Pays rent for snapshot space."))]
    payer: &'a mut AccountView,
    #[codama(account(writable, default_value = public_key("DDagTMqeQX1f5M1tQrYVBBHpkEJoE9oMRQcvumqCjXJT"), docs = "`[\"pq_epoch\", \"current\"]` PDA."))]
    current_snap: &'a mut AccountView,
    #[codama(account(writable, default_value = public_key("DvFqdotuKvZCRDW6Vd63qR5ymNjMHEHJhtHX3Z8PpYjj"), docs = "`[\"pq_epoch\", \"previous\"]` PDA."))]
    previous_snap: &'a mut AccountView,
    #[allow(dead_code)]
    #[codama(account(default_value = program("system")))]
    system_program: &'a mut AccountView,
    #[codama(type = number(u32))]
    target_len: usize,
}

impl<'a> TryFrom<(&'a mut [AccountView], &'a [u8])> for GrowSnapshot<'a> {
    type Error = ProgramError;

    #[inline(always)]
    fn try_from(inputs: (&'a mut [AccountView], &'a [u8])) -> Result<Self, Self::Error> {
        let [payer, current_snap, previous_snap, system_program, ..] = inputs.0 else {
            return Err(ProgramError::NotEnoughAccountKeys);
        };
        if !payer.is_signer() || !payer.is_writable() {
            return Err(Error::InvalidAccount.into());
        }
        if current_snap.address() != &CURRENT_SNAP_PDA.address
            || previous_snap.address() != &PREVIOUS_SNAP_PDA.address
            || !current_snap.is_writable()
            || !previous_snap.is_writable()
        {
            return Err(Error::InvalidAccount.into());
        }
        let target_bytes: [u8; 4] = inputs
            .1
            .try_into()
            .map_err(|_| ProgramError::InvalidInstructionData)?;
        let target_len = u32::from_le_bytes(target_bytes) as usize;
        let max_snapshot_len = SNAPSHOT_HEADER_LEN + (u16::MAX as usize) * 32;
        if !(SNAPSHOT_HEADER_LEN..=max_snapshot_len).contains(&target_len) {
            return Err(ProgramError::InvalidInstructionData);
        }

        Ok(Self {
            payer,
            current_snap,
            previous_snap,
            system_program,
            target_len,
        })
    }
}

impl<'a> GrowSnapshot<'a> {
    #[inline(always)]
    pub fn process(accounts: &'a mut [AccountView], instruction_data: &'a [u8]) -> ProgramResult {
        Self::try_from((accounts, instruction_data))?.execute()
    }

    #[inline(always)]
    pub fn execute(&mut self) -> ProgramResult {
        let rent = Rent::get()?;
        let cur_bump = [CURRENT_SNAP_PDA.bump];
        let cur_seeds = [
            Seed::from(SEED_EPOCH_PREFIX),
            Seed::from(CURRENT_SNAP_PDA.seed),
            Seed::from(&cur_bump),
        ];
        grow_pda(
            self.payer,
            self.current_snap,
            &cur_seeds,
            self.target_len,
            &rent,
        )?;

        let prev_bump = [PREVIOUS_SNAP_PDA.bump];
        let prev_seeds = [
            Seed::from(SEED_EPOCH_PREFIX),
            Seed::from(PREVIOUS_SNAP_PDA.seed),
            Seed::from(&prev_bump),
        ];
        grow_pda(
            self.payer,
            self.previous_snap,
            &prev_seeds,
            self.target_len,
            &rent,
        )
    }
}
