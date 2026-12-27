//! `5`: `ReleaseKeyClaim`
//!
//! Accounts: `[record, key_claim(w), recipient(w)]`
//! Data: `[5]`

use {
    crate::{
        ID, KEY_CLAIM_LEN, KeyClaim, ML_DSA_44_PK_LEN, PQF1_DISC, PQKC_DISC, VOTE_KEY_RECORD_LEN,
        VoteKeyRecord, account::close_pda, error::Error, find_key_claim_pda,
        find_vote_key_record_pda, sha256,
    },
    codama_macros::CodamaInstruction,
    pinocchio::{
        AccountView, ProgramResult,
        error::ProgramError,
        sysvars::{Sysvar, clock::Clock},
    },
};

/// Permissionlessly reclaim a `KeyClaim` PDA once its vote account's record
/// is closed or no longer references the claimed key hash.
#[derive(CodamaInstruction)]
#[codama(argument("discriminator", number(u8), value = 5))]
#[codama(discriminator(field = "discriminator"))]
pub struct ReleaseKeyClaim<'a> {
    #[codama(account(docs = "Canonical VoteKeyRecord PDA for `key_claim.vote_account`."))]
    record: &'a mut AccountView,
    #[codama(account(writable, docs = "KeyClaim PDA to release."))]
    key_claim: &'a mut AccountView,
    #[codama(account(writable, docs = "Receives reclaimed rent lamports."))]
    recipient: &'a mut AccountView,
}

impl<'a> TryFrom<(&'a mut [AccountView], &'a [u8])> for ReleaseKeyClaim<'a> {
    type Error = ProgramError;

    #[inline(always)]
    fn try_from(inputs: (&'a mut [AccountView], &'a [u8])) -> Result<Self, Self::Error> {
        let [record, key_claim, recipient, ..] = inputs.0 else {
            return Err(ProgramError::NotEnoughAccountKeys);
        };
        if !inputs.1.is_empty() {
            return Err(ProgramError::InvalidInstructionData);
        }
        if !key_claim.is_writable()
            || !recipient.is_writable()
            || !key_claim.owned_by(&ID)
            || key_claim.data_len() != KEY_CLAIM_LEN
        {
            return Err(Error::InvalidAccount.into());
        }
        if key_claim.address() == recipient.address() {
            return Err(Error::AliasedAccount.into());
        }
        Ok(Self {
            record,
            key_claim,
            recipient,
        })
    }
}

impl<'a> ReleaseKeyClaim<'a> {
    #[inline(always)]
    pub fn process(accounts: &'a mut [AccountView], instruction_data: &'a [u8]) -> ProgramResult {
        Self::try_from((accounts, instruction_data))?.execute()
    }

    #[inline(always)]
    pub fn execute(&mut self) -> ProgramResult {
        let claim_vote = {
            let claim_data = self.key_claim.try_borrow()?;
            let claim = KeyClaim::from_bytes(&claim_data)?;
            if claim.discriminant != PQKC_DISC {
                return Err(Error::InvalidAccount.into());
            }
            claim.vote_account
        };

        let (expected_record, _bump) = find_vote_key_record_pda(&claim_vote);
        if self.record.address() != &expected_record {
            return Err(Error::InvalidAccount.into());
        }

        // Only check against live record if it is still open.
        if self.record.owned_by(&ID) && !self.record.is_data_empty() {
            if self.record.data_len() != VOTE_KEY_RECORD_LEN {
                return Err(Error::InvalidAccount.into());
            }
            let epoch = Clock::get()?.epoch;
            let rec_data = self.record.try_borrow()?;
            let hdr = VoteKeyRecord::from_bytes(&rec_data)?;
            if hdr.discriminant != PQF1_DISC || hdr.vote_account != claim_vote {
                return Err(Error::InvalidAccount.into());
            }
            let rolled = hdr.rolled_forward(epoch);

            let matches_slot = |opt_off: Option<usize>| -> bool {
                let Some(off) = opt_off else {
                    return false;
                };
                let hash = sha256(&rec_data[off..off + ML_DSA_44_PK_LEN]);
                let (claim_pda, _) = find_key_claim_pda(&hash);
                self.key_claim.address() == &claim_pda
            };

            if matches_slot(rolled.active_key_offset) {
                return Err(Error::KeyStillInUse.into());
            }
            if rolled.is_previous_protected(epoch) && matches_slot(rolled.previous_key_offset) {
                return Err(Error::KeyStillInUse.into());
            }
            if matches_slot(rolled.pending_key_offset) {
                return Err(Error::KeyStillInUse.into());
            }
        }

        close_pda(self.key_claim, self.recipient)
    }
}
