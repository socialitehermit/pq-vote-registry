//! `2`: `RegisterKey`
//!
//! Accounts: `[payer(s,w), vote_account, authorized_withdrawer(s), record(w), key_claim(w), scratch(w), buffer, system_program]`
//! Data: `[2, offset: u32 LE]`

use {
    crate::{
        ACTIVATION_DELAY_EPOCHS, FLAG_HAS_ACTIVE, FLAG_HAS_PENDING, FLAG_PENDING_UNREGISTER, ID,
        KEY_CLAIM_LEN, KeyClaim, ML_DSA_44_PK_LEN, ML_DSA_44_SIG_LEN, PQF1_DISC, PQKC_DISC,
        PQPR_DISC, PREPARE_SCRATCH_LEN, PS_OFFSET_PREPARED_KEY, PrepareScratch, SCRATCH_PREPARED,
        SEED_KEY_CLAIM, SEED_VOTE_KEY_SUFFIX, SIMD_0772_POP_CONTEXT, VKR_OFFSET_ACTIVE_KEY,
        VKR_OFFSET_PENDING_KEY, VOTE_KEY_RECORD_LEN, VoteKeyRecord,
        account::{close_pda, create_pda_if_needed},
        error::Error,
        find_key_claim_pda, find_prepare_scratch_pda, find_vote_key_record_pda, sha256,
        verify_vote_account_and_withdrawer,
    },
    codama_macros::CodamaInstruction,
    pinocchio::{
        AccountView, ProgramResult,
        cpi::Seed,
        error::ProgramError,
        sysvars::{Sysvar, clock::Clock, rent::Rent},
    },
    solana_ml_dsa::ml_dsa_44::{PreparedVerifyingKey, Signature},
};

/// Verify an ML-DSA-44 SIMD-0772 proof-of-possession using a prepared scratch
/// key, claim global uniqueness, schedule key activation at `epoch + 2`, and
/// close the scratch buffer back to `payer`.
#[derive(CodamaInstruction)]
#[codama(argument("discriminator", number(u8), value = 2))]
#[codama(discriminator(field = "discriminator"))]
pub struct RegisterKey<'a> {
    #[codama(account(signer, writable, default_value = payer, docs = "Pays rent and receives reclaimed scratch lamports."))]
    payer: &'a mut AccountView,
    #[codama(account(docs = "Initialized Solana vote account."))]
    vote_account: &'a mut AccountView,
    #[codama(account(signer, docs = "Vote account's authorized withdrawer."))]
    authorized_withdrawer: &'a mut AccountView,
    #[codama(account(writable, docs = "`[vote_account, \"pq_finalization_vote_pubkey\"]` PDA."))]
    record: &'a mut AccountView,
    #[codama(account(writable, docs = "`[\"pq_key_claim\", sha256(pk)]` PDA."))]
    key_claim: &'a mut AccountView,
    #[codama(account(writable, docs = "`[\"pq_prepare\", payer, vote_account]` PDA (closed on success)."))]
    scratch: &'a mut AccountView,
    #[codama(account(docs = "Any account holding `pk (1312 B) || sig (2420 B)` at `offset`."))]
    buffer: &'a mut AccountView,
    #[allow(dead_code)]
    #[codama(account(default_value = program("system")))]
    system_program: &'a mut AccountView,
    #[codama(type = number(u32))]
    offset: usize,
}

impl<'a> TryFrom<(&'a mut [AccountView], &'a [u8])> for RegisterKey<'a> {
    type Error = ProgramError;

    #[inline(always)]
    fn try_from(inputs: (&'a mut [AccountView], &'a [u8])) -> Result<Self, Self::Error> {
        let [
            payer,
            vote_account,
            authorized_withdrawer,
            record,
            key_claim,
            scratch,
            buffer,
            system_program,
            ..,
        ] = inputs.0
        else {
            return Err(ProgramError::NotEnoughAccountKeys);
        };

        if !payer.is_signer() || !payer.is_writable() {
            return Err(Error::InvalidAccount.into());
        }
        if !record.is_writable() || !key_claim.is_writable() || !scratch.is_writable() {
            return Err(Error::InvalidAccount.into());
        }
        if payer.address() == scratch.address()
            || payer.address() == record.address()
            || payer.address() == key_claim.address()
            || scratch.address() == buffer.address()
        {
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
            authorized_withdrawer,
            record,
            key_claim,
            scratch,
            buffer,
            system_program,
            offset,
        })
    }
}

impl<'a> RegisterKey<'a> {
    #[inline(always)]
    pub fn process(accounts: &'a mut [AccountView], instruction_data: &'a [u8]) -> ProgramResult {
        Self::try_from((accounts, instruction_data))?.execute()
    }

    #[inline(always)]
    pub fn execute(&mut self) -> ProgramResult {
        let vote_key = self.vote_account.address().as_array();

        // 1. Validate vote account & authorized withdrawer signature.
        verify_vote_account_and_withdrawer(self.vote_account, self.authorized_withdrawer)?;

        // 2. Validate scratch PDA and header.
        let (expected_scratch, _scratch_bump) =
            find_prepare_scratch_pda(self.payer.address().as_array(), vote_key);
        if self.scratch.address() != &expected_scratch
            || !self.scratch.owned_by(&ID)
            || self.scratch.data_len() != PREPARE_SCRATCH_LEN
        {
            return Err(Error::InvalidScratch.into());
        }

        // 3. Read pk & sig from buffer, verify against scratch hash, verify PoP.
        let pk_hash = {
            let buf_data = self.buffer.try_borrow()?;
            let pk_end = self
                .offset
                .checked_add(ML_DSA_44_PK_LEN)
                .ok_or(Error::InvalidBuffer)?;
            let sig_end = pk_end
                .checked_add(ML_DSA_44_SIG_LEN)
                .ok_or(Error::InvalidBuffer)?;
            let pk = buf_data
                .get(self.offset..pk_end)
                .ok_or(Error::InvalidBuffer)?;
            let sig = buf_data.get(pk_end..sig_end).ok_or(Error::InvalidBuffer)?;
            let pk_hash = sha256(pk);

            let scratch_data = self.scratch.try_borrow()?;
            let scratch_hdr = PrepareScratch::from_bytes(&scratch_data)?;
            if scratch_hdr.discriminant != PQPR_DISC
                || scratch_hdr.flags & SCRATCH_PREPARED == 0
                || &scratch_hdr.vote_account != vote_key
                || scratch_hdr.pk_sha256 != pk_hash
            {
                return Err(Error::InvalidScratch.into());
            }

            verify_pop(
                vote_key,
                pk,
                sig,
                &scratch_data[PS_OFFSET_PREPARED_KEY..PREPARE_SCRATCH_LEN],
            )?;
            pk_hash
        };

        // 4. Verify record & key_claim PDAs.
        let (expected_record, record_bump) = find_vote_key_record_pda(vote_key);
        if self.record.address() != &expected_record {
            return Err(Error::InvalidAccount.into());
        }
        let (expected_claim, claim_bump) = find_key_claim_pda(&pk_hash);
        if self.key_claim.address() != &expected_claim {
            return Err(Error::InvalidAccount.into());
        }

        let rent = Rent::get()?;
        let epoch = Clock::get()?.epoch;

        // 5. Create or validate KeyClaim (O(1) global uniqueness).
        let claim_bump_bytes = [claim_bump];
        let claim_seeds = [
            Seed::from(SEED_KEY_CLAIM),
            Seed::from(pk_hash.as_slice()),
            Seed::from(&claim_bump_bytes),
        ];
        let claim_existed = self.key_claim.owned_by(&ID);
        create_pda_if_needed(self.payer, self.key_claim, &claim_seeds, KEY_CLAIM_LEN, &rent)?;
        {
            let mut claim_data = self.key_claim.try_borrow_mut()?;
            let claim = KeyClaim::from_bytes_mut(&mut claim_data)?;
            if claim_existed {
                if claim.discriminant != PQKC_DISC {
                    return Err(Error::InvalidAccount.into());
                }
                if &claim.vote_account != vote_key {
                    return Err(Error::DuplicateKey.into());
                }
            } else {
                claim.discriminant = PQKC_DISC;
                claim.reserved = 0;
                claim.vote_account = *vote_key;
            }
        }

        // 6. Create or roll forward VoteKeyRecord and schedule pending key.
        let record_bump_bytes = [record_bump];
        let record_seeds = [
            Seed::from(vote_key.as_slice()),
            Seed::from(SEED_VOTE_KEY_SUFFIX),
            Seed::from(&record_bump_bytes),
        ];
        let record_existed = self.record.owned_by(&ID);
        create_pda_if_needed(
            self.payer,
            self.record,
            &record_seeds,
            VOTE_KEY_RECORD_LEN,
            &rent,
        )?;
        {
            let buf_data = self.buffer.try_borrow()?;
            let pk = &buf_data[self.offset..self.offset + ML_DSA_44_PK_LEN];
            let mut rec_data = self.record.try_borrow_mut()?;
            if record_existed {
                let hdr = VoteKeyRecord::from_bytes(&rec_data)?;
                if hdr.discriminant != PQF1_DISC || &hdr.vote_account != vote_key {
                    return Err(Error::InvalidAccount.into());
                }
                VoteKeyRecord::apply_roll_forward(&mut rec_data, epoch)?;
            } else {
                let hdr = VoteKeyRecord::from_bytes_mut(&mut rec_data)?;
                hdr.discriminant = PQF1_DISC;
                hdr.flags = 0;
                hdr.active_since_epoch = 0;
                hdr.previous_since_epoch = 0;
                hdr.previous_until_epoch = 0;
                hdr.pending_activate_epoch = 0;
                hdr.vote_account = *vote_key;
            }

            let activate_epoch = epoch
                .checked_add(ACTIVATION_DELAY_EPOCHS)
                .ok_or(ProgramError::ArithmeticOverflow)?;

            let hdr = VoteKeyRecord::from_bytes(&rec_data)?;
            let has_active = hdr.flags & FLAG_HAS_ACTIVE != 0;
            let has_pending = hdr.flags & FLAG_HAS_PENDING != 0;
            let pending_unreg = hdr.flags & FLAG_PENDING_UNREGISTER != 0;
            let matches_pending = has_pending
                && !pending_unreg
                && &rec_data[VKR_OFFSET_PENDING_KEY..VKR_OFFSET_PENDING_KEY + ML_DSA_44_PK_LEN]
                    == pk;
            let matches_active = has_active
                && &rec_data[VKR_OFFSET_ACTIVE_KEY..VKR_OFFSET_ACTIVE_KEY + ML_DSA_44_PK_LEN] == pk;

            if matches_pending {
                // Idempotent no-op: keep existing pending_activate_epoch so retries never livelock activation.
            } else if has_pending && hdr.pending_activate_epoch < activate_epoch {
                // Pending transition activates next epoch (E+1) and is locked by the 2-epoch delay.
                return Err(Error::PendingTransitionLocked.into());
            } else if matches_active {
                // Idempotent no-op if nothing pending; cancels a same-epoch pending change cleanly.
                if hdr.flags & (FLAG_HAS_PENDING | FLAG_PENDING_UNREGISTER) != 0 {
                    rec_data[VKR_OFFSET_PENDING_KEY..VKR_OFFSET_PENDING_KEY + ML_DSA_44_PK_LEN]
                        .fill(0);
                    let hdr = VoteKeyRecord::from_bytes_mut(&mut rec_data)?;
                    hdr.flags &= !(FLAG_HAS_PENDING | FLAG_PENDING_UNREGISTER);
                    hdr.pending_activate_epoch = 0;
                }
            } else {
                rec_data[VKR_OFFSET_PENDING_KEY..VKR_OFFSET_PENDING_KEY + ML_DSA_44_PK_LEN]
                    .copy_from_slice(pk);
                let hdr = VoteKeyRecord::from_bytes_mut(&mut rec_data)?;
                hdr.pending_activate_epoch = activate_epoch;
                hdr.flags = (hdr.flags | FLAG_HAS_PENDING) & !FLAG_PENDING_UNREGISTER;
            }
        }

        // 7. Close scratch buffer and refund lamports to payer.
        close_pda(self.scratch, self.payer)
    }
}

/// Reconstruct SIMD-0772 PoP message `vote_account (32 B) || pk (1,312 B)` on
/// the stack and verify under context `b"ALPENGLOW_PQ_POP"`.
#[inline(never)]
fn verify_pop(
    vote_account: &[u8; 32],
    pk: &[u8],
    sig: &[u8],
    prepared_bytes: &[u8],
) -> ProgramResult {
    let mut msg = [0u8; 32 + ML_DSA_44_PK_LEN];
    msg[..32].copy_from_slice(vote_account);
    msg[32..].copy_from_slice(pk);

    let prepared = PreparedVerifyingKey::<false>::ref_from_bytes(prepared_bytes)
        .map_err(|_| Error::InvalidScratch)?;
    let signature = Signature::ref_from_bytes(sig).map_err(|_| Error::InvalidSignature)?;
    prepared
        .verify_with_context(&msg, SIMD_0772_POP_CONTEXT, signature)
        .map_err(|_| Error::InvalidSignature.into())
}
