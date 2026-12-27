//! Pure FIPS 204 ML-DSA-44 keygen, signing, and verification helpers.
//!
//! Signing uses `fips204::ml_dsa_44` (ACVP-tested pure Rust FIPS 204).
//! Verification uses `blueshift-gg/solana-ml-dsa`'s
//! `VerifyingKey::<false>::verify_with_context` (and `PreparedVerifyingKey`)
//! so every signature accepted off-chain matches the on-chain SVM verifier.

use crate::instructions::{pop_message, vote_message};
use crate::{
    ML_DSA_44_PK_LEN, ML_DSA_44_SIG_LEN, SIMD_0772_POP_CONTEXT, SIMD_0772_VOTE_CONTEXT,
};
use fips204::ml_dsa_44;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use solana_ml_dsa::ml_dsa_44::{PreparedVerifyingKey, Signature, VerifyingKey};

pub const ML_DSA_44_SEED_LEN: usize = 32;
pub const ML_DSA_44_SK_LEN: usize = 2560;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CryptoError {
    KeygenFailed,
    SigningFailed,
    InvalidPublicKey,
    InvalidSecretKey,
    InvalidSignature,
    ContextTooLong,
}

impl core::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::KeygenFailed => f.write_str("ML-DSA-44 keygen failed"),
            Self::SigningFailed => f.write_str("ML-DSA-44 signing failed"),
            Self::InvalidPublicKey => f.write_str("invalid ML-DSA-44 public key"),
            Self::InvalidSecretKey => f.write_str("invalid ML-DSA-44 secret key"),
            Self::InvalidSignature => f.write_str("invalid ML-DSA-44 signature"),
            Self::ContextTooLong => f.write_str("FIPS 204 context exceeds 255 bytes"),
        }
    }
}

impl std::error::Error for CryptoError {}

/// Generate a fresh random FIPS 204 ML-DSA-44 keypair `(pk, sk)`.
pub fn keygen() -> Result<([u8; ML_DSA_44_PK_LEN], [u8; ML_DSA_44_SK_LEN]), CryptoError> {
    let (pk, sk) = ml_dsa_44::try_keygen().map_err(|_| CryptoError::KeygenFailed)?;
    Ok((pk.into_bytes(), sk.into_bytes()))
}

/// Deterministically generate a FIPS 204 ML-DSA-44 keypair from a 32-byte seed.
pub fn keygen_from_seed(
    seed: &[u8; ML_DSA_44_SEED_LEN],
) -> ([u8; ML_DSA_44_PK_LEN], [u8; ML_DSA_44_SK_LEN]) {
    let (pk, sk) = ml_dsa_44::KG::keygen_from_seed(seed);
    (pk.into_bytes(), sk.into_bytes())
}

/// Sign an arbitrary message with a FIPS 204 context string.
pub fn sign_with_context(
    sk_bytes: &[u8; ML_DSA_44_SK_LEN],
    message: &[u8],
    context: &[u8],
) -> Result<[u8; ML_DSA_44_SIG_LEN], CryptoError> {
    if context.len() > 255 {
        return Err(CryptoError::ContextTooLong);
    }
    let sk =
        ml_dsa_44::PrivateKey::try_from_bytes(*sk_bytes).map_err(|_| CryptoError::InvalidSecretKey)?;
    sk.try_sign(message, context)
        .map_err(|_| CryptoError::SigningFailed)
}

/// Verify an arbitrary message and FIPS 204 context using `solana-ml-dsa`.
pub fn verify_with_context(
    pk_bytes: &[u8; ML_DSA_44_PK_LEN],
    message: &[u8],
    context: &[u8],
    sig_bytes: &[u8; ML_DSA_44_SIG_LEN],
) -> Result<(), CryptoError> {
    let vk = VerifyingKey::<false>::from_bytes(pk_bytes);
    let sig = Signature::ref_from_bytes(sig_bytes).map_err(|_| CryptoError::InvalidSignature)?;
    vk.verify_with_context(message, context, sig)
        .map_err(|e| match e {
            solana_ml_dsa::Error::ContextTooLong => CryptoError::ContextTooLong,
            _ => CryptoError::InvalidSignature,
        })
}

/// Verify using `solana-ml-dsa::PreparedVerifyingKey<false>` (fast path for repeated checks).
pub fn verify_with_prepared_context(
    prepared: &PreparedVerifyingKey<false>,
    message: &[u8],
    context: &[u8],
    sig_bytes: &[u8; ML_DSA_44_SIG_LEN],
) -> Result<(), CryptoError> {
    let sig = Signature::ref_from_bytes(sig_bytes).map_err(|_| CryptoError::InvalidSignature)?;
    prepared
        .verify_with_context(message, context, sig)
        .map_err(|e| match e {
            solana_ml_dsa::Error::ContextTooLong => CryptoError::ContextTooLong,
            _ => CryptoError::InvalidSignature,
        })
}

/// Prepare a `VerifyingKey<false>` into a `PreparedVerifyingKey<false>`.
pub fn prepare_key(pk_bytes: &[u8; ML_DSA_44_PK_LEN]) -> PreparedVerifyingKey<false> {
    VerifyingKey::<false>::from_bytes(pk_bytes).prepare()
}

/// Cross-check verification with the independent `fips204` crate.
pub fn verify_with_fips204(
    pk_bytes: &[u8; ML_DSA_44_PK_LEN],
    message: &[u8],
    context: &[u8],
    sig_bytes: &[u8; ML_DSA_44_SIG_LEN],
) -> Result<(), CryptoError> {
    let pk =
        ml_dsa_44::PublicKey::try_from_bytes(*pk_bytes).map_err(|_| CryptoError::InvalidPublicKey)?;
    if pk.verify(message, sig_bytes, context) {
        Ok(())
    } else {
        Err(CryptoError::InvalidSignature)
    }
}

/// Sign a SIMD-0772 Proof-of-Possession over `vote_account || pk` with context `ALPENGLOW_PQ_POP`.
pub fn sign_pop(
    sk_bytes: &[u8; ML_DSA_44_SK_LEN],
    pk_bytes: &[u8; ML_DSA_44_PK_LEN],
    vote_account: &[u8; 32],
) -> Result<[u8; ML_DSA_44_SIG_LEN], CryptoError> {
    let msg = pop_message(vote_account, pk_bytes);
    sign_with_context(sk_bytes, &msg, SIMD_0772_POP_CONTEXT)
}

/// Verify a SIMD-0772 Proof-of-Possession using `solana-ml-dsa::VerifyingKey::<false>`.
pub fn verify_pop(
    pk_bytes: &[u8; ML_DSA_44_PK_LEN],
    vote_account: &[u8; 32],
    sig_bytes: &[u8; ML_DSA_44_SIG_LEN],
) -> Result<(), CryptoError> {
    let msg = pop_message(vote_account, pk_bytes);
    verify_with_context(pk_bytes, &msg, SIMD_0772_POP_CONTEXT, sig_bytes)
}

/// Sign a SIMD-0772 finality vote over `slot_le || block_id` with context `ALPENGLOW_PQF`.
pub fn sign_vote(
    sk_bytes: &[u8; ML_DSA_44_SK_LEN],
    slot: u64,
    block_id: &[u8; 32],
) -> Result<[u8; ML_DSA_44_SIG_LEN], CryptoError> {
    let msg = vote_message(slot, block_id);
    sign_with_context(sk_bytes, &msg, SIMD_0772_VOTE_CONTEXT)
}

/// Verify a SIMD-0772 finality vote using `solana-ml-dsa::VerifyingKey::<false>`.
pub fn verify_vote(
    pk_bytes: &[u8; ML_DSA_44_PK_LEN],
    slot: u64,
    block_id: &[u8; 32],
    sig_bytes: &[u8; ML_DSA_44_SIG_LEN],
) -> Result<(), CryptoError> {
    let msg = vote_message(slot, block_id);
    verify_with_context(pk_bytes, &msg, SIMD_0772_VOTE_CONTEXT, sig_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fips204_and_solana_ml_dsa_interop() {
        let seed = [0x42u8; 32];
        let (pk, sk) = keygen_from_seed(&seed);
        let vote_acct = [0x13u8; 32];
        let block_id = [0x99u8; 32];
        let slot = 350_000_000u64;

        // PoP round-trip on both verifiers
        let pop_sig = sign_pop(&sk, &pk, &vote_acct).unwrap();
        verify_pop(&pk, &vote_acct, &pop_sig).unwrap();
        let pop_msg = pop_message(&vote_acct, &pk);
        verify_with_fips204(&pk, &pop_msg, SIMD_0772_POP_CONTEXT, &pop_sig).unwrap();

        // Wrong context must fail
        assert!(verify_with_context(&pk, &pop_msg, SIMD_0772_VOTE_CONTEXT, &pop_sig).is_err());

        // Vote round-trip on raw, prepared, and fips204 verifiers
        let vote_sig = sign_vote(&sk, slot, &block_id).unwrap();
        verify_vote(&pk, slot, &block_id, &vote_sig).unwrap();
        let prepared = prepare_key(&pk);
        let vote_msg = vote_message(slot, &block_id);
        verify_with_prepared_context(&prepared, &vote_msg, SIMD_0772_VOTE_CONTEXT, &vote_sig)
            .unwrap();
        verify_with_fips204(&pk, &vote_msg, SIMD_0772_VOTE_CONTEXT, &vote_sig).unwrap();

        // Domain separation: vote signature must fail under PoP context
        assert!(verify_with_context(&pk, &vote_msg, SIMD_0772_POP_CONTEXT, &vote_sig).is_err());

        // Single bit flip must fail
        let mut tampered = vote_sig;
        tampered[100] ^= 0x01;
        assert!(verify_vote(&pk, slot, &block_id, &tampered).is_err());
        assert!(verify_with_fips204(&pk, &vote_msg, SIMD_0772_VOTE_CONTEXT, &tampered).is_err());
    }
}
