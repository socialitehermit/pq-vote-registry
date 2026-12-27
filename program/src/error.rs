use {codama_macros::CodamaErrors, pinocchio::error::ProgramError};

/// Custom program errors, returned as `ProgramError::Custom(code)`.
#[derive(CodamaErrors, Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Error {
    #[codama(error(
        code = 0,
        message = "Account does not have the expected address, owner, size, or flags"
    ))]
    InvalidAccount = 0,
    #[codama(error(
        code = 1,
        message = "Account is not a valid initialized Solana vote account"
    ))]
    InvalidVoteAccount = 1,
    #[codama(error(
        code = 2,
        message = "Authorized withdrawer did not sign or does not match the vote account"
    ))]
    InvalidWithdrawer = 2,
    #[codama(error(
        code = 3,
        message = "PrepareScratch is missing, uninitialized, or does not match vote account/key"
    ))]
    InvalidScratch = 3,
    #[codama(error(
        code = 4,
        message = "ML-DSA-44 proof-of-possession signature verification failed"
    ))]
    InvalidSignature = 4,
    #[codama(error(
        code = 5,
        message = "ML-DSA-44 public key is already claimed by another vote account"
    ))]
    DuplicateKey = 5,
    #[codama(error(
        code = 6,
        message = "VoteKeyRecord still has active, pending, or previous-epoch key state"
    ))]
    RecordNotClosable = 6,
    #[codama(error(
        code = 7,
        message = "KeyClaim is still referenced by active, previous, or pending state"
    ))]
    KeyStillInUse = 7,
    #[codama(error(code = 8, message = "State account is too small; call grow first"))]
    AccountTooSmall = 8,
    #[codama(error(code = 9, message = "EpochStakes epoch is behind the current snapshot"))]
    StaleEpoch = 9,
    #[codama(error(code = 10, message = "Epoch snapshot is already complete for this epoch"))]
    AlreadySynced = 10,
    #[codama(error(
        code = 11,
        message = "Sync batch is empty or exceeds the epoch validator count"
    ))]
    InvalidBatch = 11,
    #[codama(error(code = 12, message = "Recipient or payer aliases an account being closed"))]
    AliasedAccount = 12,
    #[codama(error(code = 13, message = "Buffer slice is out of bounds for the expected payload"))]
    InvalidBuffer = 13,
    #[codama(error(
        code = 14,
        message = "Pending key transition activates next epoch and is locked"
    ))]
    PendingTransitionLocked = 14,
}

impl From<Error> for ProgramError {
    fn from(e: Error) -> Self {
        ProgramError::Custom(e as u32)
    }
}
