//! Instruction set for PQ Vote Registry (`0..=8`).
//!
//! Each instruction struct derives `CodamaInstruction` so `build.rs` emits
//! `../idl/codama.json` directly from the program source.

pub mod grow_scratch;
pub use grow_scratch::*;

pub mod prepare_key;
pub use prepare_key::*;

pub mod register_key;
pub use register_key::*;

pub mod unregister_key;
pub use unregister_key::*;

pub mod close_registration;
pub use close_registration::*;

pub mod release_key_claim;
pub use release_key_claim::*;

pub mod grow_snapshot;
pub use grow_snapshot::*;

pub mod sync_epoch_batch;
pub use sync_epoch_batch::*;

pub mod close_scratch;
pub use close_scratch::*;

/// Single-byte instruction discriminators.
pub mod discriminator {
    pub const GROW_SCRATCH: u8 = 0;
    pub const PREPARE_KEY: u8 = 1;
    pub const REGISTER_KEY: u8 = 2;
    pub const UNREGISTER_KEY: u8 = 3;
    pub const CLOSE_REGISTRATION: u8 = 4;
    pub const RELEASE_KEY_CLAIM: u8 = 5;
    pub const GROW_SNAPSHOT: u8 = 6;
    pub const SYNC_EPOCH_BATCH: u8 = 7;
    pub const CLOSE_SCRATCH: u8 = 8;
}
