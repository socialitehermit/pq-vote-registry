//! # PQ Vote Registry
//!
//! Permissionless, SIMD-0772-compatible Post-Quantum Vote Key Registry built
//! in Pinocchio. Stores FIPS 204 ML-DSA-44 finalization vote keys per Solana
//! vote account with 2-epoch activation delay, global uniqueness claims,
//! scratch-buffered key preparation (fitting inside 1,232 B / 1.4M CU mainnet
//! transactions), and batched snapshots synchronized directly from
//! `blueshift-gg/epoch-stakes-program`.
//!
//! See [`state`] for the exact account layouts, [`pda`] for PDA derivations
//! and external program IDs, and [`instructions`] for the instruction set.
#![no_std]

pub mod account;
pub mod error;
pub mod instructions;
pub mod pda;
pub mod state;

pub use {error::Error, pda::*, state::*};

use instructions::*;
use pinocchio::{AccountView, Address, ProgramResult, error::ProgramError};

#[cfg(not(feature = "no-entrypoint"))]
mod entrypoint {
    use super::*;
    use pinocchio::{no_allocator, nostd_panic_handler, program_entrypoint_with_r2};

    program_entrypoint_with_r2!(process_instruction);
    no_allocator!();
    nostd_panic_handler!();
}

solana_address::declare_id!("Ay4UUwLaScy5HgToKFy2z76dCqAvoPAdnggYWDMyvdgy");

pub fn process_instruction(
    _program_id: &Address,
    accounts: &mut [AccountView],
    instruction_data: &[u8],
) -> ProgramResult {
    let (disc, instruction_data) = instruction_data
        .split_first()
        .ok_or(ProgramError::InvalidInstructionData)?;
    match *disc {
        discriminator::GROW_SCRATCH => GrowScratch::process(accounts, instruction_data),
        discriminator::PREPARE_KEY => PrepareKey::process(accounts, instruction_data),
        discriminator::REGISTER_KEY => RegisterKey::process(accounts, instruction_data),
        discriminator::UNREGISTER_KEY => UnregisterKey::process(accounts, instruction_data),
        discriminator::CLOSE_REGISTRATION => CloseRegistration::process(accounts, instruction_data),
        discriminator::RELEASE_KEY_CLAIM => ReleaseKeyClaim::process(accounts, instruction_data),
        discriminator::GROW_SNAPSHOT => GrowSnapshot::process(accounts, instruction_data),
        discriminator::SYNC_EPOCH_BATCH => SyncEpochBatch::process(accounts, instruction_data),
        discriminator::CLOSE_SCRATCH => CloseScratch::process(accounts, instruction_data),
        _ => Err(ProgramError::InvalidInstructionData),
    }
}
