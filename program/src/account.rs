//! Shared dust-proof PDA creation, growth, and closing helpers.
//!
//! Uses `Transfer` + `Allocate` + `Assign` rather than `CreateAccount`, so
//! pre-funding a PDA address with lamports can never block initialization.

use {
    crate::{ID, MAX_GROWTH, error::Error},
    pinocchio::{
        AccountView, ProgramResult, Resize,
        cpi::{Seed, Signer},
        error::ProgramError,
        sysvars::rent::Rent,
    },
    pinocchio_system::{
        ID as SYSTEM_PROGRAM_ID,
        instructions::{Allocate, Assign, Transfer},
    },
};

/// Top `account` up to `required` lamports. Works whether or not someone
/// else already sent lamports to the address.
#[inline(always)]
pub fn fund_rent(payer: &AccountView, account: &AccountView, required: u64) -> ProgramResult {
    let balance = account.lamports();
    if balance >= required {
        return Ok(());
    }
    Transfer {
        from: payer,
        to: account,
        lamports: required - balance,
    }
    .invoke()
}

/// Turn a (possibly pre-funded) system account at a PDA into a program-owned
/// account of `len` zeroed bytes using `Allocate` + `Assign`.
#[inline(always)]
pub fn create_pda(account: &AccountView, seeds: &[Seed<'_>], len: usize) -> ProgramResult {
    let signers = [Signer::from(seeds)];
    Allocate {
        account,
        space: len as u64,
    }
    .invoke_signed(&signers)?;
    Assign {
        account,
        owner: &ID,
    }
    .invoke_signed(&signers)
}

/// Create (if not yet owned by us) or extend `account` by up to [`MAX_GROWTH`]
/// bytes towards `target_len`, topping it up to rent exemption from `payer`.
#[inline(always)]
pub fn grow_pda(
    payer: &AccountView,
    account: &mut AccountView,
    seeds: &[Seed<'_>],
    target_len: usize,
    rent: &Rent,
) -> ProgramResult {
    let len = account.data_len();
    if len >= target_len && account.owned_by(&ID) {
        return Ok(());
    }
    let new_len = target_len.min(len.saturating_add(MAX_GROWTH));
    if new_len < len {
        return Ok(());
    }

    fund_rent(payer, account, rent.try_minimum_balance(new_len)?)?;
    if account.owned_by(&ID) {
        account.resize(new_len)
    } else {
        create_pda(account, seeds, new_len)
    }
}

/// Ensure a fixed-size PDA exists at `exact_len` bytes owned by our program.
/// Safe against 1-lamport dust griefing.
#[inline(always)]
pub fn create_pda_if_needed(
    payer: &AccountView,
    account: &AccountView,
    seeds: &[Seed<'_>],
    exact_len: usize,
    rent: &Rent,
) -> ProgramResult {
    if account.owned_by(&ID) {
        if account.data_len() != exact_len {
            return Err(Error::InvalidAccount.into());
        }
        return Ok(());
    }
    fund_rent(payer, account, rent.try_minimum_balance(exact_len)?)?;
    create_pda(account, seeds, exact_len)
}

/// Close a program-owned account: transfer all lamports to `recipient`, zero
/// all data bytes, resize to 0, and assign back to the System Program.
#[inline(always)]
pub fn close_pda(account: &mut AccountView, recipient: &mut AccountView) -> ProgramResult {
    if account.address() == recipient.address() {
        return Err(Error::AliasedAccount.into());
    }
    let lamports = account.lamports();
    let new_recipient_lamports = recipient
        .lamports()
        .checked_add(lamports)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    recipient.set_lamports(new_recipient_lamports);
    account.set_lamports(0);
    {
        let mut data = account.try_borrow_mut()?;
        data.fill(0);
    }
    account.resize(0)?;
    account.assign(&SYSTEM_PROGRAM_ID);
    Ok(())
}
