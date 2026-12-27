# pq-vote-registry

Post-quantum vote key registry and two-epoch finality verifier for Solana (SIMD-0772). Plugs directly into [`blueshift-gg/epoch-stakes-program`](https://github.com/blueshift-gg/epoch-stakes-program), built with Pinocchio (`no_std`), Codama, and [`blueshift-gg/solana-ml-dsa`](https://github.com/blueshift-gg/solana-ml-dsa).

Everything fits inside normal mainnet limits (1,232 B transactions, 1.4M CU) with no protocol changes:

1. Only a vote account's `authorized_withdrawer` (VoteState v1–v5) can register, rotate, or remove its ML-DSA-44 key.
2. Registration checks proof of possession on-chain (`ALPENGLOW_PQ_POP`) and claims global uniqueness so two vote accounts can't share a key.
3. Key changes take 2 epochs to go live (`E -> E+2`), lock once they reach `E+1`, and keep the old key intact for `E-1` (`[previous_since_epoch, previous_until_epoch)`).
4. Anyone can batch-sync active key hashes from `epoch-stakes-program` into `current` and `previous` snapshots to track live 60% / >2/3 / 80% PQ stake.

| | |
|---|---|
| Program (devnet) | `Ay4UUwLaScy5HgToKFy2z76dCqAvoPAdnggYWDMyvdgy` |
| `current` snapshot PDA `["pq_epoch", "current"]` | `ADYo8JrKthwMvdWvXu5dD3BatbYUDXxrCuQ9Z2XCxCiQ` |
| `previous` snapshot PDA `["pq_epoch", "previous"]` | `991tgEna1z9KZqW5VgscfQXUyriGQBorjxQAPqaSEw6j` |
| `epoch-stakes` `current` | `9rWmn3hLqDRk1o336UPsqCi7hsBys2mAdRcDtMPWDQVa` |
| `epoch-stakes` `previous` | `526DWBGBhZJDnsXDNJGHsroXbtQ9TN82WCNLZN4efk7Y` |

## Account layouts

All integers are little-endian. All program PDAs use `Transfer + Allocate + Assign` so pre-funding an address with dust can't block init.

`VoteKeyRecord` (`[vote_account, "pq_finalization_vote_pubkey"]`, 4,008 B):

```text
offset  size  field
0       4     discriminant            u32         "PQF1" (0x3146_5150)
4       4     flags                   u32         bit 0 active, 1 previous, 2 pending, 3 pending_unreg
8       8     active_since_epoch      u64
16      8     previous_since_epoch    u64
24      8     previous_until_epoch    u64
32      8     pending_activate_epoch  u64
40      32    vote_account            Address
72      1312  active_key              [u8; 1312]  FIPS 204 ML-DSA-44 public key
1384    1312  previous_key            [u8; 1312]
2696    1312  pending_key             [u8; 1312]
```

`KeyClaim` (`["pq_key_claim", sha256(pk)]`, 40 B):

```text
offset  size  field
0       4     discriminant            u32         "PQKC" (0x434B_5150)
4       4     reserved                u32
8       32    vote_account            Address
```

`PrepareScratch` (`["pq_prepare", payer, vote_account]`, 20,616 B):

```text
offset  size   field
0       4      discriminant           u32         "PQPR" (0x5250_5150)
4       4      flags                  u32         bit 0 prepared
8       32     vote_account           Address
40      32     pk_sha256              [u8; 32]
72      20544  prepared_key           [u8; 20544] PreparedVerifyingKey::<false>
```

`EpochSnapshot` (`["pq_epoch", "current" | "previous"]`, `48 + 32n` B):

```text
offset  size  field
0       4     discriminant            u32         "PQES" (0x5345_5150)
4       2     count (n)               u16         matches epoch-stakes count
6       2     synced_count            u16
8       8     epoch                   u64
16      8     total_stake             u64
24      8     registered_stake        u64
32      2     registered_count        u16
34      2     flags                   u16         bit 0 complete, 1 >=60%, 2 >2/3, 3 >=80%
36      12    reserved                [u8; 12]
48      32n   key_hashes              [[u8; 32]; n]  sha256(active_pk) or 0 if unregistered
```

## Instructions

| # | Name | Accounts | Data | Measured CU |
|---|---|---|---|---:|
| 0 | `GrowScratch` | `payer` (s,w), `vote_account`, `scratch` (w), system | `target_len: u32` (up to 10 KiB/call) | `5,248` / `3,051` / `3,063` |
| 1 | `PrepareKey` | `payer` (s), `vote_account`, `scratch` (w), `buffer` | `offset: u32` (1,312 B pk at `buffer[offset..]`) | `1,082,055` |
| 2 | `RegisterKey` | `payer` (s,w), `vote_account`, `withdrawer` (s), `record` (w), `key_claim` (w), `scratch` (w), `buffer`, system | `offset: u32` (`pk \|\| sig` at `buffer[offset..]`) | `374,737` |
| 3 | `UnregisterKey` | `vote_account`, `withdrawer` (s), `record` (w) | none | `3,401` |
| 4 | `CloseRegistration` | `vote_account`, `withdrawer` (s), `record` (w), `recipient` (w) | none | `3,515` |
| 5 | `ReleaseKeyClaim` | `record`, `key_claim` (w), `recipient` (w) | none | `7,247` |
| 6 | `GrowSnapshot` | `payer` (s,w), `current_snap` (w), `previous_snap` (w), system | `target_len: u32` (grows both up to 10 KiB/call) | `7,190` |
| 7 | `SyncEpochBatch` | `epoch_stakes` (`CURRENT` or `PREVIOUS`), `current_snap` (w), `previous_snap` (w), `k` `VoteKeyRecord` PDAs | none | `8,512`–`21,127` |
| 8 | `CloseScratch` | `payer` (s,w), `vote_account`, `scratch` (w) | none | `4,721` |

**Why `PrepareScratch` exists.** An ML-DSA-44 public key (1,312 B) + proof-of-possession signature (2,420 B) won't fit in a 1,232 B mainnet tx, and expanding the key + verifying in one shot blows past 1.4M CU. Instead, a validator drops `pk || pop_sig` (3,732 B) into any buffer account (e.g. a loader-v3 buffer at offset 37), grows `PrepareScratch` in 3 calls, runs `PrepareKey` (1.08M CU), then runs `RegisterKey` (375k CU) which verifies `ALPENGLOW_PQ_POP` over `vote_account || pk` and closes the scratch account back to `payer`. If a registration gets aborted halfway, `CloseScratch` returns the scratch rent.

**Why `SyncEpochBatch` also accepts `EPOCH_STAKES_PREVIOUS`.** If an epoch flips before the last sync batch lands (or right after initial deploy), anyone can backfill `previous_snap` straight from `EPOCH_STAKES_PREVIOUS` while `clock.epoch == es_prev.epoch + 1`, when every validator's `previous_key` is still locked on-chain.

## Layout

```text
program/       on-chain program (Pinocchio, 315.5 KB SBPF v3) + Mollusk & E2E tests;
               build.rs writes idl/codama.json
idl/           codama.json (Codama IDL generated from program annotations)
verifier-sdk/  Rust SDK, pq-vote-cli, and 690-validator mainnet finality tests
```

## Build and test

```sh
cd program
cargo-build-sbf --arch v3       # builds target/deploy/pq_vote_registry_program.so + idl/codama.json
cargo test -- --nocapture

cd ../verifier-sdk
cargo test --release -- --nocapture
cargo run --release --bin pq-vote-cli -- estimate-costs
```

`program/tests/` runs Mollusk against the compiled `.so` covering the full key lifecycle, dust griefing, account aliasing, `PendingTransitionLocked`, `VoteStateV5` (SIMD-0701), `CloseScratch`, `EPOCH_STAKES_PREVIOUS` backfill, Codama IDL checks, and an E2E test driving the `.so` through `verifier-sdk` instructions into two-epoch finality verification.

`verifier-sdk/tests/mainnet_finality.rs` loads the mainnet epoch 1124 snapshot (690 staked validators, 416.6M SOL, 6 adjacent stake ties) and tests 60% quorum timing, two-epoch churn (65% in E vs 59.66% in E+1 rejected; 65.37% vs 60.03% accepted), duplicate signers, rotated-key dual signing + equivocation, shared-key exclusion, `EpochSnapshot` hash binding, and `FinalityTracker` gap halting + slot monotonicity.

## Using the verifier SDK

```rust
use pq_vote_verifier_sdk::{
    finality::{EpochInputs, FinalityTracker, verify_two_epoch_finality},
    state::{EpochSnapshot, EpochStakes},
};

let stakes_e = EpochStakes::decode(&es_prev_data)?;
let stakes_e1 = EpochStakes::decode(&es_curr_data)?;
let snap_e = EpochSnapshot::decode(&snap_prev_data)?;
let snap_e1 = EpochSnapshot::decode(&snap_curr_data)?;

let epoch_e = EpochInputs::from_onchain_accounts(&stakes_e, Some(&snap_e), keys_e)?
    .with_mainnet_schedule();
let epoch_e1 = EpochInputs::from_onchain_accounts(&stakes_e1, Some(&snap_e1), keys_e1)?
    .with_mainnet_schedule();

let verified = verify_two_epoch_finality(slot, block_id, &epoch_e, &epoch_e1, &votes)?;
let mut tracker = FinalityTracker::new(stakes_e.epoch);
let highest = tracker.record_verified(&verified)?;
```

### Mainnet numbers (epoch 1124, 690 staked validators)

- **60% quorum:** top 58 validators (60.44% stake; >2/3 is top 74, 80% is top 131).
- **Off-chain verify (58 ML-DSA-44 votes via `solana-ml-dsa`):** ~1.5–2.4 ms prepared (~0.03–0.04 ms/sig), or ~4.2–6.5 ms raw (~0.07–0.11 ms/sig).
- **Per-epoch sync:** 26 (`epoch-stakes`) + 29 (`SyncEpochBatch` @ 24/tx) = 55 txs (~0.000275 SOL base fees).
- **One-time snapshot accounts:** 22,128 B each, ~0.155 SOL each (0.310 SOL both, 3 `GrowSnapshot` calls total).
- **Per-validator registration:** `VoteKeyRecord` (4,008 B, 0.0288 SOL) + `KeyClaim` (40 B, 0.0012 SOL) = 0.0300 SOL; `PrepareScratch` (20,616 B, 0.1444 SOL) is temporary and refunded on close.

### Devnet deployment

Live on devnet at `Ay4UUwLaScy5HgToKFy2z76dCqAvoPAdnggYWDMyvdgy`, verified against `blueshift-gg/epoch-stakes-program`'s live devnet `CURRENT` (epoch 1244, 23 validators) and `PREVIOUS` (epoch 1243, 23 validators) accounts:

- `PrepareKey` (314 B wire, 1,082,136 CU): [`4fMHfA...nXyvZK`](https://explorer.solana.com/tx/4fMHfA9r3vs7QoPsCJ2qR7zUsSzTiSEe4KLgApNzpJhLpFGk9pvKxkZaFnjZ1bAY9WC9qDvp4pvgkes3g5nXyvZK?cluster=devnet)
- `RegisterKey` (414 B wire, 381,280 CU): [`5RoLtJ...ArbA2Xv`](https://explorer.solana.com/tx/5RoLtJw5uPvp2BML131LF6CtERtiQCxSBhhnhP5a87jtYpiJbgCScGAeV3R2AEzV1bQMCxjuwnCcSjRRYArbA2Xv?cluster=devnet)
- `SyncEpochBatch` current epoch 1244 (1,068 B wire, 75,811 CU, 23/23): [`3bYLYZ...efnqsHN`](https://explorer.solana.com/tx/3bYLYZyKMfq5mkPcGCaggo9nT8rF7UozWa4qCUEW6kxGReZCnYJCMuGT1kbXRTunFjMGNWwjq6Ggd8Y6qefnqsHN?cluster=devnet)
- `SyncEpochBatch` previous epoch 1243 backfill (1,068 B wire, 75,769 CU, 23/23): [`3U2Tf2...SXmqeA6`](https://explorer.solana.com/tx/3U2Tf2XoAq5MjGy1GRn8ubBY25sTW6otnm8gVAohouPABkQzrRVnpcRz19PuDRsvfcZNe295zbFLf4jP4SXmqeA6?cluster=devnet)

## Scope notes

- **No on-chain slashing or quantum-locked rotation.** On mainnet today, Ed25519 still controls stake and a userspace program can't slash native SOL. Equivocation is proven off-chain (`EquivocationProof`) and equivocators are dropped from quorum.
- **Closed vote accounts.** If a validator closes their vote account before calling `UnregisterKey` + `CloseRegistration`, the `VoteKeyRecord` (0.0288 SOL) and any active `KeyClaim` (0.0012 SOL) stay inert (zero stake, so ignored by `SyncEpochBatch` and finality checks). Unregister first if you want to reuse that ML-DSA-44 key on a new vote account.

## License

MIT
