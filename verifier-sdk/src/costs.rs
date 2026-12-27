//! Exact Solana rent and transaction-count estimates for `pq-vote-registry`
//! and `blueshift-gg/epoch-stakes-program` syncing.

use crate::state::{
    EPOCH_SNAPSHOT_HEADER_LEN, EPOCH_STAKES_ENTRY_LEN, EPOCH_STAKES_HEADER_LEN, KEY_CLAIM_LEN,
    PREPARE_SCRATCH_LEN, VOTE_KEY_RECORD_LEN,
};
use serde::Serialize;

/// Standard Solana rent exemption formula: `(data_len + 128) * 3480 * 2` lamports.
pub const ACCOUNT_OVERHEAD_BYTES: usize = 128;
pub const LAMPORTS_PER_BYTE_YEAR: u64 = 3_480;
pub const RENT_EXEMPT_YEARS: u64 = 2;
pub const LAMPORTS_PER_SOL: u64 = 1_000_000_000;
pub const BASE_TX_FEE_LAMPORTS: u64 = 5_000;

/// Conservative max `VoteKeyRecord` accounts packed per `SyncEpochBatch` tx
/// (3 fixed instruction accounts + fee payer + program ID + batch records).
pub const SYNC_BATCH_SIZE: usize = 24;
/// Addresses per `epoch-stakes` buffer write tx (matches `epoch_stakes_sdk::client::WRITE_BATCH`).
pub const EPOCH_STAKES_WRITE_BATCH: usize = 30;
/// `SyncEpochBatch` max account data growth per `GrowSnapshot` instruction (10 KiB).
pub const MAX_GROWTH_BYTES: usize = 10_240;

pub fn rent_exempt_lamports(data_len: usize) -> u64 {
    (data_len as u64 + ACCOUNT_OVERHEAD_BYTES as u64)
        * LAMPORTS_PER_BYTE_YEAR
        * RENT_EXEMPT_YEARS
}

#[derive(Clone, Debug, Serialize)]
pub struct MainnetCostEstimate {
    pub validator_count: usize,
    pub epoch_stakes_account_bytes: usize,
    pub epoch_stakes_one_time_sol_each: f64,
    pub epoch_stakes_sync_txs_per_epoch: usize,
    pub epoch_stakes_base_fee_sol_per_epoch: f64,
    pub epoch_snapshot_bytes: usize,
    pub epoch_snapshot_one_time_sol_each: f64,
    pub epoch_snapshot_one_time_sol_both: f64,
    /// Total `GrowSnapshot` instructions needed (each call grows BOTH PDAs by up to 10 KiB).
    pub epoch_snapshot_grow_ixs_total: usize,
    pub sync_epoch_batch_size: usize,
    pub sync_epoch_batch_txs_per_epoch: usize,
    pub sync_epoch_base_fee_sol_per_epoch: f64,
    pub total_sync_txs_per_epoch: usize,
    pub total_sync_base_fee_sol_per_epoch: f64,
    pub per_validator_vote_key_record_bytes: usize,
    pub per_validator_vote_key_record_sol: f64,
    pub per_validator_key_claim_bytes: usize,
    pub per_validator_key_claim_sol: f64,
    pub per_validator_prepare_scratch_bytes: usize,
    pub per_validator_prepare_scratch_refundable_sol: f64,
    pub cluster_vote_key_records_sol: f64,
    pub cluster_key_claims_sol: f64,
    pub temp_epoch_stakes_buffer_bytes: usize,
    pub temp_epoch_stakes_buffer_refundable_sol: f64,
}

impl MainnetCostEstimate {
    /// Estimate one-time rent and per-epoch sync costs for `validator_count` staked validators.
    pub fn for_validators(validator_count: usize, sync_batch_size: usize) -> Self {
        let batch = sync_batch_size.max(1);
        let to_sol = |lamports: u64| lamports as f64 / LAMPORTS_PER_SOL as f64;

        let es_bytes = EPOCH_STAKES_HEADER_LEN + EPOCH_STAKES_ENTRY_LEN * validator_count;
        let es_rent = rent_exempt_lamports(es_bytes);
        let es_buf_bytes = 32 * validator_count;
        let es_buf_rent = rent_exempt_lamports(es_buf_bytes);
        // write batches + 1 update + 1 close + 1 create (0 when no validators)
        let es_write_txs = validator_count.div_ceil(EPOCH_STAKES_WRITE_BATCH);
        let es_sync_txs = if validator_count == 0 {
            0
        } else {
            es_write_txs + 3
        };

        let snap_bytes = EPOCH_SNAPSHOT_HEADER_LEN + 32 * validator_count;
        let snap_rent = rent_exempt_lamports(snap_bytes);
        let snap_grow_ixs = snap_bytes.div_ceil(MAX_GROWTH_BYTES);
        let sync_batch_txs = validator_count.div_ceil(batch);

        let record_rent = rent_exempt_lamports(VOTE_KEY_RECORD_LEN);
        let claim_rent = rent_exempt_lamports(KEY_CLAIM_LEN);
        let scratch_rent = rent_exempt_lamports(PREPARE_SCRATCH_LEN);

        let es_fee = es_sync_txs as u64 * BASE_TX_FEE_LAMPORTS;
        let sync_fee = sync_batch_txs as u64 * BASE_TX_FEE_LAMPORTS;

        Self {
            validator_count,
            epoch_stakes_account_bytes: es_bytes,
            epoch_stakes_one_time_sol_each: to_sol(es_rent),
            epoch_stakes_sync_txs_per_epoch: es_sync_txs,
            epoch_stakes_base_fee_sol_per_epoch: to_sol(es_fee),
            epoch_snapshot_bytes: snap_bytes,
            epoch_snapshot_one_time_sol_each: to_sol(snap_rent),
            epoch_snapshot_one_time_sol_both: to_sol(snap_rent * 2),
            epoch_snapshot_grow_ixs_total: snap_grow_ixs,
            sync_epoch_batch_size: batch,
            sync_epoch_batch_txs_per_epoch: sync_batch_txs,
            sync_epoch_base_fee_sol_per_epoch: to_sol(sync_fee),
            total_sync_txs_per_epoch: es_sync_txs + sync_batch_txs,
            total_sync_base_fee_sol_per_epoch: to_sol(es_fee + sync_fee),
            per_validator_vote_key_record_bytes: VOTE_KEY_RECORD_LEN,
            per_validator_vote_key_record_sol: to_sol(record_rent),
            per_validator_key_claim_bytes: KEY_CLAIM_LEN,
            per_validator_key_claim_sol: to_sol(claim_rent),
            per_validator_prepare_scratch_bytes: PREPARE_SCRATCH_LEN,
            per_validator_prepare_scratch_refundable_sol: to_sol(scratch_rent),
            cluster_vote_key_records_sol: to_sol(record_rent * validator_count as u64),
            cluster_key_claims_sol: to_sol(claim_rent * validator_count as u64),
            temp_epoch_stakes_buffer_bytes: es_buf_bytes,
            temp_epoch_stakes_buffer_refundable_sol: to_sol(es_buf_rent),
        }
    }
}
