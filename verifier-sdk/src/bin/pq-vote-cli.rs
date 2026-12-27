//! `pq-vote-cli`: operator CLI for SIMD-0772 PoP signing, vote signing,
//! two-epoch finality verification, and mainnet cost estimation.

use clap::{Parser, Subcommand};
use pq_vote_verifier_sdk::costs::{MainnetCostEstimate, SYNC_BATCH_SIZE};
use pq_vote_verifier_sdk::crypto::{
    ML_DSA_44_SK_LEN, keygen_from_seed, sign_pop, sign_vote, verify_pop,
};
use pq_vote_verifier_sdk::finality::{
    EpochInputs, FinalityVote, verify_two_epoch_finality_report,
};
use pq_vote_verifier_sdk::{ML_DSA_44_PK_LEN, ML_DSA_44_SIG_LEN, sha256};
use serde::{Deserialize, Serialize};
use solana_pubkey::Pubkey;
use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "pq-vote-cli",
    about = "SIMD-0772 Two-Epoch Quantum Finality Verifier CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Sign a SIMD-0772 Proof-of-Possession (`ALPENGLOW_PQ_POP`).
    PopSign {
        /// Vote account base58 pubkey.
        #[arg(long)]
        vote_account: String,
        /// 32-byte deterministic seed in hex (or omit for fresh random keypair).
        #[arg(long, conflicts_with = "sk_hex")]
        seed_hex: Option<String>,
        /// 2560-byte ML-DSA-44 secret key in hex.
        #[arg(long)]
        sk_hex: Option<String>,
        /// Corresponding 1312-byte public key in hex (required with --sk-hex).
        #[arg(long)]
        pk_hex: Option<String>,
    },
    /// Sign a SIMD-0772 finality vote (`ALPENGLOW_PQF` over `slot_le || block_id`).
    VoteSign {
        /// Slot number.
        #[arg(long)]
        slot: u64,
        /// 32-byte block_id in hex.
        #[arg(long)]
        block_id_hex: String,
        /// 32-byte deterministic seed in hex (derives the ML-DSA-44 keypair).
        #[arg(long, conflicts_with = "sk_hex")]
        seed_hex: Option<String>,
        /// 2560-byte ML-DSA-44 secret key in hex.
        #[arg(long)]
        sk_hex: Option<String>,
    },
    /// Verify a SIMD-0772 two-epoch finality bundle from JSON.
    VerifyFinality {
        /// Path to JSON bundle file.
        #[arg(long)]
        bundle: PathBuf,
    },
    /// Estimate mainnet SOL rent and transaction counts for syncing validators.
    EstimateCosts {
        /// Number of staked validators (default: 690 from mainnet epoch 1124 snapshot).
        #[arg(long, default_value_t = 690)]
        validators: usize,
        /// VoteKeyRecord accounts packed per SyncEpochBatch tx.
        #[arg(long, default_value_t = SYNC_BATCH_SIZE)]
        sync_batch: usize,
        /// Emit JSON instead of formatted text.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Serialize)]
struct PopOutput {
    vote_account: String,
    pk_hex: String,
    pk_sha256_hex: String,
    signature_hex: String,
    verified_by_solana_ml_dsa: bool,
}

#[derive(Serialize)]
struct VoteOutput {
    slot: u64,
    block_id_hex: String,
    pk_hex: Option<String>,
    signature_hex: String,
}

#[derive(Deserialize)]
struct BundleJson {
    slot: u64,
    block_id_hex: String,
    epoch_e: EpochJson,
    epoch_e1: EpochJson,
    votes: Vec<VoteJson>,
}

#[derive(Deserialize)]
struct EpochJson {
    epoch: u64,
    validators: Vec<ValidatorJson>,
}

#[derive(Deserialize)]
struct ValidatorJson {
    vote_account: String,
    stake: u64,
    pk_hex: Option<String>,
}

#[derive(Deserialize)]
struct VoteJson {
    vote_account: String,
    slot: u64,
    block_id_hex: String,
    signature_hex: String,
}

fn parse_fixed_hex<const N: usize>(s: &str, label: &str) -> Result<[u8; N], String> {
    let bytes = hex::decode(s.trim()).map_err(|e| format!("invalid {label} hex: {e}"))?;
    bytes
        .try_into()
        .map_err(|v: Vec<u8>| format!("invalid {label} length: expected {N} bytes, got {}", v.len()))
}

fn parse_vote_account(s: &str) -> Result<[u8; 32], String> {
    let pk: Pubkey = s
        .trim()
        .parse()
        .map_err(|e| format!("invalid base58 vote_account '{s}': {e}"))?;
    Ok(pk.to_bytes())
}

fn build_epoch_inputs(j: EpochJson) -> Result<EpochInputs, String> {
    let mut stakes = BTreeMap::new();
    let mut keys = BTreeMap::new();
    for v in j.validators {
        let acct = parse_vote_account(&v.vote_account)?;
        if stakes.insert(acct, v.stake).is_some() {
            return Err(format!("duplicate vote_account '{}' in epoch {}", v.vote_account, j.epoch));
        }
        if let Some(pk_hex) = v.pk_hex {
            let pk = parse_fixed_hex::<ML_DSA_44_PK_LEN>(&pk_hex, "pk")?;
            keys.insert(acct, pk);
        }
    }
    EpochInputs::try_new(j.epoch, stakes, keys).map_err(|e| e.to_string())
}

fn run() -> Result<(), String> {
    let cli = Cli::parse();
    match cli.command {
        Commands::PopSign {
            vote_account,
            seed_hex,
            sk_hex,
            pk_hex,
        } => {
            let acct = parse_vote_account(&vote_account)?;
            let (pk, sk) = match (seed_hex, sk_hex, pk_hex) {
                (_, Some(sk_h), Some(pk_h)) => (
                    parse_fixed_hex::<ML_DSA_44_PK_LEN>(&pk_h, "pk")?,
                    parse_fixed_hex::<ML_DSA_44_SK_LEN>(&sk_h, "sk")?,
                ),
                (Some(seed_h), None, None) => {
                    let seed = parse_fixed_hex::<32>(&seed_h, "seed")?;
                    keygen_from_seed(&seed)
                }
                (None, None, None) => {
                    pq_vote_verifier_sdk::crypto::keygen().map_err(|e| e.to_string())?
                }
                _ => return Err("provide either --seed-hex, both --sk-hex and --pk-hex, or none".into()),
            };
            let sig = sign_pop(&sk, &pk, &acct).map_err(|e| e.to_string())?;
            let verified = verify_pop(&pk, &acct, &sig).is_ok();
            let out = PopOutput {
                vote_account,
                pk_hex: hex::encode(pk),
                pk_sha256_hex: hex::encode(sha256(&pk)),
                signature_hex: hex::encode(sig),
                verified_by_solana_ml_dsa: verified,
            };
            println!("{}", serde_json::to_string_pretty(&out).unwrap());
            if !verified {
                return Err("PoP self-verification failed (--sk-hex does not match --pk-hex)".into());
            }
        }
        Commands::VoteSign {
            slot,
            block_id_hex,
            seed_hex,
            sk_hex,
        } => {
            let block_id = parse_fixed_hex::<32>(&block_id_hex, "block_id")?;
            let (pk_opt, sk) = match (seed_hex, sk_hex) {
                (_, Some(sk_h)) => (None, parse_fixed_hex::<ML_DSA_44_SK_LEN>(&sk_h, "sk")?),
                (Some(seed_h), None) => {
                    let seed = parse_fixed_hex::<32>(&seed_h, "seed")?;
                    let (pk, sk) = keygen_from_seed(&seed);
                    (Some(pk), sk)
                }
                (None, None) => return Err("provide --seed-hex or --sk-hex".into()),
            };
            let sig = sign_vote(&sk, slot, &block_id).map_err(|e| e.to_string())?;
            let out = VoteOutput {
                slot,
                block_id_hex: hex::encode(block_id),
                pk_hex: pk_opt.map(hex::encode),
                signature_hex: hex::encode(sig),
            };
            println!("{}", serde_json::to_string_pretty(&out).unwrap());
        }
        Commands::VerifyFinality { bundle } => {
            let raw = std::fs::read_to_string(&bundle)
                .map_err(|e| format!("failed to read {}: {e}", bundle.display()))?;
            let b: BundleJson =
                serde_json::from_str(&raw).map_err(|e| format!("invalid bundle JSON: {e}"))?;
            let block_id = parse_fixed_hex::<32>(&b.block_id_hex, "block_id")?;
            let epoch_e = build_epoch_inputs(b.epoch_e)?;
            let epoch_e1 = build_epoch_inputs(b.epoch_e1)?;
            let votes = b
                .votes
                .into_iter()
                .map(|v| {
                    Ok(FinalityVote {
                        vote_account: parse_vote_account(&v.vote_account)?,
                        slot: v.slot,
                        block_id: parse_fixed_hex::<32>(&v.block_id_hex, "vote block_id")?,
                        signature: parse_fixed_hex::<ML_DSA_44_SIG_LEN>(&v.signature_hex, "signature")?,
                    })
                })
                .collect::<Result<Vec<_>, String>>()?;

            let report =
                verify_two_epoch_finality_report(b.slot, block_id, &epoch_e, &epoch_e1, &votes)
                    .map_err(|e| e.to_string())?;
            println!("finalized: {}", report.finalized);
            println!("slot: {}", report.slot);
            println!(
                "epoch E ({}): {}/{} ({:.2}%) meets_60={}",
                report.epoch_e,
                report.admitted_stake_e,
                report.total_stake_e,
                report.admitted_stake_e as f64 / report.total_stake_e as f64 * 100.0,
                report.meets_threshold_e
            );
            println!(
                "epoch E+1 ({}): {}/{} ({:.2}%) meets_60={}",
                report.epoch_e1,
                report.admitted_stake_e1,
                report.total_stake_e1,
                report.admitted_stake_e1 as f64 / report.total_stake_e1 as f64 * 100.0,
                report.meets_threshold_e1
            );
            println!("admitted_voters: {}", report.admitted_voters.len());
            println!("excluded_shared_keys: {}", report.excluded_shared_keys.len());
            println!("duplicate_votes_ignored: {}", report.duplicate_votes_ignored);
            println!("rejected_invalid_signatures: {}", report.rejected_invalid_signatures);
            println!("equivocations: {}", report.equivocations.len());
            if !report.finalized {
                return Err("two-epoch finality threshold NOT met".into());
            }
        }
        Commands::EstimateCosts {
            validators,
            sync_batch,
            json,
        } => {
            let est = MainnetCostEstimate::for_validators(validators, sync_batch);
            if json {
                println!("{}", serde_json::to_string_pretty(&est).unwrap());
            } else {
                println!("Mainnet cost estimate ({} staked validators)", est.validator_count);
                println!("  (Solana rent: (data_len + 128) * 3480 * 2 lamports)");
                println!(
                    "  epoch-stakes account: {} B -> {:.6} SOL each (temp buffer: {} B -> {:.6} SOL refundable)",
                    est.epoch_stakes_account_bytes,
                    est.epoch_stakes_one_time_sol_each,
                    est.temp_epoch_stakes_buffer_bytes,
                    est.temp_epoch_stakes_buffer_refundable_sol
                );
                println!(
                    "  EpochSnapshot (PQES): {} B -> {:.6} SOL each ({:.6} SOL both, {} grow ixs total)",
                    est.epoch_snapshot_bytes,
                    est.epoch_snapshot_one_time_sol_each,
                    est.epoch_snapshot_one_time_sol_both,
                    est.epoch_snapshot_grow_ixs_total
                );
                println!(
                    "  Per-epoch sync txs:   {} (epoch-stakes) + {} (SyncEpochBatch @ {}/tx) = {} txs ({:.6} SOL base fees)",
                    est.epoch_stakes_sync_txs_per_epoch,
                    est.sync_epoch_batch_txs_per_epoch,
                    est.sync_epoch_batch_size,
                    est.total_sync_txs_per_epoch,
                    est.total_sync_base_fee_sol_per_epoch
                );
                println!(
                    "  Per-validator state:  VoteKeyRecord ({} B = {:.6} SOL), KeyClaim ({} B = {:.6} SOL), PrepareScratch ({} B = {:.6} SOL refundable)",
                    est.per_validator_vote_key_record_bytes,
                    est.per_validator_vote_key_record_sol,
                    est.per_validator_key_claim_bytes,
                    est.per_validator_key_claim_sol,
                    est.per_validator_prepare_scratch_bytes,
                    est.per_validator_prepare_scratch_refundable_sol
                );
                println!(
                    "  Cluster-wide (all {}): {:.4} SOL VoteKeyRecords + {:.4} SOL KeyClaims = {:.4} SOL",
                    est.validator_count,
                    est.cluster_vote_key_records_sol,
                    est.cluster_key_claims_sol,
                    est.cluster_vote_key_records_sol + est.cluster_key_claims_sol
                );
            }
        }
    }
    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
