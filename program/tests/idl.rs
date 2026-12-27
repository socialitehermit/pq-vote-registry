//! Checks that the generated Codama IDL (`idl/codama.json`, written by
//! `build.rs`) agrees with the program's constants and layouts.

use {pq_vote_registry_program as program, serde_json::Value};

fn idl() -> Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../idl/codama.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn named<'a>(items: &'a Value, name: &str) -> &'a Value {
    items
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["name"] == name)
        .unwrap_or_else(|| panic!("{name} not in IDL"))
}

#[test]
fn program_address() {
    assert_eq!(idl()["program"]["publicKey"], program::ID.to_string());
}

#[test]
fn instruction_discriminators() {
    let idl = idl();
    let ixs = &idl["program"]["instructions"];
    use program::instructions::discriminator::*;
    for (name, disc) in [
        ("growScratch", GROW_SCRATCH),
        ("prepareKey", PREPARE_KEY),
        ("registerKey", REGISTER_KEY),
        ("unregisterKey", UNREGISTER_KEY),
        ("closeRegistration", CLOSE_REGISTRATION),
        ("releaseKeyClaim", RELEASE_KEY_CLAIM),
        ("growSnapshot", GROW_SNAPSHOT),
        ("syncEpochBatch", SYNC_EPOCH_BATCH),
        ("closeScratch", CLOSE_SCRATCH),
    ] {
        let arg = named(&named(ixs, name)["arguments"], "discriminator");
        assert_eq!(arg["type"]["format"], "u8", "{name}");
        assert_eq!(arg["defaultValue"]["number"], disc, "{name}");
    }
}

#[test]
fn account_discriminators() {
    let idl = idl();
    let accounts = &idl["program"]["accounts"];
    for (name, disc) in [
        ("voteKeyRecord", program::PQF1_DISC),
        ("keyClaim", program::PQKC_DISC),
        ("prepareScratch", program::PQPR_DISC),
        ("epochSnapshot", program::PQES_DISC),
    ] {
        let acct = named(accounts, name);
        let field = named(&acct["data"]["fields"], "discriminant");
        assert_eq!(field["type"]["format"], "u32", "{name}");
        assert_eq!(field["type"]["endian"], "le", "{name}");
        assert_eq!(field["defaultValue"]["number"], disc, "{name}");
    }
}

#[test]
fn pda_seeds() {
    let idl = idl();
    let pdas = &idl["program"]["pdas"];

    for (name, second) in [
        ("currentSnapshot", "current"),
        ("previousSnapshot", "previous"),
    ] {
        let seeds: Vec<&str> = named(pdas, name)["seeds"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["value"]["string"].as_str().unwrap())
            .collect();
        assert_eq!(seeds, ["pq_epoch", second]);
    }

    let vkr_seeds = named(pdas, "voteKeyRecord")["seeds"].as_array().unwrap();
    assert_eq!(vkr_seeds.len(), 2);
    assert_eq!(vkr_seeds[0]["name"], "voteAccount");
    assert_eq!(vkr_seeds[1]["value"]["string"], "pq_finalization_vote_pubkey");

    let kc_seeds = named(pdas, "keyClaim")["seeds"].as_array().unwrap();
    assert_eq!(kc_seeds.len(), 2);
    assert_eq!(kc_seeds[0]["value"]["string"], "pq_key_claim");
    assert_eq!(kc_seeds[1]["name"], "pkSha256");

    let ps_seeds = named(pdas, "prepareScratch")["seeds"].as_array().unwrap();
    assert_eq!(ps_seeds.len(), 3);
    assert_eq!(ps_seeds[0]["value"]["string"], "pq_prepare");
    assert_eq!(ps_seeds[1]["name"], "payer");
    assert_eq!(ps_seeds[2]["name"], "voteAccount");
}

#[test]
fn error_codes() {
    use program::Error::*;
    let idl = idl();
    let errors = &idl["program"]["errors"];
    let all = [
        ("invalidAccount", InvalidAccount),
        ("invalidVoteAccount", InvalidVoteAccount),
        ("invalidWithdrawer", InvalidWithdrawer),
        ("invalidScratch", InvalidScratch),
        ("invalidSignature", InvalidSignature),
        ("duplicateKey", DuplicateKey),
        ("recordNotClosable", RecordNotClosable),
        ("keyStillInUse", KeyStillInUse),
        ("accountTooSmall", AccountTooSmall),
        ("staleEpoch", StaleEpoch),
        ("alreadySynced", AlreadySynced),
        ("invalidBatch", InvalidBatch),
        ("aliasedAccount", AliasedAccount),
        ("invalidBuffer", InvalidBuffer),
        ("pendingTransitionLocked", PendingTransitionLocked),
    ];
    assert_eq!(errors.as_array().unwrap().len(), all.len());
    for (name, e) in all {
        assert_eq!(named(errors, name)["code"], e as u32, "{name}");
    }
}

#[test]
fn snapshot_addresses_are_pinned() {
    let codama = idl();
    let expected = [
        ("currentSnap", program::CURRENT_SNAP.to_string()),
        ("previousSnap", program::PREVIOUS_SNAP.to_string()),
    ];
    for ix in ["growSnapshot", "syncEpochBatch"] {
        let accounts = &named(&codama["program"]["instructions"], ix)["accounts"];
        for (name, addr) in &expected {
            let default = &named(accounts, name)["defaultValue"];
            assert_eq!(default["kind"], "publicKeyValueNode", "{ix}.{name}");
            assert_eq!(default["publicKey"], *addr, "{ix}.{name}");
        }
    }
}
