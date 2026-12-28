extern crate std;

use soroban_sdk::testutils::{Address as _, Ledger as _};
use soroban_sdk::{Address, BytesN, Env, String};

use crate::{Attestation, RegistryError, ScopeRegistry, ScopeRegistryClient};

fn setup() -> (Env, ScopeRegistryClient<'static>) {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().with_mut(|li| {
        li.sequence_number = 12_345;
    });
    let contract_id = env.register(ScopeRegistry, ());
    let client = ScopeRegistryClient::new(&env, &contract_id);
    (env, client)
}

#[test]
fn constructor_records_deployed_ledger() {
    let (_env, client) = setup();
    assert_eq!(client.deployed_ledger(), 12_345);
}

#[test]
fn attest_and_get_round_trip() {
    let (env, client) = setup();
    let attester = Address::generate(&env);
    let wasm_hash = BytesN::from_array(&env, &[0x11; 32]);
    let report_sha256 = BytesN::from_array(&env, &[0x22; 32]);
    let verdict = String::from_str(&env, "CLEAR");
    let rules_version = String::from_str(&env, "2026.12.4");

    assert_eq!(client.get(&wasm_hash, &attester), None);

    let stored = client.attest(
        &wasm_hash,
        &attester,
        &report_sha256,
        &verdict,
        &rules_version,
        &10_000,
    );

    let expected = Attestation {
        report_sha256: report_sha256.clone(),
        verdict: verdict.clone(),
        rules_version: rules_version.clone(),
        coverage_bps: 10_000,
        ledger: 12_345,
    };
    assert_eq!(stored, expected);
    assert_eq!(client.get(&wasm_hash, &attester), Some(expected));
}

#[test]
fn distinct_attesters_and_updates_are_isolated() {
    let (env, client) = setup();
    let alice = Address::generate(&env);
    let bob = Address::generate(&env);
    let wasm_hash = BytesN::from_array(&env, &[0xaa; 32]);

    let r1 = BytesN::from_array(&env, &[0x01; 32]);
    let r2 = BytesN::from_array(&env, &[0x02; 32]);
    let r3 = BytesN::from_array(&env, &[0x03; 32]);

    client.attest(
        &wasm_hash,
        &alice,
        &r1,
        &String::from_str(&env, "REVIEW_REQUIRED"),
        &String::from_str(&env, "2026.12.4"),
        &9_500,
    );
    client.attest(
        &wasm_hash,
        &bob,
        &r2,
        &String::from_str(&env, "CLEAR"),
        &String::from_str(&env, "2026.12.4"),
        &10_000,
    );

    env.ledger().with_mut(|li| {
        li.sequence_number = 12_400;
    });
    client.attest(
        &wasm_hash,
        &alice,
        &r3,
        &String::from_str(&env, "CLEAR"),
        &String::from_str(&env, "2026.12.4"),
        &10_000,
    );

    let alice_rec = client.get(&wasm_hash, &alice);
    let bob_rec = client.get(&wasm_hash, &bob);
    assert_eq!(alice_rec.as_ref().map(|r| r.report_sha256.clone()), Some(r3));
    assert_eq!(alice_rec.as_ref().map(|r| r.ledger), Some(12_400));
    assert_eq!(bob_rec.as_ref().map(|r| r.report_sha256.clone()), Some(r2));
    assert_eq!(bob_rec.as_ref().map(|r| r.ledger), Some(12_345));
}

#[test]
fn rejects_invalid_inputs() {
    let (env, client) = setup();
    let attester = Address::generate(&env);
    let wasm_hash = BytesN::from_array(&env, &[0x33; 32]);
    let report_sha256 = BytesN::from_array(&env, &[0x44; 32]);

    let res = client.try_attest(
        &wasm_hash,
        &attester,
        &report_sha256,
        &String::from_str(&env, "CLEAR"),
        &String::from_str(&env, "2026.12.4"),
        &10_001,
    );
    assert_eq!(res, Err(Ok(RegistryError::InvalidCoverageBps)));

    let res = client.try_attest(
        &wasm_hash,
        &attester,
        &report_sha256,
        &String::from_str(&env, ""),
        &String::from_str(&env, "2026.12.4"),
        &10_000,
    );
    assert_eq!(res, Err(Ok(RegistryError::InvalidVerdict)));

    let res = client.try_attest(
        &wasm_hash,
        &attester,
        &report_sha256,
        &String::from_str(&env, "CLEAR"),
        &String::from_str(&env, ""),
        &10_000,
    );
    assert_eq!(res, Err(Ok(RegistryError::InvalidRulesVersion)));
}

#[test]
#[should_panic(expected = "Error(Auth, InvalidAction)")]
fn attest_requires_attester_auth() {
    let env = Env::default();
    // Deliberately do NOT call env.mock_all_auths().
    let contract_id = env.register(ScopeRegistry, ());
    let client = ScopeRegistryClient::new(&env, &contract_id);
    let attester = Address::generate(&env);
    let wasm_hash = BytesN::from_array(&env, &[0x55; 32]);
    let report_sha256 = BytesN::from_array(&env, &[0x66; 32]);

    client.attest(
        &wasm_hash,
        &attester,
        &report_sha256,
        &String::from_str(&env, "CLEAR"),
        &String::from_str(&env, "2026.12.4"),
        &10_000,
    );
}
