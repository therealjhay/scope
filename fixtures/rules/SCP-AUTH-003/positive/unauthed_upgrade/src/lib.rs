use soroban_sdk::{BytesN, Env, contractimpl};

pub struct Upgrader;

#[contractimpl]
impl Upgrader {
    pub fn upgrade(env: Env, new_wasm_hash: BytesN<32>) {
        env.deployer().update_current_contract_wasm(new_wasm_hash);
    }
}
