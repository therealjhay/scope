use soroban_sdk::{Address, BytesN, Env, contractimpl};

pub struct Upgrader;

#[contractimpl]
impl Upgrader {
    pub fn upgrade(env: Env, admin: Address, new_wasm_hash: BytesN<32>) {
        admin.require_auth();
        env.deployer().update_current_contract_wasm(new_wasm_hash);
    }
}
