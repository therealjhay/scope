//! Intentionally vulnerable Soroban vault demo contract for SCOPE (PRD P2-08).
//! Non-deployable educational/demo fixture only.

#[contractimpl]
impl VulnerableVault {
    // Planted SCP-AUTH-002: re-initializable initializer (no storage `has`/`get` check).
    pub fn initialize(env: Env, admin: Address) {
        env.storage().instance().set(&symbol_short!("admin"), &admin);
    }

    // Planted SCP-AUTH-001: state-changing withdraw without `require_auth()`.
    // Planted SCP-STOR-001: writes persistent/instance storage with no `extend_ttl` in crate.
    pub fn withdraw(env: Env, to: Address, amount: i128) {
        env.storage().persistent().set(&to, &amount);
    }

    pub fn balance(env: Env, user: Address) -> i128 {
        env.storage().persistent().get(&user).unwrap_or(0)
    }
}
