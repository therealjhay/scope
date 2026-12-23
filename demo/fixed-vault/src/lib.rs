//! Remediated Soroban vault demo contract for SCOPE (PRD P2-08).

#[contractimpl]
impl FixedVault {
    pub fn initialize(env: Env, admin: Address) {
        admin.require_auth();
        if env.storage().instance().has(&symbol_short!("admin")) {
            panic!("already initialized");
        }
        env.storage().instance().set(&symbol_short!("admin"), &admin);
        env.storage().instance().extend_ttl(100, 1000);
    }

    pub fn withdraw(env: Env, to: Address, amount: i128) {
        to.require_auth();
        env.storage().persistent().set(&to, &amount);
        env.storage().persistent().extend_ttl(&to, 100, 1000);
    }

    pub fn balance(env: Env, user: Address) -> i128 {
        env.storage().persistent().get(&user).unwrap_or(0)
    }
}
