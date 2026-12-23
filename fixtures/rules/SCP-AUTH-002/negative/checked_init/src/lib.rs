#[contractimpl]
impl Vault {
    pub fn initialize(env: Env, admin: Address) {
        if env.storage().instance().has(&symbol_short!("admin")) {
            return;
        }
        env.storage().instance().set(&symbol_short!("admin"), &admin);
    }
}
