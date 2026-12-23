#[contractimpl]
impl Vault {
    pub fn setup(env: Env, owner: Address) {
        env.storage().persistent().set(&symbol_short!("owner"), &owner);
    }
}
