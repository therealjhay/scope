#[contractimpl]
impl Vault {
    pub fn balance(env: Env, user: Address) -> i128 {
        env.storage().persistent().get(&user).unwrap_or(0)
    }
}
