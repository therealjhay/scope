#[contractimpl]
impl Vault {
    pub fn withdraw(env: Env, to: Address, amount: i128) {
        env.storage().persistent().set(&to, &amount);
    }
}
