#[contractimpl]
impl Vault {
    pub fn withdraw(env: Env, to: Address, amount: i128) {
        to.require_auth();
        env.storage().persistent().set(&to, &amount);
    }
}
