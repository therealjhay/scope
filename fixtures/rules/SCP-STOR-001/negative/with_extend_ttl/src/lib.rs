#[contractimpl]
impl Vault {
    pub fn deposit(env: Env, user: Address, amt: i128) {
        user.require_auth();
        env.storage().persistent().set(&user, &amt);
        env.storage().persistent().extend_ttl(&user, 100, 1000);
    }
}
