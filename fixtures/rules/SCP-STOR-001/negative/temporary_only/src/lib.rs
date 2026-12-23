#[contractimpl]
impl Vault {
    pub fn cache(env: Env, user: Address, v: u32) {
        user.require_auth();
        env.storage().temporary().set(&user, &v);
    }
}
