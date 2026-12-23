#[contractimpl]
impl Vault {
    pub fn clear(env: Env, key: Symbol) {
        do_remove(&env, &key);
    }
}
fn do_remove(env: &Env, key: &Symbol) {
    env.storage().instance().remove(key);
}
