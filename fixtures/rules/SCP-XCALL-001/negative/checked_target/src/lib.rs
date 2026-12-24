use soroban_sdk::{Address, Env, Symbol, contractimpl};

pub struct Router;

#[contractimpl]
impl Router {
    pub fn forward(env: Env, target: Address) {
        let allowed: Address = env.storage().instance().get(&Symbol::short("ok")).unwrap();
        if target == allowed {
            let client = TokenClient::new(&env, &target);
            client.ping();
        }
    }
}
