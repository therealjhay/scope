use soroban_sdk::{Address, Env, contractimpl};

pub struct Router;

#[contractimpl]
impl Router {
    pub fn forward(env: Env, target: Address) {
        let client = TokenClient::new(&env, &target);
        client.ping();
    }
}
