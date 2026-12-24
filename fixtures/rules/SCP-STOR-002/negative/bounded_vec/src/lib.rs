use soroban_sdk::{Env, Symbol, Vec, contractimpl};

pub struct Logbook;

#[contractimpl]
impl Logbook {
    pub fn record(env: Env, entry: u32) {
        let key = Symbol::short("items");
        let mut items: Vec<u32> = env.storage().persistent().get(&key).unwrap();
        if items.len() < 100 {
            items.push_back(entry);
            env.storage().persistent().set(&key, &items);
        }
    }
}
