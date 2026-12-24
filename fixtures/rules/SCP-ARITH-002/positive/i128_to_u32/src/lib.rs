use soroban_sdk::{Env, contractimpl};

pub struct Counter;

#[contractimpl]
impl Counter {
    pub fn trunc(_env: Env, amount: i128) -> u32 {
        amount as u32
    }
}
