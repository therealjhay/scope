use soroban_sdk::{Env, contractimpl};

pub struct Counter;

#[contractimpl]
impl Counter {
    pub fn widen(_env: Env, amount: u32) -> i128 {
        i128::from(amount)
    }
}
