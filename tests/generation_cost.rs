//! Use the same query as the service. Run only inside tests/observer_cost.py.
#![allow(dead_code)]
#[path = "../native/src/events.rs"]
mod events;
#[path = "../native/src/model.rs"]
mod model;
#[path = "../native/src/nft_generation.rs"]
mod nft_generation;
#[path = "../native/src/scan.rs"]
mod scan;

fn main() {
    let count: usize = std::env::args().nth(1).unwrap().parse().unwrap();
    let first = nft_generation::current().expect("expected NFNL generation query support");
    for _ in 1..count {
        assert_eq!(nft_generation::current(), Some(first));
    }
    println!("{first}");
}
