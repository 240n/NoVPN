//! Isolate the actual ancestry/classification code from kernel waits, procfs,
//! process creation, preference loading, nftables and BPF. No real PIDs or
//! root privileges. Build with rustc --edition 2021 -O tests/chain_cost.rs.
#![allow(dead_code)]
#[path = "../native/src/model.rs"]
mod model;

use model::{classify, Group, Policy, Process, Route, Snapshot, Tags};
use std::hint::black_box;
use std::time::Instant;

const CLIENT: &str = "novpn.slice/novpn-40.scope";
const GAME: &str = "app.slice/vendor-launch.service";
const BATCH: u32 = 500;
const BLOCKS: usize = 20;

fn add(s: &mut Snapshot, group: &str, pid: u32, parent: u32, name: &str, env: &[u8]) {
    s.groups.get_mut(group).unwrap().pids.push(pid);
    s.processes.insert(
        pid,
        Process {
            pid,
            parent,
            start: 1000 + u64::from(pid),
            env_id: 1,
            name: name.into(),
            group: group.into(),
            tags: Tags::read(env),
            previous: None,
            reported: None,
        },
    );
}

fn sample(children: u32, deep: bool) -> Snapshot {
    let mut s = Snapshot {
        steam_active: true,
        ..Default::default()
    };
    for (name, ino) in [(CLIENT, 23), (GAME, 81)] {
        s.groups.insert(
            name.into(),
            Group {
                ino,
                ..Default::default()
            },
        );
    }
    let client = b"NOVPN_STEAM_CLIENT=1\0NOVPN_ROUTE=direct\0";
    add(&mut s, CLIENT, 40, 1, "steam", client);
    for pid in 41..52 {
        add(&mut s, CLIENT, pid, 40, "steamwebhelper", client);
    }
    add(
        &mut s,
        GAME,
        100,
        1,
        "launcher",
        b"SteamAppId=570\0SteamGameId=570\0NOVPN_ROUTE=direct\0",
    );
    for i in 1..=children {
        let parent = if deep { 100 + i - 1 } else { 100 };
        add(&mut s, GAME, 100 + i, parent, "helper", b"");
    }
    s
}

fn main() {
    let policy = Policy::default();
    let cases = [
        (0, false),
        (1, false),
        (8, false),
        (8, true),
        (16, false),
        (16, true),
        (48, false),
    ];
    let inputs: Vec<_> = cases.iter().map(|&(n, deep)| sample(n, deep)).collect();
    for (&(n, deep), snapshot) in cases.iter().zip(&inputs) {
        let rows = classify(snapshot, &policy);
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        let depth = if deep { n + 1 } else { 1 + u32::from(n > 0) };
        assert_eq!(row.chain.len(), depth as usize);
        assert_eq!(
            (row.id, row.count, row.wanted),
            (570, n as usize + 1, Some(Route::Direct))
        );
        assert_eq!(row.evidence, if n == 0 { "appid" } else { "parent" });
        assert!(row.needs_mark());
        for _ in 0..50 {
            black_box(classify(black_box(snapshot), black_box(&policy)));
        }
    }
    println!("block,children,depth,batch,ns_per_classification");
    for b in 0..BLOCKS {
        for step in 0..cases.len() {
            let i = (step + b) % cases.len();
            let (n, deep) = cases[i];
            let snapshot = &inputs[i];
            let depth = if deep { n + 1 } else { 1 + u32::from(n > 0) };
            let before = Instant::now();
            for _ in 0..BATCH {
                black_box(classify(black_box(snapshot), black_box(&policy)));
            }
            let ns = before.elapsed().as_nanos() / u128::from(BATCH);
            println!("{b},{n},{depth},{BATCH},{ns}");
        }
    }
}
