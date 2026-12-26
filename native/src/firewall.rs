//! Apply only verified, isolated cgroups. No shell evaluation of process data.
use crate::model::{safe_path, Decision, Route, Snapshot};
use crate::nft::Client;
use crate::scan::{session, Inventory, Roots};
use crate::socket_mark;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const PINS: &str = "/sys/fs/bpf/nvsteam";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Target {
    ino: u64,
    system_dns: bool,
}
type Groups = BTreeMap<String, Target>;

fn program(uid: u32, mark: u32, groups: &Groups, jump: bool) -> String {
    let chain = format!("steam{uid}");
    // An existing jump proves its target exists in this generation.
    // Re-adding an existing chain is a real kernel update. Keep the atomic
    // flush + replacement, including when a group name has been recycled.
    let mut script = String::new();
    if jump {
        script.push_str(&format!("add chain inet novpn {chain}\n"));
    }
    script.push_str(&format!("flush chain inet novpn {chain}\n"));
    for (name, Target { ino, system_dns }) in groups {
        assert!(safe_path(name));
        let path = format!("{}/{name}", session(uid));
        let level = path.split('/').count();
        if *system_dns {
            script.push_str(&format!("add rule inet novpn {chain} socket cgroupv2 level {level} \"{path}\" ip daddr 127.0.0.53 meta l4proto {{ udp, tcp }} th dport 53 meta mark set 0 ct mark set 0 return comment \"novpn-dns-{ino}\"\n"));
        }
        script.push_str(&format!("add rule inet novpn {chain} socket cgroupv2 level {level} \"{path}\" meta mark set {mark:#x} ct mark set {mark:#x} comment \"novpn-cg-{ino}\"\n"));
    }
    if jump && !groups.is_empty() {
        script.push_str(&format!("add rule inet novpn session jump {chain}\n"))
    }
    script
}

fn mark_value(token: &str) -> Option<u32> {
    if let Some(hex) = token.strip_prefix("0x") {
        u32::from_str_radix(hex, 16).ok()
    } else {
        token.parse().ok()
    }
}

/// Detect a stale level, wrong route mark or a missing rule even if the
/// comment still refers to an existing group.
fn verified_table(table: &str, uid: u32, mark: u32, groups: &Groups) -> bool {
    let mut found = BTreeSet::new();
    let mut dns = BTreeSet::new();
    let prefix = format!("{}/", session(uid));
    for line in table
        .lines()
        .filter(|l| l.contains("socket cgroupv2") || l.contains("novpn-cg-"))
    {
        let parts: Vec<_> = line.split_ascii_whitespace().collect();
        if let ["socket", "cgroupv2", "level", level, path, "ip", "daddr", "127.0.0.53", .., "return", "comment", tag] =
            parts.as_slice()
        {
            let full = path.trim_matches('"').trim_start_matches('/');
            let Some(target) = full.strip_prefix(&prefix).and_then(|rel| groups.get(rel)) else {
                return false;
            };
            if !target.system_dns
                || level.parse::<usize>().ok() != Some(full.split('/').count())
                || tag.trim_matches('"') != format!("novpn-dns-{}", target.ino)
                || !dns.insert(target.ino)
            {
                return false;
            }
            continue;
        }
        let ["socket", "cgroupv2", "level", level, path, "meta", "mark", "set", meta, "ct", "mark", "set", ct, "comment", tag] =
            parts.as_slice()
        else {
            return false;
        };
        let path = path.trim_matches('"').trim_start_matches('/');
        let Some(rel) = path.strip_prefix(&prefix) else {
            return false;
        };
        let Some(Target { ino, system_dns }) = groups.get(rel) else {
            return false;
        };
        if level.parse::<usize>().ok() != Some(path.split('/').count())
            || (*system_dns && !dns.contains(ino))
            || mark_value(meta) != Some(mark)
            || mark_value(ct) != Some(mark)
            || tag.trim_matches('"') != format!("novpn-cg-{ino}")
            || !found.insert(*ino)
        {
            return false;
        }
    }
    found.len() == groups.len()
}

fn pin(uid: u32, ino: u64) -> PathBuf {
    Path::new(PINS).join(format!("u{uid}-cg{ino}"))
}

pub struct Firewall {
    roots: Roots,
    nft: Client,
    mark: u32,
    bpf: bool,
    applied: Groups,
    pinned: BTreeSet<u64>,
    rescan_before_attach: BTreeSet<u64>,
    to_detach: BTreeMap<u64, String>,
    audit_bpf: Instant,
    next_check: Instant,
    full_audit: Instant,
    verified_generation: Option<u32>,
    last_change: Option<std::time::SystemTime>,
    retry: bool,
    failed: bool,
    cold: bool,
}

impl Firewall {
    pub fn new(roots: Roots, mark: u32, bpf: bool) -> Self {
        Self {
            roots,
            nft: Client::default(),
            mark,
            bpf,
            applied: Groups::new(),
            pinned: BTreeSet::new(),
            rescan_before_attach: BTreeSet::new(),
            to_detach: BTreeMap::new(),
            audit_bpf: Instant::now(),
            next_check: Instant::now(),
            full_audit: Instant::now(),
            verified_generation: None,
            last_change: None,
            retry: false,
            failed: false,
            cold: true,
        }
    }

    pub fn reclaim(&mut self, inventory: &Inventory) {
        if self.roots.simulation {
            return;
        }
        let Ok(entries) = fs::read_dir(PINS) else {
            return;
        };
        let prefix = format!("u{}-cg", self.roots.uid);
        for f in entries.flatten() {
            let Some(ino) = f
                .file_name()
                .to_str()
                .and_then(|n| n.strip_prefix(&prefix))
                .and_then(|n| n.parse::<u64>().ok())
            else {
                continue;
            };
            if f.path() != pin(self.roots.uid, ino) {
                continue;
            }
            if let Some((name, _)) = inventory.groups.iter().find(|(_, id)| **id == ino) {
                if self.roots.valid_group(name, ino) && !self.detach(name, ino) {
                    self.to_detach.insert(ino, name.clone());
                }
            } else if !inventory.limited {
                let _ = fs::remove_file(f.path());
            }
        }
    }

    fn detach(&self, name: &str, ino: u64) -> bool {
        if self.roots.simulation {
            return true;
        }
        let file = pin(self.roots.uid, ino);
        if !file.exists() {
            return true;
        }
        if self.roots.valid_group(name, ino) {
            let folder = self.roots.session.join(name);
            socket_mark::detach(&folder, ino, &file).is_ok()
        } else {
            // A removed cgroup has no living sockets to attach a replacement to.
            // Never use a replacement cgroup just because the path was recycled.
            fs::remove_file(&file).is_ok()
        }
    }

    fn matches(&self) -> bool {
        let name = format!("steam{}", self.roots.uid);
        let Some(users) = self.nft.chain("session") else {
            return false;
        };
        if !users
            .lines()
            .any(|line| line.trim() == format!("jump {name}"))
        {
            return false;
        }
        let Some(table) = self.nft.chain(&name) else {
            return false;
        };
        verified_table(&table, self.roots.uid, self.mark, &self.applied)
    }

    fn commit(&self, groups: &Groups) -> io::Result<()> {
        if !groups
            .iter()
            .all(|(name, target)| self.roots.valid_group(name, target.ino))
        {
            return Err(io::Error::other("group changed before update"));
        }
        let name = format!("steam{}", self.roots.uid);
        if self.roots.simulation {
            let fake = self.roots.run.join("rules.nft");
            if self.roots.run.join("fail-nft").exists() {
                return Err(io::Error::other("test failure"));
            }
            if groups.is_empty() {
                let _ = fs::remove_file(fake);
                return Ok(());
            }
            return crate::state::atomic(
                &fake,
                program(self.roots.uid, self.mark, groups, true).as_bytes(),
                0o600,
            );
        }
        if groups.is_empty() {
            if self.nft.chain(&name).is_none() {
                return Ok(());
            }
            return self.nft.send(&format!("flush chain inet novpn {name}\n"));
        }
        let users = self
            .nft
            .chain("session")
            .ok_or_else(|| io::Error::other("novpn table not ready"))?;
        let missing = !users
            .lines()
            .any(|line| line.trim() == format!("jump {name}"));
        self.nft
            .send(&program(self.roots.uid, self.mark, groups, missing))
    }

    /// Return true if a launch changed while it was being classified. The
    /// caller coalesces these retries with its normal bounded startup probes.
    pub fn sync(&mut self, rows: &mut [Decision], data: &Snapshot, force: bool) -> bool {
        let now = Instant::now();
        let mut stale = false;
        for row in rows.iter_mut().filter(|row| row.needs_mark()) {
            if (self.applied.get(&row.path)
                != Some(&Target {
                    ino: row.ino,
                    system_dns: row.system_dns,
                })
                || self.retry
                || force
                || now >= self.next_check)
                && !self.roots.unchanged(data, &row.path, row.ino)
            {
                row.block("changed");
                stale = true;
            }
        }
        let wanted: Groups = rows
            .iter()
            .filter(|row| row.needs_mark())
            .map(|r| {
                (
                    r.path.clone(),
                    Target {
                        ino: r.ino,
                        system_dns: r.system_dns,
                    },
                )
            })
            .collect();
        let changed = wanted != self.applied;
        let reload = (!wanted.is_empty())
            .then(|| {
                fs::metadata(self.roots.run.join("nft.created"))
                    .and_then(|i| i.modified())
                    .ok()
            })
            .flatten();
        let check = force || now >= self.next_check || reload != self.last_change;
        let mut rewrite = changed || self.cold || (self.retry && check);
        if !rewrite && !wanted.is_empty() && check {
            rewrite = if self.roots.simulation {
                fs::read_to_string(self.roots.run.join("rules.nft")).ok()
                    != Some(program(self.roots.uid, self.mark, &wanted, true))
            } else {
                let current = crate::nft_generation::current();
                let reusable = !force
                    && reload == self.last_change
                    && now < self.full_audit
                    && current.is_some()
                    && self.verified_generation == current;
                if reusable {
                    false
                } else if self.matches() {
                    // Record the generation from BEFORE reading the rules.
                    // Concurrent edits therefore always invalidate our cache.
                    self.verified_generation = current;
                    self.full_audit = now + Duration::from_secs(120);
                    false
                } else {
                    true
                }
            };
        }
        // A launcher can fork while nft commits. In that case the next
        // fresh snapshot must recheck the new members before attaching BPF.
        // Leave the nft clock and unrelated groups alone on that fast path.
        let full = changed || check || self.cold;
        let pending = std::mem::take(&mut self.rescan_before_attach);
        if full || !pending.is_empty() {
            self.last_change = reload;
            self.cold = false;
            let mut ok = true;
            for (old, Target { ino, .. }) in &self.applied {
                if wanted.get(old).map(|t| t.ino) != Some(*ino) && self.pinned.remove(ino) {
                    self.to_detach.insert(*ino, old.clone());
                }
            }
            for (ino, path) in std::mem::take(&mut self.to_detach) {
                if !self.detach(&path, ino) {
                    self.to_detach.insert(ino, path);
                    ok = false;
                }
            }
            if rewrite {
                self.verified_generation = None;
                if let Err(e) = self.commit(&wanted) {
                    if !self.failed {
                        eprintln!("Не удалось обновить правила Steam: {e}");
                    }
                    ok = false;
                }
            }
            self.applied = wanted;
            self.failed = !ok;
            let mut needs_bpf = false;
            if self.bpf && ok && !self.applied.is_empty() {
                if !self.roots.simulation {
                    let _ = fs::create_dir_all(PINS);
                }
                let audit = full && (force || now >= self.audit_bpf);
                if audit {
                    self.audit_bpf = now + Duration::from_secs(60);
                }
                for (path, Target { ino, .. }) in &self.applied {
                    if !full && !pending.contains(ino) {
                        continue;
                    }
                    let file = pin(self.roots.uid, *ino);
                    let folder = self.roots.session.join(path);
                    let ready = if self.roots.simulation {
                        !self.roots.run.join("fail-bpf").exists()
                    } else {
                        file.exists()
                            && (!audit
                                || socket_mark::status(&folder, *ino, &file)
                                    .map(|id| id.is_some())
                                    .unwrap_or(false))
                    };
                    if self.pinned.contains(ino) && ready {
                        continue;
                    }
                    self.pinned.remove(ino);
                    if !self.roots.unchanged(data, path, *ino)
                        || (self.roots.simulation
                            && self.roots.run.join("changed-before-bpf").exists())
                    {
                        self.rescan_before_attach.insert(*ino);
                        continue;
                    }
                    let attached = if self.roots.simulation {
                        ready
                    } else if self.roots.unchanged(data, path, *ino) {
                        socket_mark::replace(&folder, *ino, self.mark, &file).is_ok()
                    } else {
                        self.rescan_before_attach.insert(*ino);
                        continue;
                    };
                    if attached {
                        self.pinned.insert(*ino);
                    } else {
                        needs_bpf = true;
                    }
                }
            }
            self.retry = !ok;
            if full || !ok {
                self.next_check = now
                    + Duration::from_secs(if !ok {
                        2
                    } else if needs_bpf {
                        12
                    } else if self.verified_generation.is_some() || changed {
                        5
                    } else {
                        12
                    });
            }
        }
        // Keep library pages warm while Steam is open. Release them when
        // the client and the last separately marked game have both gone.
        if !data.steam_active && self.applied.is_empty() && !self.retry {
            self.nft.release();
        }
        for row in rows.iter_mut() {
            if self.failed && (row.needs_mark() || row.status == "system") {
                row.block("error");
            } else if row.needs_mark() {
                row.effective = Some(Route::Direct);
                row.status = if self.pinned.contains(&row.ino) {
                    "marked"
                } else {
                    "nft-only"
                };
            }
        }
        stale || !self.rescan_before_attach.is_empty()
    }

    pub fn shutdown(&mut self) {
        for (ino, path) in &self.to_detach {
            self.detach(path, *ino);
        }
        for (path, Target { ino, .. }) in &self.applied {
            if self.pinned.contains(ino) {
                self.detach(path, *ino);
            }
        }
        if !self.applied.is_empty() || self.failed {
            let _ = self.commit(&Groups::new());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn correct_rule_includes_depth_and_both_marks() {
        let groups = Groups::from([(
            "app.slice/next.slice/new.scope".into(),
            Target {
                ino: 78,
                system_dns: false,
            },
        )]);
        let text = program(42, 0x2024, &groups, true);
        assert!(text.contains("level 6"));
        assert!(text.ends_with("add rule inet novpn session jump steam42\n"));
        let update = program(42, 0x2024, &groups, false);
        assert!(!update.contains("jump") && !update.contains("add chain"));
        assert!(update.starts_with("flush chain inet novpn steam42\n"));
        assert!(text.contains(&update));
        let listed = text
            .lines()
            .nth(2)
            .unwrap()
            .strip_prefix("add rule inet novpn steam42 ")
            .unwrap()
            .replace("0x2024", "0x00002024");
        assert!(verified_table(&listed, 42, 0x2024, &groups));
        for broken in [
            listed.replace("level 6", "level 4"),
            listed.replace("0x00002024", "9"),
            listed.replace("new.scope", "other.scope"),
            listed.replace("cg-78", "cg-77"),
            String::new(),
        ] {
            assert!(!verified_table(&broken, 42, 0x2024, &groups));
        }
    }
}
