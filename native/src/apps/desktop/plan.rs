//! Pure decision engine. Desktop IDs are UI references only: the running
//! kernel and the persisted system profile use exact executable paths.
use super::{control, invalid, targets, Paths, ROUTED, STRICT};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read};

type Table = BTreeMap<String, String>;
#[derive(Clone, Debug)]
struct App<'a> {
    old: u8,
    want: &'a str,
    kind: &'a str,
    paths: Paths,
}
fn mode(v: &str) -> io::Result<u8> {
    match v {
        "0" => Ok(0),
        "1" => Ok(1),
        "2" => Ok(2),
        "3" => Ok(3),
        _ => Err(invalid()),
    }
}
fn key(s: &str) -> io::Result<&str> {
    if !s.ends_with(".desktop")
        || s.contains('/')
        || s.len() > 255
        || s.chars().any(char::is_control)
    {
        return Err(invalid());
    }
    Ok(s)
}
fn label(m: u8) -> io::Result<&'static str> {
    match m {
        1 => control::mode_name(ROUTED),
        3 => control::mode_name(STRICT),
        _ => Err(invalid()),
    }
}
fn path(raw: &str) -> io::Result<String> {
    control::eligible(control::exact(raw)?)?;
    Ok(raw.to_owned())
}
#[derive(Default)]
struct Plan<'a> {
    live: Table,
    owned: BTreeMap<&'a str, (u8, Paths)>,
    apps: BTreeMap<&'a str, App<'a>>,
}
impl<'a> Plan<'a> {
    fn parse(raw: &'a str) -> io::Result<Self> {
        let mut plan = Self::default();
        if raw.contains(['\r', '\0']) {
            return Err(invalid());
        }
        let mut claimed = Paths::new();
        for line in raw.lines() {
            let f: Vec<_> = line.split('\t').collect();
            match f.as_slice() {
                ["L", policy, raw] => {
                    control::mode_id(policy)?;
                    if plan.live.insert(path(raw)?, policy.to_string()).is_some() {
                        return Err(invalid());
                    }
                }
                ["B", id, n, raw] => {
                    let n = mode(n)?;
                    label(n)?;
                    let (saved, set) = plan.owned.entry(key(id)?).or_insert((n, Paths::new()));
                    if *saved != n || !claimed.insert(path(raw)?) || !set.insert(raw.to_string()) {
                        return Err(invalid());
                    }
                }
                ["A", id, previous, request, kind, commands @ ..] => {
                    let old = mode(previous)?;
                    if !matches!(*request, "-" | "M") {
                        mode(request)?;
                    }
                    if !matches!(
                        *kind,
                        "ok" | "strict" | "unsupported" | "blocked" | "vpn" | "steam-policy"
                    ) {
                        return Err(invalid());
                    }
                    let paths = if commands.len() > 64 {
                        Paths::new()
                    } else {
                        let mut iter = commands.iter();
                        let first = iter.next().and_then(|v| targets(v)).unwrap_or_default();
                        // A desktop action that launches another application is
                        // not permission to change that application's route.
                        if !first.is_empty() && iter.all(|v| targets(v).is_some_and(|p| p == first))
                        {
                            first
                        } else {
                            Paths::new()
                        }
                    };
                    if plan
                        .apps
                        .insert(
                            key(id)?,
                            App {
                                old,
                                want: request,
                                kind,
                                paths,
                            },
                        )
                        .is_some()
                    {
                        return Err(invalid());
                    }
                }
                _ => return Err(invalid()),
            }
        }
        Ok(plan)
    }
    fn render(self) -> io::Result<String> {
        let mut seen = BTreeMap::new();
        for a in self.apps.values() {
            for name in &a.paths {
                *seen.entry(name).or_insert(0usize) += 1;
            }
        }
        let mut next = self.live.clone();
        let mut owned = self.owned.clone();
        let mut verify = Paths::new();
        let mut result = String::new();
        for (&id, app) in &self.apps {
            let App {
                old,
                paths,
                kind,
                want,
            } = app;
            let prior = self.owned.get(id);
            let previously = prior.map(|p| &p.1);
            let valid = prior.is_none_or(|(m, group)| {
                group.iter().all(|p| {
                    self.live
                        .get(p)
                        .is_some_and(|v| label(*m).is_ok_and(|s| s == v))
                })
            });
            let foreign: BTreeSet<_> = paths
                .iter()
                .filter(|p| !previously.is_some_and(|s| s.contains(*p)))
                .filter_map(|p| self.live.get(p).map(String::as_str))
                .collect();
            let manual = foreign.first().map(|v| match *v {
                "routed" => 1,
                "strict" => 3,
                "direct" => 2,
                _ => 0,
            });
            let current = prior.filter(|_| valid).map(|p| p.0).unwrap_or(*old);
            let mut shown = if *old == 0 && prior.is_none() {
                manual.unwrap_or(current)
            } else {
                current
            };
            let mut how = if !valid
                || foreign.len() > 1
                || (!foreign.is_empty() && (prior.is_some() || *old != 0))
            {
                "conflict"
            } else if prior.is_some() {
                "file"
            } else if *old != 0 {
                "shortcut"
            } else if !foreign.is_empty() {
                "manual"
            } else {
                "system"
            };
            let shared = paths.iter().any(|p| seen[p] > 1);
            let problem = if !valid || !foreign.is_empty() {
                "manual"
            } else if *kind == "blocked" {
                "modified"
            } else if *kind == "vpn" {
                "vpn"
            } else if *kind == "steam-policy" {
                "steam-policy"
            } else if *kind == "unsupported" || paths.is_empty() {
                "unsupported"
            } else if shared {
                "shared"
            } else if prior.is_some_and(|(_, set)| set.is_disjoint(paths)) {
                "changed"
            } else {
                "ok"
            };
            let mut why = problem;
            let requested = match *want {
                "-" => None,
                "M" if *old == 0 => None,
                "M" => Some(*old),
                v => Some(mode(v)?),
            };
            let mut action = "keep";
            if let Some(new) = requested {
                let automatic = *want == "M";
                if new == 2 {
                    why = "system-dns"
                }
                if new == 3 && *kind != "strict" {
                    why = "unsupported"
                }
                let can_clear = new == 0 && valid && *kind != "blocked" && foreign.is_empty();
                if (why == "ok" || can_clear)
                    && !(automatic && prior.is_some_and(|(m, _)| *m != new))
                {
                    if let Some((_, set)) = owned.remove(id) {
                        for p in set {
                            next.remove(&p);
                        }
                    }
                    if new != 0 {
                        let value = label(new)?;
                        for p in paths {
                            next.insert(p.clone(), value.to_owned());
                            verify.insert(p.clone());
                        }
                        owned.insert(id, (new, paths.clone()));
                    }
                    action = if *old != 0 { "restore" } else { "keep" };
                    shown = new;
                    how = if new != 0 { "file" } else { "system" };
                } else if automatic {
                    // A legacy entry is never changed until it is safe.
                    if prior.is_some() && valid && *old != 0 {
                        why = "manual";
                        how = "conflict";
                    }
                } else if matches!(problem, "manual" | "modified" | "vpn" | "changed") || !valid {
                    return Err(io::Error::other(format!("{id} — изменено вручную или занято другим правилом. Проверьте раздел «По файлу» и ярлык.")));
                } else {
                    if let Some((_, set)) = owned.remove(id) {
                        for p in set {
                            next.remove(&p);
                        }
                    }
                    shown = new;
                    how = if new == 0 { "system" } else { "shortcut" };
                    action = "shortcut";
                }
            }
            if how == "manual" && foreign.contains("via") {
                why = "via";
            }
            result.push_str(&format!("R\t{id}\t{shown}\t{how}\t{action}\t{why}\n"));
        }
        for (id, (n, group)) in owned {
            for p in group {
                result.push_str(&format!("B\t{id}\t{n}\t{p}\n"));
            }
        }
        if next.len() > super::super::MAX_RULES {
            return Err(io::Error::other("Слишком много правил приложений."));
        }
        for p in self.live.keys().chain(next.keys()).collect::<BTreeSet<_>>() {
            let before = self.live.get(p).map_or("-", String::as_str);
            let after = next.get(p).map_or("-", String::as_str);
            if before != after || verify.contains(p) {
                result.push_str(&format!("P\t{before}\t{after}\t{p}\n"))
            }
        }
        Ok(result)
    }
}

pub(in crate::apps) fn client_plan() -> io::Result<()> {
    let mut raw = String::new();
    const LIMIT: u64 = 4 * 1024 * 1024;
    io::stdin().take(LIMIT + 1).read_to_string(&mut raw)?;
    if raw.len() as u64 > LIMIT {
        return Err(invalid());
    }
    print!("{}", Plan::parse(&raw)?.render()?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn plan(input: &str) -> String {
        Plan::parse(input).unwrap().render().unwrap()
    }
    #[test]
    fn migrate_restore_remove() {
        let exe = control::normalized("/usr/bin/true").unwrap();
        let r = plan("A\ta.desktop\t1\tM\tok\t/usr/bin/true %U\n");
        assert!(r.contains("1\tfile\trestore\tok"));
        assert!(r.contains(&format!("P\t-\trouted\t{exe}\n")));
        let state = format!("L\trouted\t{exe}\nB\ta.desktop\t1\t{exe}\n");
        let p = plan(&format!(
            "{state}A\ta.desktop\t0\t-\tok\t/usr/bin/true %U\n"
        ));
        assert!(!p.contains("P\t"));
        let p = plan(&format!(
            "{state}A\ta.desktop\t0\t0\tok\t/usr/bin/true %U\n"
        ));
        assert!(p.contains("P\trouted\t-\t"));
        assert!(!p.contains("B\t"));
    }
    #[test]
    fn preserve_foreign_and_broken() {
        for raw in [
            "L\tvia\t/usr/bin/true\nA\ta.desktop\t1\tM\tok\t/usr/bin/true\n",
            "A\ta.desktop\t1\tM\tblocked\t/usr/bin/true\n",
            "A\ta.desktop\t1\tM\tok\t/usr/bin/true\t/usr/bin/false\n",
            "A\ta.desktop\t1\tM\tok\t/usr/bin/env\n",
            "A\ta.desktop\t1\tM\tok\t/usr/bin/true\nA\tb.desktop\t0\t-\tok\t/usr/bin/true\n",
            "A\ta.desktop\t2\tM\tok\t/usr/bin/true\n",
        ] {
            let p = plan(raw);
            assert!(!p.contains("P\t") && !p.contains("restore"), "{p}");
        }
    }
}
