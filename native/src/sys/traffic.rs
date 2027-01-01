//! Per-user, read-only, socket-activated meter. No timer or nftables counters
//! survive the last viewer. Match by cgroup at INPUT/OUTPUT and attribute TX
//! on the final device at POSTROUTING without changing marks.
use crate::{
    assignments::iface,
    config::UPLINK,
    games::{self, Scopes},
    groups::safe_path,
    invalid,
    json::{quote, Document},
    nft, read,
    support::{self, PollFd},
};
use std::{
    collections::BTreeMap,
    fmt::Write as _,
    fs,
    io::{self, Write},
    os::fd::AsRawFd,
    os::unix::net::UnixStream,
    time::{Duration, Instant},
};

fn interfaces(main: &str) -> Vec<String> {
    let mut list = fs::read_dir("/sys/class/net")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|s| s != "lo" && s != main && iface(s))
        .collect::<Vec<_>>();
    list.sort();
    list.truncate(8);
    list
}
#[repr(C)]
struct Timespec {
    seconds: i64,
    nanos: i64,
}
unsafe extern "C" {
    fn clock_gettime(id: i32, target: *mut Timespec) -> i32;
}
fn now() -> io::Result<u64> {
    let mut t = Timespec {
        seconds: 0,
        nanos: 0,
    };
    // SAFETY: Linux x86_64 CLOCK_MONOTONIC, a writable native timespec.
    if unsafe { clock_gettime(1, &mut t) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(t.seconds as u64 * 1_000_000_000 + t.nanos as u64)
}

#[derive(Default, PartialEq, Eq)]
struct Layout {
    paths: Scopes,
    primary: String,
    devices: Vec<String>,
}
impl Layout {
    fn load(user: u32) -> io::Result<Self> {
        let paths = games::scopes(user);
        let primary = read(UPLINK)?;
        if !primary.is_empty() && !iface(&primary) {
            return Err(invalid());
        }
        let devices = if paths.is_empty() {
            vec![]
        } else {
            interfaces(&primary)
        };
        Ok(Self {
            paths,
            primary,
            devices,
        })
    }
    fn fields(&self) -> Vec<String> {
        let mut fields = ["rx", "tx", "wan", "other"].map(String::from).to_vec();
        fields.extend((0..self.devices.len()).map(|i| format!("dev{i}_")));
        fields
    }
    fn program(&self, user: u32) -> io::Result<String> {
        let prefix = format!("{}/", crate::config::session(user));
        if self.devices.len() > 8
            || !self.devices.iter().all(|n| iface(n))
            || (!self.primary.is_empty() && !iface(&self.primary))
            || self.paths.len() > 128
            || !self
                .paths
                .values()
                .all(|(p, _)| p.strip_prefix(&prefix).is_some_and(safe_path))
        {
            return Err(invalid());
        }
        let table = format!("novpn_meter_{user}");
        let mut text =
            format!("table inet {table}\ndelete table inet {table}\ntable inet {table} {{\n");
        let fields = self.fields();
        let mut order = self
            .paths
            .values()
            .map(|(p, _)| p.as_str())
            .enumerate()
            .collect::<Vec<_>>();
        order.sort_by_key(|(_, p)| std::cmp::Reverse(p.matches('/').count()));
        for &(i, _) in &order {
            for field in &fields {
                writeln!(text, " counter {field}{i} {{ }}").unwrap();
            }
            writeln!(text," set seen{i} {{ typeof ct id; flags dynamic,timeout; size 4096; timeout 4s; }}\n chain ports{i} {{").unwrap();
            if !self.primary.is_empty() {
                writeln!(
                    text,
                    "  oifname \"{}\" counter name \"wan{i}\" return",
                    self.primary
                )
                .unwrap();
            }
            for (slot, dev) in self.devices.iter().enumerate() {
                writeln!(
                    text,
                    "  oifname \"{dev}\" counter name \"dev{slot}_{i}\" return"
                )
                .unwrap();
            }
            writeln!(text, "  counter name \"other{i}\"\n }}").unwrap();
        }
        for (dir, hook, dev) in [
            ("rx", "input", "iifname"),
            ("tx", "output", "oifname"),
            ("ports", "postrouting", "oifname"),
        ] {
            writeln!(text," chain {dir} {{\n  type filter hook {hook} priority filter + 20; policy accept;\n  {dev} \"lo\" return").unwrap();
            for &(i, path) in &order {
                if dir == "ports" {
                    writeln!(text, "  ct id @seen{i} goto ports{i}").unwrap();
                    continue;
                }
                let check = format!(
                    "socket cgroupv2 level {} \"{path}\"",
                    path.split('/').count()
                );
                if dir == "tx" {
                    writeln!(
                        text,
                        "  {check} ct id != 0 update @seen{i} {{ ct id timeout 4s }}"
                    )
                    .unwrap();
                }
                writeln!(text, "  {check} counter name \"{dir}{i}\" return").unwrap();
            }
            text.push_str(" }\n");
        }
        text.push_str("}\n");
        Ok(text)
    }
    fn counters(&self, text: &str) -> io::Result<String> {
        let doc = Document::parse(text)?;
        let mut values = BTreeMap::new();
        for row in doc.root().get("nftables").array() {
            let c = row.get("counter");
            if let (Some(name), Some(bytes)) = (c.get("name").text(), c.get("bytes").number()) {
                if values.insert(name, bytes).is_some() {
                    return Err(invalid());
                }
            }
        }
        let fields = self.fields();
        let mut msg = String::new();
        for (i, key) in self.paths.keys().enumerate() {
            if i > 0 {
                msg.push(',')
            }
            write!(msg, "{}:{{", quote(key)).unwrap();
            for (j, field) in fields.iter().enumerate() {
                if j > 0 {
                    msg.push(',')
                }
                let v = values
                    .get(format!("{field}{i}").as_str())
                    .ok_or_else(|| io::Error::other("Неполный набор счётчиков."))?;
                write!(msg, "\"{field}\":{v}").unwrap();
            }
            msg.push('}');
        }
        Ok(msg)
    }
}
struct Meter {
    user: u32,
    table: String,
    layout: Option<Layout>,
    generation: u64,
    client: nft::Client,
}
impl Meter {
    fn close(&mut self) {
        // An idle viewer or a concurrent cleanup may leave no table to remove.
        let _ = self
            .client
            .send(&format!("destroy table inet {}\n", self.table));
        self.layout = None;
    }
    fn sample(&mut self) -> io::Result<String> {
        let layout = Layout::load(self.user)?;
        if self.layout.as_ref() != Some(&layout) {
            if layout.paths.is_empty() {
                if self.layout.as_ref().is_some_and(|s| !s.paths.is_empty()) {
                    self.close()
                }
            } else {
                self.client.send(&layout.program(self.user)?)?;
            }
            self.generation = now()?;
            self.layout = Some(layout);
        }
        let layout = self.layout.as_ref().unwrap();
        let values = if layout.paths.is_empty() {
            String::new()
        } else {
            layout.counters(&self.client.json(&[
                "list",
                "counters",
                "table",
                "inet",
                &self.table,
            ])?)?
        };
        let devices = layout
            .devices
            .iter()
            .map(|d| quote(d))
            .collect::<Vec<_>>()
            .join(",");
        let time = now()? as f64 / 1e9;
        Ok(format!("{{\"generation\":\"{}\",\"time\":{time},\"iface\":{},\"devices\":[{devices}],\"values\":{{{values}}}}}\n",self.generation,quote(&layout.primary)))
    }
}
impl Drop for Meter {
    fn drop(&mut self) {
        self.close();
        self.client.release();
    }
}

pub fn serve(user: u32) -> io::Result<()> {
    let listener = support::listener()?;
    let mut clients: Vec<UnixStream> = vec![];
    let mut meter = Meter {
        user,
        table: format!("novpn_meter_{user}"),
        layout: None,
        generation: 0,
        client: nft::Client::default(),
    };
    meter.close();
    let mut tick = Instant::now();
    // Several short site checks can exhaust systemd's service start limit.
    // Tear down the counters as soon as the last client leaves. Only the
    // listener may wait for a new client during the first 2.1 s of this
    // process, with no samples, polling interval or persistent worker.
    let earliest_exit = tick + Duration::from_millis(2100);
    loop {
        let mut fds = std::iter::once(listener.as_raw_fd())
            .chain(clients.iter().map(AsRawFd::as_raw_fd))
            .map(|fd| PollFd {
                fd,
                events: 1,
                revents: 0,
            })
            .collect::<Vec<_>>();
        let deadline = if clients.is_empty() {
            earliest_exit
        } else {
            tick
        };
        match support::wait(&mut fds, deadline.saturating_duration_since(Instant::now())) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            other => other?,
        };
        // Any input, EOF or error closes a viewer. The protocol is push only.
        let mut events = fds.iter().skip(1);
        clients.retain(|_| events.next().unwrap().revents == 0);
        if clients.is_empty() && meter.layout.is_some() {
            meter.close();
        }
        if fds[0].revents & 1 != 0 {
            match listener.accept() {
                Ok((s, _)) if clients.len() < 4 && support::peer(&s, user).is_ok() => {
                    if clients.is_empty() {
                        tick = Instant::now();
                    }
                    s.set_nonblocking(true)?;
                    clients.push(s);
                }
                Err(e) if e.kind() != io::ErrorKind::WouldBlock => return Err(e),
                _ => (),
            }
        }
        if clients.is_empty() {
            if Instant::now() >= earliest_exit || fds[0].revents & !1 != 0 {
                return Ok(());
            }
            continue;
        }
        if Instant::now() < tick {
            continue;
        }
        tick = Instant::now() + Duration::from_secs(1);
        let msg = meter.sample().unwrap_or_else(|e| {
            eprintln!("NoVPN: счётчики временно недоступны ({e})");
            meter.close();
            "{\"error\":true}\n".to_owned()
        });
        clients.retain_mut(|s| s.write_all(msg.as_bytes()).is_ok());
        if clients.is_empty() {
            meter.close();
            if Instant::now() >= earliest_exit {
                return Ok(());
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn sample() -> Layout {
        let mut l = Layout {
            primary: "labWan".into(),
            devices: vec!["tun0".into()],
            ..Layout::default()
        };
        l.paths.insert(
            "novpn-1.scope".into(),
            (
                format!("{}/novpn.slice/novpn-1.scope", crate::config::session(42)),
                100,
            ),
        );
        l
    }
    #[test]
    fn safe_and_specific_first() {
        let mut l = sample();
        let sub = format!("{}/sub.scope", l.paths.values().next().unwrap().0);
        l.paths.insert("sub".into(), (sub, 300));
        let p = l.program(42).unwrap();
        assert!(p.find("level 6").unwrap() < p.find("level 5").unwrap());
        assert!(
            p.contains("ct id @seen1 goto ports1")
                && p.contains("oifname \"tun0\"")
                && !p.contains("mark")
        );
        assert!(l.program(41).is_err());
        for v in ["../other", "a/b/..", "a\";", ""] {
            l.paths.get_mut("sub").unwrap().0 = format!("{}/{v}", crate::config::session(42));
            assert!(l.program(42).is_err());
        }
        let mut l = sample();
        l.devices.push("a\"".into());
        assert!(l.program(42).is_err());
    }
    #[test]
    fn reject_partial_and_duplicate_snapshots() {
        let l = sample();
        let fields = l
            .fields()
            .iter()
            .enumerate()
            .map(|(i, f)| format!(r#"{{"counter":{{"name":"{f}0","bytes":{i}}}}}"#))
            .collect::<Vec<_>>();
        let msg = |f: &[String]| format!("{{\"nftables\":[{}]}}", f.join(","));
        assert_eq!(
            l.counters(&msg(&fields)).unwrap(),
            r#""novpn-1.scope":{"rx":0,"tx":1,"wan":2,"other":3,"dev0_":4}"#
        );
        assert!(l.counters(&msg(&fields[1..])).is_err());
        assert!(l
            .counters(&msg(&[fields.clone(), fields].concat()))
            .is_err());
    }
}
