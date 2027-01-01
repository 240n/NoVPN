//! Two fixed probes, never browser traffic. The resolver returns its view of
//! the sender over the *same* authenticated TLS stream, once per route.
//! Only a comparison leaves the process. Do not log addresses or DNS data.
use crate::{
    assignments, dns, dot,
    dot::SERVERS,
    launch_command,
    measure::{self, Meter, Network},
    report::{Failure, Mode},
};
use serde_json::{json, Value};
use simple_dns::{rdata::RData, Name, Packet, Question, CLASS, QCLASS, QTYPE, RCODE, TYPE};
use socket2::{SockRef, Socket};
use std::{
    fs,
    io::{self, Read, Write},
    net::Ipv4Addr,
    os::{
        fd::{AsFd, OwnedFd},
        unix::net::UnixStream,
    },
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const REFLECT: &str = "whoami.cloudflare";
const HELLO: &[u8; 6] = b"NVSP1\n";
const MAX_WIRE: u64 = 2048;
const TIME: Duration = Duration::from_secs(14);

fn host(mode: Mode) -> &'static str {
    if mode == Mode::Direct {
        "vk.ru"
    } else {
        "example.com"
    }
}
fn witness(id: u16) -> Result<Vec<u8>, Failure> {
    let mut q = Packet::new_query(id);
    q.set_flags(simple_dns::PacketFlag::RECURSION_DESIRED);
    q.questions.push(Question::new(
        Name::new(REFLECT).map_err(|_| Failure::Dns)?,
        QTYPE::TYPE(TYPE::TXT),
        QCLASS::CLASS(CLASS::CH),
        false,
    ));
    q.build_bytes_vec().map_err(|_| Failure::Dns)
}
// dot::exchange has already verified the full question, ID and response flags.
fn peer(bytes: &[u8]) -> Option<Ipv4Addr> {
    let p = Packet::parse(bytes).ok()?;
    let [a] = p.answers.as_slice() else {
        return None;
    };
    if p.rcode() != RCODE::NoError
        || a.class != CLASS::CH
        || !a.name.to_string().eq_ignore_ascii_case(REFLECT)
    {
        return None;
    }
    let RData::TXT(txt) = &a.rdata else {
        return None;
    };
    String::try_from(txt.clone())
        .ok()?
        .parse()
        .ok()
        .filter(|v| measure::public(*v))
}

pub(crate) fn reflected(
    tls: &mut dot::Secure,
    id: u16,
    deadline: Instant,
) -> Result<Option<Ipv4Addr>, dot::ExchangeError> {
    let question = witness(id).map_err(|_| dot::ExchangeError::InvalidPacket)?;
    let answer = dot::exchange(tls, &question, deadline)?;
    Ok(peer(&answer))
}

fn snapshot() -> Option<(String, u32)> {
    let device = measure::device(SERVERS[0], 0)?;
    if !measure::tunnel(&device) {
        return None;
    }
    let id = fs::read_to_string(Path::new("/sys/class/net").join(&device).join("ifindex")).ok()?;
    Some((device, id.trim().parse().ok()?))
}
fn bound(net: &Network, dev: &str, s: &Socket, server: Ipv4Addr) -> bool {
    s.mark().ok() == Some(net.mark)
        && s.device().ok().flatten().as_deref() == Some(dev.as_bytes())
        && net.interface(s).as_deref() == Some(dev)
        && measure::device(server, net.mark).as_deref() == Some(dev)
}
fn probe(mode: Mode) -> Result<Value, Failure> {
    let baseline = snapshot().ok_or(Failure::Tunnel)?;
    let net = Network::verified(mode)?;
    let start = Instant::now();
    for (slot, server) in SERVERS.into_iter().enumerate() {
        // A retry is only meaningful on the same route.
        // Never retry on a new tunnel, after a scope failure or because
        // a valid DNS response contained no address for this test name.
        if slot > 0 && snapshot().as_ref() != Some(&baseline) {
            return Err(Failure::Route);
        }
        let deadline = start + Duration::from_secs(10);
        let now = Instant::now();
        if now >= deadline {
            return Err(Failure::Deadline);
        }
        let until = now + (deadline - now) / (SERVERS.len() - slot) as u32;
        let answer = attempt(&net, mode, &baseline, start, server, until);
        if slot + 1 < SERVERS.len()
            && matches!(
                answer,
                Err(Failure::Timeout
                    | Failure::DnsTimeout
                    | Failure::Tcp
                    | Failure::TlsTimeout
                    | Failure::Tls
                    | Failure::Dns)
            )
        {
            continue;
        }
        return answer;
    }
    Err(Failure::Deadline)
}
fn attempt(
    net: &Network,
    mode: Mode,
    baseline: &(String, u32),
    start: Instant,
    server: Ipv4Addr,
    deadline: Instant,
) -> Result<Value, Failure> {
    let s = net.socket(false)?;
    let dev = net.check(&s, server)?;
    if mode == Mode::Direct {
        if dev == baseline.0
            || dev != net.wan
            || !Path::new("/sys/class/net")
                .join(&dev)
                .join("device")
                .exists()
        {
            return Err(Failure::Route);
        }
        s.bind_device(Some(dev.as_bytes()))
            .map_err(|_| Failure::Binding)?;
    } else if mode != Mode::Vpn || dev != baseline.0 {
        return Err(Failure::Tunnel);
    }
    let mut meter = Meter::open(net);
    let mut tls = dot::connect(s, server, deadline).map_err(Failure::transport)?;
    if !bound(net, &dev, &SockRef::from(&tls.sock.stream), server) {
        return Err(Failure::Binding);
    }
    let mut bytes = [0u8; 2];
    fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .map_err(|_| Failure::Dns)?;
    let id = u16::from_be_bytes(bytes);
    let name = host(mode);
    let query = dns::query(name, id)?;
    let body = dot::exchange(&mut tls, &query, deadline).map_err(dot::ExchangeError::diagnostic)?;
    dns::parse(name, id, &body)?;
    let ms = start.elapsed().as_millis();
    let result = reflected(&mut tls, id.wrapping_add(1), deadline)
        .ok()
        .flatten();
    if !bound(net, &dev, &SockRef::from(&tls.sock.stream), server)
        || snapshot().as_ref() != Some(baseline)
    {
        return Err(Failure::Route);
    }
    let version = match tls.conn.protocol_version() {
        Some(rustls::ProtocolVersion::TLSv1_3) => "TLS 1.3",
        Some(rustls::ProtocolVersion::TLSv1_2) => "TLS 1.2",
        _ => return Err(Failure::Tls),
    };
    drop(tls);
    let measured = meter.as_mut().and_then(|m| m.finish());
    if measured
        .as_ref()
        .is_some_and(|o| o.len() != 1 || o[0] != dev)
    {
        return Err(Failure::Route);
    }
    Ok(
        json!({"ok":true,"device":dev,"tls":version,"ms":ms,"egress":result.map(u32::from),
       "resolver":SERVERS.iter().position(|&s|s==server),"meter":measured.is_some(),"tunnel":baseline.0,"index":baseline.1}),
    )
}

// stdin is a private socketpair, not a terminal, file, log or shell pipe.
pub fn child(mode: Mode) -> io::Result<()> {
    let mut channel = UnixStream::from(io::stdin().as_fd().try_clone_to_owned()?);
    channel.peer_addr()?;
    channel.set_read_timeout(Some(Duration::from_secs(2)))?;
    let mut hello = [0u8; 6];
    channel.read_exact(&mut hello)?;
    if &hello != HELLO {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let v = probe(mode).unwrap_or_else(|e| json!({"ok":false,"error":e.description()}));
    channel.write_all(v.to_string().as_bytes())
}
fn launch(mode: Mode) -> io::Result<Value> {
    let (mut bridge, other) = UnixStream::pair()?;
    let args = [
        if mode == Mode::Direct {
            "direct"
        } else {
            "vpn"
        }
        .to_owned(),
        "--dns-leg".to_owned(),
    ];
    let mut cmd = launch_command(mode, &args)?;
    bridge.set_read_timeout(Some(TIME))?;
    bridge.write_all(HELLO)?;
    cmd.stdin(Stdio::from(OwnedFd::from(other)))
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut proc = cmd.spawn()?;
    drop(cmd);
    let deadline = Instant::now() + TIME;
    let mut data = vec![];
    let result = bridge.take(MAX_WIRE + 1).read_to_end(&mut data);
    loop {
        if let Some(exit) = proc.try_wait()? {
            if !exit.success() || data.len() > MAX_WIRE as usize {
                return Err(io::ErrorKind::InvalidData.into());
            }
            break;
        }
        if result.is_err() || Instant::now() >= deadline {
            let _ = proc.kill();
            let _ = proc.wait();
            return Err(io::ErrorKind::TimedOut.into());
        }
        thread::sleep(Duration::from_millis(8));
    }
    result?;
    serde_json::from_slice(&data).map_err(io::Error::other)
}

fn row(mode: Mode, wire: &Value, start: &(String, u32)) -> Value {
    let device = wire["device"].as_str().filter(|s| assignments::iface(s));
    let ok = wire["ok"] == true
        && wire["tunnel"] == start.0
        && wire["index"] == start.1
        && device.is_some_and(|s| (mode == Mode::Vpn) == (s == start.0))
        && matches!(wire["tls"].as_str(), Some("TLS 1.2" | "TLS 1.3"))
        && wire["resolver"]
            .as_u64()
            .is_some_and(|id| id < SERVERS.len() as u64)
        && wire["ms"].is_u64();
    let detail = if ok {
        format!(
            "{} · {} мс{}",
            wire["tls"].as_str().unwrap_or_default(),
            wire["ms"],
            match wire["resolver"].as_u64() {
                Some(1) => " · резерв",
                Some(2 | 3) => " · резерв с фильтром",
                _ => "",
            }
        )
    } else {
        wire["error"]
            .as_str()
            .unwrap_or("Маршрут не подтверждён")
            .to_owned()
    };
    json!({"title":host(mode),"status":if ok{"ok"}else{"error"},"result":detail,
       "device":if ok{device.unwrap_or_default()}else{""},"ms":wire["ms"].as_u64(),
       "path":mode.label(),"meter":ok&&wire["meter"]==true})
}

fn summarize(
    start: Option<&(String, u32)>,
    end: Option<&(String, u32)>,
    direct: &Value,
    vpn: &Value,
    ms: u128,
) -> Value {
    let mut rows = Vec::new();
    if let Some(info) = start {
        rows.push(row(Mode::Direct, direct, info));
        rows.push(row(Mode::Vpn, vpn, info));
    }
    let sender = |v: &Value| {
        v["egress"]
            .as_u64()
            .and_then(|a| u32::try_from(a).ok())
            .map(Ipv4Addr::from)
            .filter(|ip| measure::public(*ip))
    };
    let (state, title, reason) = if start.is_none() {
        (
            "no-tunnel",
            "Нужен активный VPN",
            "Туннель для DNS не найден. Запросы не отправлялись.",
        )
    } else if start != end {
        (
            "changed",
            "Во время проверки сеть изменилась",
            "Результат сброшен. Повторите проверку после подключения.",
        )
    } else if rows.iter().any(|r| r["status"] != "ok") {
        (
            "incomplete",
            "Проверка DNS не завершена",
            "Не удалось подтвердить оба маршрута. Переход на открытый DNS запрещён.",
        )
    } else if direct["resolver"] != vpn["resolver"] {
        (
            "unknown",
            "Оба DNS-ответа получены по TLS",
            "На маршрутах ответили разные серверы Cloudflare. Адреса выходов не сравнивались.",
        )
    } else if let (Some(a), Some(b)) = (sender(direct), sender(vpn)) {
        if a == b {
            (
                "same",
                "DNS-сервер видит один адрес",
                "Оба запроса зашифрованы. Разные выходы в интернет не подтверждены.",
            )
        } else {
            (
                "different",
                "Тестовые запросы вышли с разных адресов",
                "Оба запроса прошли по TLS. Cloudflare увидел разные адреса отправителя.",
            )
        }
    } else {
        (
            "unknown",
            "Адреса выходов не удалось сравнить",
            "Оба DNS-ответа получены по TLS. Внешние маршруты требуют проверки.",
        )
    };
    if state == "changed" {
        rows.clear()
    }
    let outputs: Vec<_> = rows
        .iter()
        .filter_map(|r| r["device"].as_str().filter(|s| !s.is_empty()))
        .collect();
    json!({"schema":1,"profile":"dns-split","mode":"Автоматически","kind":"controlled","comparison":state,
        "title":title,"reason":reason,"severity":match state{"different"=>"ok","incomplete"=>"error",_=>"warning"},
        "action":match state {
            "no-tunnel"=>"Подключите VPN в режиме туннеля и повторите проверку.",
            "changed"=>"Дождитесь стабильного подключения.",
            _=>"Проверка охватывает только запросы NoVPN. DNS браузера и правила VPN могут отличаться."
        },
        "elapsedMs":ms,"rows":rows,"attempts":[],"outputs":outputs})
}

// Read longest explicit systemd-resolved search/route domains without
// performing an unprotected lookup. Equal suffixes on two links are not
// evidence of a unique route. Only return the roles, never private domains.
fn status_table(which: &str) -> Option<Value> {
    let mut child = Command::new("/usr/bin/resolvectl")
        .args(["-j", which])
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .ok()?;
    let end = Instant::now() + Duration::from_millis(650);
    loop {
        match child.try_wait() {
            Ok(Some(s)) if s.success() => break,
            Ok(None) if Instant::now() < end => thread::sleep(Duration::from_millis(6)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
    let mut bytes = Vec::new();
    child
        .stdout
        .take()?
        .take(65537)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() > 65536 {
        return None;
    }
    serde_json::from_slice(&bytes).ok()
}
fn owner(rules: &Value, dns: &Value, host: &str) -> Option<String> {
    let mut best = None;
    let mut winner = None;
    for link in rules.as_array()? {
        if link["searchDomains"].is_null() {
            continue;
        }
        for entry in link["searchDomains"].as_array()? {
            let tag = entry["name"].as_str()?;
            if tag.is_empty() {
                return None;
            }
            let suffix = tag.trim_end_matches('.').to_ascii_lowercase();
            if tag != "."
                && host != suffix
                && !host.strip_suffix(&suffix).is_some_and(|s| s.ends_with('.'))
            {
                continue;
            }
            let score = suffix.len();
            if best.is_some_and(|x| score < x) {
                continue;
            }
            let device = link["ifname"]
                .as_str()
                .filter(|s| assignments::iface(s))
                .filter(|_| {
                    link["ifindex"].as_u64().is_some_and(|i| i > 0)
                        && dns.as_array().is_some_and(|list| {
                            list.iter().any(|d| {
                                d["ifindex"] == link["ifindex"]
                                    && d["ifname"] == link["ifname"]
                                    && d["servers"].as_array().is_some_and(|a| !a.is_empty())
                            })
                        })
                })
                .map(str::to_owned);
            if best != Some(score) {
                best = Some(score);
                winner = device
            } else if winner != device {
                winner = None
            }
        }
    }
    winner
}
fn system_view() -> Option<(String, String)> {
    let text = fs::read_to_string("/etc/resolv.conf").ok()?;
    let servers = text
        .lines()
        .filter_map(|s| {
            let mut words = s.split_ascii_whitespace();
            if words.next() == Some("nameserver") {
                words.next()
            } else {
                None
            }
        })
        .collect::<Vec<_>>();
    if servers != ["127.0.0.53"] {
        return None;
    }
    let rules = status_table("domain")?;
    let dns = status_table("dns")?;
    Some((
        owner(&rules, &dns, host(Mode::Direct))?,
        owner(&rules, &dns, host(Mode::Vpn))?,
    ))
}

fn system_hint(
    system: Option<&(String, String)>,
    tunnel: Option<&(String, u32)>,
    wan: &str,
) -> (&'static str, &'static str) {
    match (system,tunnel){
        (Some((a,b)),Some((t,_))) if a==t && b==t=>("tunnel","Система передаёт оба имени в VPN. По этим правилам нельзя определить дальнейший путь DNS."),
        (Some((a,b)),Some((t,_))) if a==wan && b==t=>("split","В системных правилах для ВК выбран прямой адаптер, для example.com — VPN. Это не подтверждает шифрование."),
        (Some((a,b)),Some(_)) if a==wan && b==wan=>("wan","По правилам системы оба имени обслуживает прямой адаптер. Проверьте DNS в настройках VPN."),
        (Some(_),Some(_))=>("other","В системе используются другие правила DNS. Проверьте назначение интерфейсов."),
        _=>("unknown","Системный маршрут DNS для этих имён определить не удалось.")
    }
}

// Distinguish the control's always-on TLS from the service actually
// configured on this machine. A normal DNS listener is not proof of DoT.
fn coverage(config: &str, live: &str, wan: &str) -> Option<&'static str> {
    if !assignments::iface(wan) || wan == "lo" {
        return None;
    }
    let fields = assignments::parse(config).ok()?;
    let policy = crate::dns_policy::DnsPolicy::parse(&fields).ok()?;
    if policy.secure() {
        let mark = fields.get("MARK").map(String::as_str).unwrap_or("0x2024");
        if !policy.runtime_matches(live, wan, mark) {
            return None;
        }
        if policy.happ {
            let names = dot::happ::Names::read(&fields, live).ok()?;
            return Some(
                match (
                    names.direct(host(Mode::Direct)),
                    names.direct(host(Mode::Vpn)),
                ) {
                    (true, false) => "happ",
                    (false, false) => "happ-both-vpn",
                    (true, true) => "happ-both-direct",
                    (false, true) => "happ-reverse",
                },
            );
        }
        return Some(if policy.adapter { "adapter" } else { "apps" });
    }
    if live.starts_with("# novpn-dot-") {
        return None;
    }
    let ordinary = live
        .lines()
        .filter_map(|s| s.strip_prefix("server="))
        .any(|server| {
            server.split_once('@').is_some_and(|(address, dev)| {
                dev == wan && address.parse::<Ipv4Addr>().is_ok_and(measure::public)
            })
        });
    ordinary.then_some("plain")
}
fn current_coverage() -> Option<&'static str> {
    coverage(
        &fs::read_to_string("/etc/novpn.conf").ok()?,
        &fs::read_to_string("/run/novpn/dns.conf").ok()?,
        fs::read_to_string("/run/novpn/iface").ok()?.trim(),
    )
}
fn coverage_hint(key: &str) -> &'static str {
    match key{
        "plain"=>"В NoVPN настроен обычный DNS. Прямые приложения могут отправлять запросы открытым текстом на порт 53.",
        "apps"=>"Шифрование настроено только для прямых групп NoVPN. Другие приложения могут использовать открытый DNS.",
        "happ"=>"При активном туннеле NoVPN направляет DNS для vk.ru напрямую, а для example.com через VPN. Оба пути используют TLS.",
        "happ-both-vpn"=>"Включено разделение DNS. По текущим правилам оба имени используют VPN. Для прямого DNS ВК добавьте vk.ru в список.",
        "happ-both-direct"=>"Включено разделение DNS. Оба имени входят в прямые правила DNS.",
        "happ-reverse"=>"При активном туннеле NoVPN направляет DNS для vk.ru через VPN, а для example.com напрямую.",
        "adapter"=>"В NoVPN настроено шифрование обычных DNS-запросов на прямом адаптере. Это не проверка всех пакетов.",
        _=>"Не удалось подтвердить, как настроена защита DNS на прямом адаптере."
    }
}

pub fn diagnose() -> Value {
    let at = Instant::now();
    let start = snapshot();
    let policy = start.as_ref().and_then(|_| system_view());
    let configured = current_coverage();
    let run = |mode| {
        launch(mode)
            .unwrap_or_else(|_| json!({"ok":false,"error":"Не удалось проверить группу NoVPN"}))
    };
    let (a, b) = if start.is_some() {
        let t = thread::spawn(move || run(Mode::Direct));
        let b = run(Mode::Vpn);
        (t.join().unwrap_or_default(), b)
    } else {
        (Value::Null, Value::Null)
    };
    let after = start.as_ref().and_then(|_| system_view());
    let stable = policy == after && configured == current_coverage();
    let end = snapshot();
    let mut out = summarize(
        start.as_ref(),
        if stable { end.as_ref() } else { None },
        &a,
        &b,
        at.elapsed().as_millis(),
    );
    if start == end && stable && start.is_some() {
        let (key, description) = system_hint(
            policy.as_ref(),
            start.as_ref(),
            a["device"].as_str().unwrap_or_default(),
        );
        out["systemPolicy"] = key.into();
        out["systemHint"] = if configured.is_some_and(|s| s.starts_with("happ")) {
            "Контрольные запросы проверяют два пути отдельно. Путь обычного DNS после системного выбора определяют правила NoVPN.".into()
        } else {
            description.into()
        };
    }
    if start == end && stable {
        let key = configured.unwrap_or("unknown");
        out["adapterPolicy"] = if key.starts_with("happ") {
            "happ".into()
        } else {
            key.into()
        };
        out["adapterHint"] = coverage_hint(key).into();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn encrypted_probe_is_not_persistent_dns_protection() {
        let plain = "server=1.1.1.1@eth0\nserver=1.0.0.1@eth0\n";
        let live = "# novpn-dot-v1 eth0 0x2024\n";
        let cfg = "NOVPN_MARK=0x2024\n";
        let all = "NOVPN_ADAPTER_DNS_TLS=1\n";
        let marked = "NOVPN_DNS_TLS=1\n";
        assert_eq!(coverage(cfg, plain, "eth0"), Some("plain"));
        assert_eq!(coverage(cfg, plain, "eth1"), None);
        assert_eq!(coverage(cfg, live, "eth0"), None);
        assert_eq!(coverage(all, plain, "eth0"), None);
        assert_eq!(coverage(marked, live, "eth0"), Some("apps"));
        assert_eq!(coverage(all, live, "eth0"), None);
        assert_eq!(
            coverage(all, &format!("{live}# novpn-adapter-dot-v1\n"), "eth0"),
            Some("adapter")
        );
    }
    #[test]
    fn coverage_checks_the_selected_dns_names_and_live_snapshot() {
        let config = "NOVPN_ADAPTER_DNS_TLS=1\nNOVPN_HAPP_DNS=1\nNOVPN_HAPP_DIRECT_DNS=\"ru\"\n";
        let live="# novpn-dot-v1 eth0 0x2024\n# novpn-adapter-dot-v1\n# novpn-happ-dot-v1\n# direct ru\n";
        assert_eq!(coverage(config, live, "eth0"), Some("happ"));
        assert_eq!(
            coverage(config, &live.replace("direct ru", "direct com"), "eth0"),
            None
        );
        assert_eq!(
            coverage(config, &format!("{live}# via vk.ru\n"), "eth0"),
            Some("happ-both-vpn")
        );
        assert_eq!(
            coverage(
                &config.replace("\"ru\"", "\"com\""),
                &live.replace("direct ru", "direct com"),
                "eth0"
            ),
            Some("happ-reverse")
        );
    }
    fn leg(dev: &str, who: u32) -> Value {
        json!({"ok":true,"device":dev,"tls":"TLS 1.3","ms":100,"egress":who,"meter":true,"resolver":0,
         "tunnel":"tun0","index":12})
    }
    fn check(d: &Value, v: &Value) -> Value {
        let ctx = ("tun0".into(), 12);
        summarize(Some(&ctx), Some(&ctx), d, v, 40)
    }

    #[test]
    fn encrypted_paths_are_only_distinct_with_two_different_peers() {
        let a = leg("eth0", 0x01010101);
        let b = leg("tun0", 0x08080808);
        let out = check(&a, &b);
        assert_eq!(out["comparison"], "different");
        assert_eq!(out["severity"], "ok");
        for forbidden in ["egress", "1.1.1.1", "8.8.8.8", "16843009", "134744072"] {
            assert!(!out.to_string().contains(forbidden));
        }
        let same = check(&a, &leg("tun0", 0x01010101));
        assert_eq!(same["comparison"], "same");
        assert_ne!(same["severity"], "ok");
        let mut no = b.clone();
        no["egress"] = Value::Null;
        assert_eq!(check(&a, &no)["comparison"], "unknown");
        assert_eq!(check(&a, &leg("tun0", 0x7f000001))["comparison"], "unknown");
    }
    #[test]
    fn backup_must_be_the_same_for_comparison() {
        let mut a = leg("eth0", 0x01010101);
        let mut b = leg("tun0", 0x08080808);
        a["resolver"] = 1.into();
        let mixed = check(&a, &b);
        assert_eq!(mixed["comparison"], "unknown");
        assert!(mixed["rows"][0]["result"]
            .as_str()
            .unwrap()
            .ends_with("резерв"));
        b["resolver"] = 1.into();
        assert_eq!(check(&a, &b)["comparison"], "different");
        a["resolver"] = 2.into();
        assert_eq!(check(&a, &b)["comparison"], "unknown");
        b["resolver"] = 3.into();
        assert_eq!(check(&a, &b)["comparison"], "unknown");
        a["resolver"] = 3.into();
        let security = check(&a, &b);
        assert_eq!(security["comparison"], "different");
        assert!(security["rows"][0]["result"]
            .as_str()
            .unwrap()
            .ends_with("резерв с фильтром"));
        b["resolver"] = 4.into();
        assert_eq!(check(&a, &b)["comparison"], "incomplete");
        b["resolver"] = Value::Null;
        assert_eq!(check(&a, &b)["comparison"], "incomplete");
    }
    #[test]
    fn route_change_scope_error_and_unverified_tls_are_inconclusive() {
        let a = leg("eth0", 0x01010101);
        let b = leg("tun0", 0x08080808);
        for wrong in [Value::Null, json!(""), json!("unknown"), json!("TLS 1.1")] {
            let mut invalid = a.clone();
            invalid["tls"] = wrong;
            assert_eq!(check(&invalid, &b)["comparison"], "incomplete")
        }
        assert_eq!(check(&a, &a)["comparison"], "incomplete");
        assert_eq!(check(&b, &b)["comparison"], "incomplete");
        let x = ("tun0".into(), 12);
        let y = ("tun0".into(), 13);
        let offline = summarize(None, None, &a, &b, 10);
        assert_eq!(offline["comparison"], "no-tunnel");
        assert_eq!(offline["rows"], json!([]));
        assert_eq!(offline["outputs"], json!([]));
        assert_ne!(offline["action"], check(&a, &b)["action"]);
        for end in [None, Some(&y)] {
            let out = summarize(Some(&x), end, &a, &b, 10);
            assert_eq!(out["rows"], json!([]));
            assert_eq!(out["comparison"], "changed");
        }
        assert_eq!(check(&Value::Null, &b)["comparison"], "incomplete");
    }

    #[test]
    fn only_a_unique_longest_suffix_with_dns_servers_counts() {
        let dns = json!([{"ifname":"tun0","ifindex":8,"servers":[{}]},{"ifname":"eth0","ifindex":1,"servers":[{}]}]);
        let mut rules = json!([{"searchDomains":null},{"ifname":"tun0","ifindex":8,"searchDomains":[{"name":"."}]},
            {"ifname":"eth0","ifindex":1,"searchDomains":[{"name":"VK.RU."}]}]);
        assert_eq!(owner(&rules, &dns, "a.vk.ru").as_deref(), Some("eth0"));
        for host in ["example.com", "notvk.ru", "vk.ru.example.com"] {
            assert_eq!(owner(&rules, &dns, host).as_deref(), Some("tun0"));
        }
        assert_eq!(owner(&rules, &json!([]), "vk.ru"), None);
        rules[1]["searchDomains"] = json!([{"name":"vk.ru"}]);
        assert_eq!(owner(&rules, &dns, "vk.ru"), None);
        assert_eq!(owner(&rules, &dns, "example.com"), None);
    }
    #[test]
    fn reported_os_policy_is_independent_of_active_probe() {
        let t = (String::from("happ-xray"), 10);
        let host = (t.0.clone(), t.0.clone());
        let split = ("eth0".into(), t.0.clone());
        assert_eq!(system_hint(Some(&host), Some(&t), "eth0").0, "tunnel");
        assert_eq!(system_hint(Some(&split), Some(&t), "eth0").0, "split");
        assert_eq!(system_hint(None, Some(&t), "eth0").0, "unknown");
    }
    #[test]
    fn requires_one_chaos_txt_record_for_the_exact_name() {
        let q = witness(89).unwrap();
        assert_eq!(peer(&q), None);
        let mut a = q.clone();
        a[2] = 0x81;
        a[3] = 0x80;
        a[7] = 1;
        a.extend_from_slice(&[0xc0, 0x0c, 0, 16, 0, 3, 0, 0, 0, 1, 0, 8, 7]);
        a.extend_from_slice(b"8.8.8.8");
        assert_eq!(peer(&a), Some(Ipv4Addr::new(8, 8, 8, 8)));
        for i in [3, q.len() + 5, 13] {
            let mut wrong = a.clone();
            wrong[i] = 1;
            assert_eq!(peer(&wrong), None)
        }
    }
}
