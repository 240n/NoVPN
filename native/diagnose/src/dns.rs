//! DNS control queries go only to the resolvers configured for this scope.
//! They are not a replacement for the user's resolver. In particular, never
//! try a public "backup" for a system/ViaVPN lookup that failed.
use crate::{
    measure::{public, Network},
    report::{Attempt, Check, Failure, Mode, ResultRow},
};
use simple_dns::{
    rdata::RData, Name, Packet, PacketFlag, Question, CLASS, OPCODE, QCLASS, QTYPE, RCODE, TYPE,
};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant};

pub(crate) fn query(host: &str, id: u16) -> Result<Vec<u8>, Failure> {
    let mut q = Packet::new_query(id);
    q.set_flags(PacketFlag::RECURSION_DESIRED);
    q.questions.push(Question::new(
        Name::new(host).map_err(|_| Failure::Dns)?,
        QTYPE::TYPE(TYPE::A),
        QCLASS::CLASS(CLASS::IN),
        false,
    ));
    q.build_bytes_vec().map_err(|_| Failure::Dns)
}
pub(crate) fn parse(host: &str, id: u16, bytes: &[u8]) -> Result<Ipv4Addr, Failure> {
    let p = Packet::parse(bytes).map_err(|_| Failure::Dns)?;
    let [q] = p.questions.as_slice() else {
        return Err(Failure::Dns);
    };
    if p.id() != id
        || !p.has_flags(PacketFlag::RESPONSE)
        || p.opcode() != OPCODE::StandardQuery
        || p.has_flags(PacketFlag::TRUNCATION)
        || q.qtype != QTYPE::TYPE(TYPE::A)
        || q.qclass != QCLASS::CLASS(CLASS::IN)
        || !q.qname.to_string().eq_ignore_ascii_case(host)
    {
        return Err(Failure::Dns);
    }
    match p.rcode() {
        RCODE::NameError => return Err(Failure::Name),
        RCODE::Refused => return Err(Failure::DnsRefused),
        RCODE::NoError => {}
        _ => return Err(Failure::Dns),
    }
    let mut name = host.to_owned();
    for _ in 0..=8 {
        let mut next = None;
        let mut private = false;
        for a in &p.answers {
            if a.class != CLASS::IN || !a.name.to_string().eq_ignore_ascii_case(&name) {
                continue;
            }
            match &a.rdata {
                RData::A(a) => {
                    let ip = Ipv4Addr::from(a.address);
                    if public(ip) {
                        return Ok(ip);
                    }
                    private = true;
                }
                RData::CNAME(n) => next = Some(n.0.to_string()),
                _ => {}
            }
        }
        if private {
            return Err(Failure::Private);
        }
        name = next.ok_or(Failure::NoAddress)?;
    }
    Err(Failure::Dns)
}
fn left(deadline: Instant) -> Result<Duration, Failure> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|v| !v.is_zero())
        .ok_or(Failure::DnsTimeout)
}
fn ask(
    net: &Network,
    host: &str,
    ip: Ipv4Addr,
    deadline: Instant,
    attempt: &mut Attempt,
) -> Result<Ipv4Addr, Failure> {
    let (query, answer) = ask_wire(net, host, ip, deadline, attempt)?;
    parse(host, u16::from_be_bytes([query[0], query[1]]), &answer)
}

// The manual Steam check must validate the complete CNAME and A set
// instead of losing all but the first address in parse().
pub(crate) fn ask_wire(
    net: &Network,
    host: &str,
    ip: Ipv4Addr,
    deadline: Instant,
    attempt: &mut Attempt,
) -> Result<(Vec<u8>, Vec<u8>), Failure> {
    let end = deadline
        .min(Instant::now() + Duration::from_millis(if ip.is_loopback() { 3200 } else { 1800 }));
    let mut bytes = [0u8; 2];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .map_err(|_| Failure::Dns)?;
    let id = u16::from_be_bytes(bytes);
    let req = query(host, id)?;
    // Test exactly the path used by the application's resolver. A direct
    // client sees .57 and a mark-scoped redirect to .56. Querying the
    // listener itself would mask the loss of that redirect.
    let dest = if net.mode == Mode::Direct && ip == crate::dot::STUB {
        Ipv4Addr::new(127, 0, 0, 57)
    } else {
        ip
    };
    let addr = SocketAddr::from((dest, 53));
    let open = |udp| {
        let s = net.socket(udp)?;
        if !ip.is_loopback() {
            net.check(&s, ip)?;
        }
        if udp {
            s.connect(&addr.into()).map_err(Failure::dns_io)?
        } else {
            s.connect_timeout(&addr.into(), left(end)?)
                .map_err(Failure::dns_io)?
        }
        if net.mode == Mode::Strict
            && ip == crate::dot::STUB
            && s.device().ok().flatten().as_deref() != Some(b"lo")
        {
            return Err(Failure::Binding);
        }
        s.set_read_timeout(Some(left(end)?))
            .map_err(Failure::dns_io)?;
        s.set_write_timeout(Some(left(end)?))
            .map_err(Failure::dns_io)?;
        Ok::<_, Failure>(s)
    };
    let s = open(true)?;
    if !ip.is_loopback() {
        attempt.device = net.interface(&s);
    }
    let u = UdpSocket::from(s);
    u.send(&req).map_err(Failure::dns_io)?;
    attempt.queries += 1;
    let mut b = [0u8; 4096];
    let len = u.recv(&mut b).map_err(Failure::dns_io)?;
    if len >= 12 && b[..2] == bytes && b[2] & 0x82 == 0x82 {
        let mut t = TcpStream::from(open(false)?);
        t.write_all(&(req.len() as u16).to_be_bytes())
            .map_err(Failure::dns_io)?;
        t.write_all(&req).map_err(Failure::dns_io)?;
        attempt.queries += 1;
        t.read_exact(&mut bytes).map_err(Failure::dns_io)?;
        let mut body = vec![0u8; usize::from(u16::from_be_bytes(bytes))];
        t.set_read_timeout(Some(left(end)?))
            .map_err(Failure::dns_io)?;
        t.read_exact(&mut body).map_err(Failure::dns_io)?;
        return Ok((req, body));
    }
    Ok((req, b[..len].to_vec()))
}

pub fn audit(net: &Network, host: &str, deadline: Instant) -> ResultRow {
    let mut row = ResultRow::new(Check::Resolver);
    for (i, &ip) in net.resolvers.iter().enumerate() {
        let t = Instant::now();
        let mut attempt = Attempt::new(if ip == crate::dot::STUB {
            "Локальная служба DNS over TLS"
        } else if i == 0 {
            "Основной DNS"
        } else {
            "Резервный DNS"
        });
        let result = ask(net, host, ip, deadline, &mut attempt).map(|_| 0);
        attempt.finish(t, result);
        row.attempts.push(attempt);
    }
    row
}
pub fn lookup(
    net: &Network,
    host: &str,
    deadline: Instant,
    attempt: &mut Attempt,
) -> Result<Ipv4Addr, Failure> {
    match net.mode {
        // A failed protected lookup must never retry on another resolver.
        Mode::Direct if net.resolvers == [crate::dot::STUB] => {
            ask(net, host, crate::dot::STUB, deadline, attempt)
        }
        Mode::Direct => ask(net, host, Ipv4Addr::new(127, 0, 0, 55), deadline, attempt),
        Mode::Strict => {
            let mut answer = Err(Failure::Dns);
            for &server in &net.resolvers {
                answer = ask(net, host, server, deadline, attempt);
                if !matches!(answer, Err(Failure::DnsTimeout | Failure::Dns)) {
                    break;
                }
            }
            answer
        }
        Mode::System | Mode::SystemDns | Mode::Vpn => {
            let list = (format!("{host}."), 443)
                .to_socket_addrs()
                .map_err(|_| Failure::Dns)?;
            let mut failure = Failure::NoAddress;
            for a in list {
                if let SocketAddr::V4(a) = a {
                    if public(*a.ip()) {
                        return Ok(*a.ip());
                    }
                    failure = Failure::Private;
                }
            }
            Err(failure)
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use simple_dns::{rdata::A, ResourceRecord};
    #[test]
    fn only_matching_positive_dns_replies() {
        let raw = query("valid.example", 7).unwrap();
        assert_eq!(parse("valid.example", 7, &raw), Err(Failure::Dns));
        let mut p = Packet::parse(&raw).unwrap();
        p.set_flags(PacketFlag::RESPONSE);
        let add = |s: &str| {
            ResourceRecord::new(
                Name::new("valid.example").unwrap(),
                CLASS::IN,
                10,
                RData::A(A {
                    address: u32::from(s.parse::<Ipv4Addr>().unwrap()),
                }),
            )
        };
        p.answers.push(add("127.0.0.1"));
        assert_eq!(
            parse("valid.example", 7, &p.build_bytes_vec().unwrap()),
            Err(Failure::Private)
        );
        p.answers.push(add("1.2.3.4"));
        let data = p.build_bytes_vec().unwrap();
        assert_eq!(
            parse("valid.example", 7, &data).unwrap(),
            Ipv4Addr::new(1, 2, 3, 4)
        );
        for n in 0..data.len() {
            assert!(parse("valid.example", 7, &data[..n]).is_err());
        }
        assert!(parse("wrong.example", 7, &data).is_err());
        assert!(parse("valid.example", 8, &data).is_err());
        *p.rcode_mut() = RCODE::NameError;
        assert_eq!(
            parse("valid.example", 7, &p.build_bytes_vec().unwrap()),
            Err(Failure::Name)
        );
    }
}
