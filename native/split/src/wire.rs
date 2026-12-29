//! Shared wire format of the two DNS backends. Only exact, verified
//! download names are eligible. No TLS data or process arguments are read.
use std::net::Ipv4Addr;

/// The manual checker and its bounded ranking record use identical limits.
pub const CHECK_NAMES: usize = 4;
pub const CHECK_ADDRESSES: usize = 3;

fn number(s: &str, n: usize) -> bool {
    !s.is_empty() && s.len() <= n && s.bytes().all(|c| c.is_ascii_digit())
}
/// Short-lived ranking key only. This never grants access or encodes a
/// destination. The actual address must still come from *this* DNS answer.
pub fn edge_key(owner: &str, ip: Ipv4Addr) -> u64 {
    use std::hash::{DefaultHasher, Hash, Hasher};
    let mut h = DefaultHasher::new();
    (owner, ip).hash(&mut h);
    h.finish().max(1)
}
pub fn cache_host(name: &str) -> bool {
    let Some(c) = name
        .strip_suffix(".steamcontent.com")
        .and_then(|s| s.strip_prefix("cache"))
    else {
        return false;
    };
    let Some((id, pop)) = c.split_once('-') else {
        return false;
    };
    number(id, 4)
        && pop.is_ascii()
        && pop.len() > 3
        && pop[..3].bytes().all(|b| b.is_ascii_lowercase())
        && number(&pop[3..], 3)
}

pub fn content(name: &str) -> bool {
    if name == "steampipe.akamaized.net" {
        return true;
    }
    // A provider can be added by Valve between launches, e.g. google2.
    // Accept exactly one DNS label in the dedicated SteamPipe CDN zone.
    if let Some(prefix) = name.strip_suffix(".cdn.steampipe.steamcontent.com") {
        return !prefix.is_empty()
            && prefix.len() <= 63
            && !prefix.starts_with('-')
            && !prefix.ends_with('-')
            && prefix
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-');
    }
    cache_host(name)
}
// Read only standard, uncompressed IN questions from the private local dnsmasq.
pub fn question(q: &[u8]) -> Option<(String, u16, usize)> {
    if q.len() < 17 || q[2] & 0xf8 != 0 || q[4..10] != [0, 1, 0, 0, 0, 0] {
        return None;
    }
    let mut name = String::new();
    let mut i = 12;
    loop {
        let n = *q.get(i)? as usize;
        i += 1;
        if n == 0 {
            break;
        }
        if n > 63 || i + n > 266 {
            return None;
        }
        let label = q.get(i..i + n)?;
        if !label
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return None;
        }
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(std::str::from_utf8(label).ok()?);
        i += n;
    }
    if q.get(i + 2..i + 4)? != [0, 1] {
        return None;
    }
    Some((
        name.to_ascii_lowercase(),
        u16::from_be_bytes([q[i], q[i + 1]]),
        i + 4,
    ))
}
pub fn answer(q: &[u8], end: usize, alias: Option<Ipv4Addr>, fail: bool) -> Vec<u8> {
    let mut out = q[..end].to_vec();
    out[2] = 0x80 | (q[2] & 1);
    out[3] = if fail { 0x82 } else { 0x80 };
    out[6..12].fill(0);
    if let Some(ip) = alias {
        out[7] = 1;
        out.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 45, 0, 4]);
        out.extend_from_slice(&ip.octets());
    }
    out
}
pub fn public(a: Ipv4Addr) -> bool {
    let [x, y, z, _] = a.octets();
    !(x == 0
        || x >= 224
        || a.is_private()
        || a.is_loopback()
        || a.is_link_local()
        || a.is_documentation()
        || (x == 100 && (64..128).contains(&y))
        || (x == 198 && (18..=19).contains(&y))
        || (x == 192 && ((y == 0 && z == 0) || (y == 88 && z == 99))))
}
/// Decode bounded DNS names. Pointers must refer to an earlier label.
/// Never recurse, follow an attacker-controlled cycle or skip a truncated RR.
fn name(buf: &[u8], pos: &mut usize) -> Option<String> {
    let mut at = *pos;
    let mut out = String::new();
    let mut jumped = false;
    for _ in 0..128 {
        let n = *buf.get(at)? as usize;
        at += 1;
        if n & 0xc0 == 0xc0 {
            let ptr = ((n & 63) << 8) | *buf.get(at)? as usize;
            if ptr < 12 || ptr >= at - 1 {
                return None;
            }
            if !jumped {
                *pos = at + 1;
                jumped = true
            }
            at = ptr;
            continue;
        }
        if n == 0 {
            if !jumped {
                *pos = at
            }
            return Some(out);
        }
        if n > 63 || out.len() + n + 1 > 254 {
            return None;
        }
        let segment = buf.get(at..at + n)?;
        if !segment
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
        {
            return None;
        }
        if !out.is_empty() {
            out.push('.')
        }
        out.push_str(&std::str::from_utf8(segment).ok()?.to_ascii_lowercase());
        at += n
    }
    None
}

pub fn matches_query(q: &[u8], a: &[u8], end: usize) -> bool {
    end >= 17
        && a.len() >= end
        && q.len() >= end
        && a[..2] == q[..2]
        && a[2] & 0xf8 == 0x80
        && a[4..6] == [0, 1]
        && a[12..end].eq_ignore_ascii_case(&q[12..end])
}

/// Validate the entire answer before using any address. Only the terminal
/// owner of this question's unique CNAME chain contributes candidates. DNS
/// record order matters within the A set, never between the chain's hops.
pub fn content_addresses(q: &[u8], a: &[u8]) -> Option<(Vec<Ipv4Addr>, u32)> {
    let (mut owner, kind, mut pos) = question(q)?;
    if kind != 1 || !content(&owner) || !matches_query(q, a, pos) || a[2] & 2 != 0 || a[3] & 15 != 0
    {
        return None;
    }
    let count = u16::from_be_bytes([a[6], a[7]]);
    if count > 96 {
        return None;
    }
    enum Record {
        Address(Ipv4Addr),
        Canonical(String),
    }
    let mut records = Vec::new();
    for _ in 0..count {
        let label = name(a, &mut pos)?;
        let head = a.get(pos..pos + 10)?;
        pos += 10;
        let size = u16::from_be_bytes([head[8], head[9]]) as usize;
        let value = a.get(pos..pos + size)?;
        let ttl = u32::from_be_bytes(head[4..8].try_into().ok()?);
        match &head[..4] {
            [0, 1, 0, 1] => {
                let ip = Ipv4Addr::from(<[u8; 4]>::try_from(value).ok()?);
                records.push((label, Record::Address(ip), ttl));
            }
            [0, 5, 0, 1] => {
                let mut end = pos;
                let next = name(a, &mut end)?;
                if next.is_empty() || end != pos + size {
                    return None;
                }
                records.push((label, Record::Canonical(next), ttl));
            }
            _ => {}
        }
        pos += size;
    }
    // Authority and additional sections may contain other addresses
    // (e.g. glue, or an OPT record). Check their framing, never use them
    // as candidates. Do not rank even a good prefix of a broken response.
    let authority = u16::from_be_bytes([a[8], a[9]]) as usize;
    let more = u16::from_be_bytes([a[10], a[11]]) as usize;
    if authority + more > 128 {
        return None;
    }
    let mut opt = false;
    for index in 0..authority + more {
        let owner = name(a, &mut pos)?;
        let head = a.get(pos..pos + 10)?;
        let size = u16::from_be_bytes([head[8], head[9]]) as usize;
        if head[..2] == [0, 41] {
            // At most one root-owned OPT, EDNS version zero and no
            // extended RCODE. A valid terminal A is still mandatory.
            if index < authority || opt || !owner.is_empty() || head[4..6] != [0, 0] {
                return None;
            }
            opt = true;
        }
        pos += 10 + size;
        if pos > a.len() {
            return None;
        }
    }
    if pos != a.len() {
        return None;
    }
    let mut ttl = 45;
    let mut seen = Vec::new();
    for _ in 0..=8 {
        if seen.contains(&owner) {
            return None;
        }
        let mut next = None;
        let mut ips = Vec::new();
        let mut has_address = false;
        for (label, record, lifetime) in &records {
            if *label != owner {
                continue;
            }
            ttl = ttl.min(*lifetime);
            match record {
                Record::Address(ip) => {
                    has_address = true;
                    if public(*ip) && !ips.contains(ip) {
                        ips.push(*ip);
                    }
                }
                Record::Canonical(cname) => {
                    if next.is_some_and(|previous| previous != cname) {
                        return None;
                    }
                    next = Some(cname);
                }
            }
        }
        match next {
            None => return (!ips.is_empty()).then_some((ips, ttl)),
            Some(_) if has_address => return None,
            Some(next) => {
                seen.push(owner);
                owner = next.clone();
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    fn content_address(q: &[u8], a: &[u8]) -> Option<(Ipv4Addr, u32)> {
        let (ips, ttl) = content_addresses(q, a)?;
        Some((ips[0], ttl))
    }

    fn query() -> Vec<u8> {
        let mut q = vec![42, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        q.extend_from_slice(b"\x0bcache1-fra1\x0csteamcontent\x03com\x00\x00\x01\x00\x01");
        q
    }
    #[test]
    fn safe_record() {
        let q = query();
        let a = answer(&q, q.len(), Some([84, 4, 4, 4].into()), false);
        assert_eq!(
            content_address(&q, &a),
            Some((Ipv4Addr::new(84, 4, 4, 4), 45))
        );
        for i in 0..a.len() {
            assert_eq!(content_address(&q, &a[..i]), None)
        }
        for ip in [
            [127, 0, 0, 1],
            [10, 10, 10, 10],
            [198, 18, 96, 10],
            [192, 0, 2, 1],
            [224, 1, 1, 1],
        ] {
            assert!(content_address(&q, &answer(&q, q.len(), Some(ip.into()), false)).is_none());
        }
        for index in [0, 1, 2, 3, 5, 14, q.len(), q.len() + 1] {
            let mut bad = a.clone();
            bad[index] ^= 0xff;
            assert!(content_address(&q, &bad).is_none());
        }
    }
    fn add(a: &mut Vec<u8>, owner: &[u8], kind: u8, ttl: u8, data: &[u8]) {
        a[7] += 1;
        a.extend_from_slice(owner);
        a.extend([0, kind, 0, 1, 0, 0, 0, ttl, 0, data.len() as u8]);
        a.extend_from_slice(data);
    }
    #[test]
    fn only_deduplicated_public_addresses_of_the_terminal_owner() {
        let q = query();
        let mut a = answer(&q, q.len(), None, false);
        let target = b"\x01x\x03org\x00";
        add(&mut a, b"\x01y\x03org\x00", 1, 0, &[9, 1, 1, 5]);
        add(&mut a, target, 1, 8, &[10, 0, 0, 1]);
        add(&mut a, target, 1, 20, &[11, 0, 0, 2]);
        add(&mut a, b"\xc0\x0c", 5, 6, target);
        add(&mut a, target, 1, 12, &[11, 0, 0, 2]);
        add(&mut a, target, 1, 32, &[11, 0, 0, 1]);
        let ips = vec![Ipv4Addr::new(11, 0, 0, 2), Ipv4Addr::new(11, 0, 0, 1)];
        assert_eq!(content_addresses(&q, &a), Some((ips.clone(), 6)));
        for i in 0..a.len() {
            assert!(content_addresses(&q, &a[..i]).is_none());
        }
        add(&mut a, target, 1, 0, &[11, 0, 0, 1]);
        assert_eq!(content_addresses(&q, &a), Some((ips, 0)));
        add(&mut a, b"\xc0\x0c", 1, 1, &[11, 0, 0, 4]);
        assert!(content_addresses(&q, &a).is_none());
    }
    #[test]
    fn ignore_other_sections_but_reject_partial_or_invalid_messages() {
        let q = query();
        let ip = Ipv4Addr::new(84, 4, 4, 4);
        let mut a = answer(&q, q.len(), Some(ip), false);
        a[11] = 2;
        a.extend_from_slice(b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x02\x00\x04\x09\x09\x09\x09");
        a.extend_from_slice(b"\0\x00\x29\x04\xd0\x00\x00\x00\x00\x00\x00");
        assert_eq!(content_addresses(&q, &a), Some((vec![ip], 45)));
        for i in q.len()..a.len() {
            assert!(content_addresses(&q, &a[..i]).is_none());
        }
        let mut bad = a.clone();
        bad.push(0);
        assert!(content_addresses(&q, &bad).is_none());
        let err = a.len() - 6;
        a[err] = 1;
        assert!(content_addresses(&q, &a).is_none());
    }
    #[test]
    fn reject_ambiguous_chains_and_cycles() {
        let q = query();
        let mut a = answer(&q, q.len(), None, false);
        let x = b"\x01x\x03org\x00";
        add(&mut a, b"\xc0\x0c", 5, 6, x);
        let mut cycle = a.clone();
        add(&mut cycle, x, 5, 4, b"\xc0\x0c");
        assert!(content_addresses(&q, &cycle).is_none());
        add(&mut a, x, 1, 9, &[11, 2, 3, 4]);
        add(&mut a, b"\xc0\x0c", 5, 7, b"\x01y\x03org\x00");
        assert!(content_addresses(&q, &a).is_none());
    }
    #[test]
    fn cname_chain() {
        let q = query();
        let mut a = answer(&q, q.len(), None, false);
        a[7] = 2;
        a.extend_from_slice(b"\xc0\x0c\x00\x05\x00\x01\x00\x00\x00\x05\x00\x07\x01x\x03org\x00");
        let p = a.len() - 7;
        a.extend_from_slice(&[0xc0, p as u8, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 9, 10, 11, 12]);
        assert_eq!(
            content_address(&q, &a),
            Some((Ipv4Addr::new(9, 10, 11, 12), 5))
        );
        let end = a.len() - 15;
        a[end] = 12;
        assert!(content_address(&q, &a).is_none());
    }
}
