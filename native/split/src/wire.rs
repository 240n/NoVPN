//! Shared wire format of the two DNS backends. Only exact, verified
//! download names are eligible. No TLS data or process arguments are read.
use std::net::Ipv4Addr;
fn number(s: &str, n: usize) -> bool {
    !s.is_empty() && s.len() <= n && s.bytes().all(|c| c.is_ascii_digit())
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
        || (x == 192 && y == 0 && z == 0))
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

pub fn content_address(q: &[u8], a: &[u8]) -> Option<(Ipv4Addr, u32)> {
    let (mut owner, kind, mut pos) = question(q)?;
    if kind != 1 || !content(&owner) || !matches_query(q, a, pos) || a[2] & 2 != 0 || a[3] & 15 != 0
    {
        return None;
    }
    let count = u16::from_be_bytes([a[6], a[7]]);
    if count > 96 {
        return None;
    }
    let mut ttl = 45;
    let mut hops = 0;
    for _ in 0..count {
        let label = name(a, &mut pos)?;
        let head = a.get(pos..pos + 10)?;
        pos += 10;
        let size = u16::from_be_bytes([head[8], head[9]]) as usize;
        let value = a.get(pos..pos + size)?;
        if label == owner && head[2..4] == [0, 1] {
            ttl = ttl.min(u32::from_be_bytes(head[4..8].try_into().ok()?));
            match &head[..2] {
                [0, 1] if size == 4 => {
                    let ip = Ipv4Addr::from(<[u8; 4]>::try_from(value).ok()?);
                    if public(ip) {
                        return Some((ip, ttl));
                    }
                }
                [0, 5] if hops < 8 => {
                    let mut end = pos;
                    owner = name(a, &mut end)?;
                    if owner.is_empty() || end != pos + size {
                        return None;
                    }
                    hops += 1;
                }
                _ => {}
            }
        }
        pos += size
    }
    None
}
#[cfg(test)]
mod tests {
    use super::*;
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
