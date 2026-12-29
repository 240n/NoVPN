//! Shared by the static launcher and privileged network service. Configuration
//! is always data, including inside the Steam runtime.
use std::collections::BTreeMap;
use std::io;

pub fn parse(input: &str) -> io::Result<BTreeMap<String, String>> {
    let mut fields = BTreeMap::new();
    let bad = || io::Error::other("Проверьте значения и повторы в novpn.conf.");
    if input.len() > 256 * 1024 || input.contains('\0') {
        return Err(bad());
    }
    for line in input.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let entry = line
            .strip_prefix("export")
            .filter(|s| s.starts_with([' ', '\t']))
            .map_or(line, str::trim_start);
        let (key, raw) = entry
            .strip_prefix("NOVPN_")
            .and_then(|s| s.split_once('='))
            .ok_or_else(bad)?;
        if key.is_empty()
            || !key
                .bytes()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_')
        {
            return Err(bad());
        }
        let mut val = String::new();
        let mut quote = None;
        let mut ended = false;
        for c in raw.trim_start().chars() {
            if quote.is_none() && c == '#' {
                break;
            }
            if quote.is_none() && c.is_whitespace() {
                ended = true;
                continue;
            }
            if ended || "$\x60;&|<>\\()".contains(c) || c.is_control() {
                return Err(bad());
            }
            if quote == Some(c) {
                quote = None
            } else if quote.is_none() && matches!(c, '\'' | '"') {
                quote = Some(c)
            } else {
                val.push(c)
            }
        }
        if quote.is_some() || fields.insert(key.into(), val).is_some() {
            return Err(bad());
        }
    }
    Ok(fields)
}

pub fn id(s: &str) -> Option<u32> {
    if s.starts_with('0') || !s.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

pub fn iface(name: &str) -> bool {
    name.len() <= 15
        && !name.is_empty()
        && name.bytes().enumerate().all(|(i, c)| {
            c.is_ascii_alphanumeric() || c == b'_' || (i > 0 && matches!(c, b'.' | b'-'))
        })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_literals() {
        let v = parse("export NOVPN_A='one two' # abc\n NOVPN_B=\"\"\nNOVPN_WAIT=60").unwrap();
        assert_eq!(v["A"], "one two");
        assert_eq!(v["B"], "");
        for bad in [
            "A=1",
            "NOVPN_A=$(calc)",
            "NOVPN_A=1;true",
            "NOVPN_A=one two",
            "NOVPN_A=1\nNOVPN_A=2",
            "NOVPN_A='",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
        assert!(
            id("0").is_none()
                && id("001").is_none()
                && id("+2").is_none()
                && id("4294967296").is_none()
        );
        assert!(iface("en0.3") && !iface(".") && !iface("eth0;unsafe"));
    }
}
