//! Bounded offline detection from the running executable. Never run the
//! application, open a debugging port or trust a version supplied by a URL.
use std::collections::BTreeMap;
use std::ffi::c_void;
use std::io::{self, Read};

const LIMIT: u64 = 64 * 1024 * 1024;
const CHUNK: usize = 256 * 1024;
const OVERLAP: usize = 96;
type Versions = (String, String);

unsafe extern "C" {
    fn memmem(src: *const c_void, n: usize, pat: *const c_void, m: usize) -> *const c_void;
}

fn find(data: &[u8], pat: &[u8]) -> Option<usize> {
    // SAFETY: both immutable slices live for the call. memmem returns either
    // null or the address of an occurrence inside data.
    let p = unsafe {
        memmem(
            data.as_ptr().cast(),
            data.len(),
            pat.as_ptr().cast(),
            pat.len(),
        )
    };
    (!p.is_null()).then(|| p as usize - data.as_ptr() as usize)
}

fn numeric(s: &str, count: usize) -> bool {
    s.split('.').count() == count
        && s.split('.').all(|v| {
            (1..=6).contains(&v.len())
                && (v == "0" || !v.starts_with('0'))
                && v.bytes().all(|c| c.is_ascii_digit())
        })
        && !s.starts_with("0.")
}

fn pair(data: &[u8]) -> Option<Versions> {
    let source = data.get(..data.iter().take(80).position(|b| *b == 0)?)?;
    let value = std::str::from_utf8(source).ok()?.strip_prefix("Chrome/")?;
    let (chrome, electron) = value.split_once(" Electron/")?;
    (numeric(chrome, 4) && numeric(electron, 3)).then(|| (chrome.into(), electron.into()))
}

// Chrome/Chromium also embed older compatibility strings. Require a *unique*
// repeated full build number, never just the first number or the greatest.
fn builds(data: &[u8], end: usize, found: &mut BTreeMap<String, usize>) {
    let mut pos = 0;
    while let Some(n) = find(&data[pos..], b".0.") {
        let middle = pos + n;
        pos = middle + 3;
        let begin = middle.saturating_sub(5);
        let Some(left) = data[begin..middle].iter().rposition(|b| *b == 0) else {
            continue;
        };
        let start = begin + left + 1;
        if start >= end || !(2..=4).contains(&(middle - start)) {
            continue;
        }
        let Some(len) = data[pos..].iter().take(14).position(|b| *b == 0) else {
            continue;
        };
        let Ok(value) = std::str::from_utf8(&data[start..pos + len]) else {
            continue;
        };
        if numeric(value, 4) && value.split('.').nth(2).is_some_and(|s| s.len() >= 4) {
            if found.len() > 128 {
                return;
            }
            *found.entry(value.to_string()).or_default() += 1;
        }
    }
}

pub(super) fn detect(reader: impl Read, browser: bool) -> io::Result<Versions> {
    let mut source = reader.take(LIMIT);
    let mut data = vec![0; CHUNK + OVERLAP];
    let mut seen = BTreeMap::new();
    let mut carry = 0;
    loop {
        let mut size = carry;
        while size < data.len() {
            let n = source.read(&mut data[size..])?;
            if n == 0 {
                break;
            }
            size += n;
        }
        let done = size < data.len();
        let end = if done { size } else { size - OVERLAP };
        let window = &data[..size];
        if browser {
            builds(window, end, &mut seen);
        }
        let mut pos = 0;
        while let Some(n) = find(&window[pos..], b"Chrome/") {
            pos += n;
            if let Some(versions) = pair(&window[pos..]) {
                return Ok(versions);
            }
            pos += 7;
        }
        if done {
            break;
        }
        // Keep one preceding NUL for number boundaries, but never count a
        // standalone version twice when it straddles the buffer boundary.
        data.copy_within(end - 1..size, 0);
        carry = OVERLAP + 1;
    }
    let mut repeated = seen.iter().filter(|(_, count)| **count >= 2);
    if let Some((build, _)) = repeated.next() {
        if repeated.next().is_none() && seen.len() <= 128 {
            return Ok((build.clone(), String::new()));
        }
    }
    Ok(Versions::default())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_embedded_versions_including_split_strings() {
        for offset in [0, CHUNK - 2, CHUNK + OVERLAP - 6, 2 * CHUNK] {
            let mut data = vec![0; offset];
            data.extend_from_slice(b"Chrome/98.0.1234.5\0Chrome/150.0.7871.250 Electron/43.8.7\0");
            assert_eq!(
                detect(data.as_slice(), false).unwrap(),
                ("150.0.7871.250".into(), "43.8.7".into())
            );
        }
    }

    #[test]
    fn ambiguous_truncated_or_foreign_numbers_are_unknown() {
        for data in [
            b"Chrome/150.0.1234.1 Electron/99.0.1-dev\0".as_slice(),
            b"Chrome/150.0.1234.1 Electron/99.0.1",
            b"Chrome/150.0.1234.1 Electron/00.0.2\0",
            b"Chrome/1..3.4 Electron/1.2.3\0",
            b"\0\xffChrome/123 Electron/3.2.1\0",
        ] {
            assert_eq!(detect(data, false).unwrap(), Versions::default());
        }
        let mut data = vec![0; CHUNK];
        data.extend_from_slice(b"159.0.8154.112\0");
        assert_eq!(detect(data.as_slice(), true).unwrap(), Versions::default());
        data.extend_from_slice(b"153.0.8010.0\0junk\x00159.0.8154.112\0");
        assert_eq!(detect(data.as_slice(), true).unwrap().0, "159.0.8154.112");
        data.extend_from_slice(b"153.0.8010.0\0");
        assert_eq!(detect(data.as_slice(), true).unwrap(), Versions::default());
    }
}
