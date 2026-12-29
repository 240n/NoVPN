//! Public DNS names only. This file is shared by the root config parser
//! and the unprivileged resolver. No paths, regular expressions or IP ranges.
use std::{collections::BTreeSet, io};

pub const MAX_BYTES: usize = 65536;
const MAX_RULES: usize = 4096;

fn bad() -> io::Error {
    io::Error::other("Проверьте прямые домены Happ. Допустимы домены и full:имя в формате ASCII, до 4096 записей и 64 КиБ.")
}

pub fn valid(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && !name
            .rsplit('.')
            .next()
            .unwrap()
            .bytes()
            .all(|c| c.is_ascii_digit())
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

pub fn normalize(text: &str) -> io::Result<String> {
    if text.len() > MAX_BYTES || !text.is_ascii() {
        return Err(bad());
    }
    let mut keys = BTreeSet::new();
    for token in text
        .split(|c: char| c == ',' || c.is_ascii_whitespace())
        .filter(|s| !s.is_empty())
    {
        let lower = token.to_ascii_lowercase();
        let lower = lower.strip_suffix('.').unwrap_or(&lower);
        let (prefix, name) = match lower.strip_prefix("full:") {
            Some(s) => ("full:", s),
            None => {
                let domain = lower.strip_prefix("domain:").unwrap_or(lower);
                ("", domain.strip_prefix('.').unwrap_or(domain))
            }
        };
        if !valid(name) || !name.contains('.') && (name.len() < 2 || !prefix.is_empty()) {
            return Err(bad());
        }
        keys.insert(format!("{prefix}{name}"));
        if keys.len() > MAX_RULES {
            return Err(bad());
        }
    }
    Ok(keys.into_iter().collect::<Vec<_>>().join(" "))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rule_boundaries_and_limits() {
        assert_eq!(
            normalize("DOMAIN:.ru, Vk.Ru. full:HaPp.Test vk.ru").unwrap(),
            "full:happ.test ru vk.ru"
        );
        assert_eq!(normalize("").unwrap(), "");
        for bad in [
            "*",
            ".",
            "full:ru",
            "1.2.3.4",
            "--",
            "a..b",
            "..ru",
            "domain:..ru",
            "127.1",
            "*.example",
            "regexp:.*",
            "a/b",
            "a @b",
            "vk.ru$",
            "https://vk.ru",
            "v:bad",
            "a\u{0}foo",
            "full:.example.com",
        ] {
            assert!(normalize(bad).is_err(), "{bad}");
        }
        assert!(normalize(&"a".repeat(65)).is_err());
        assert!(normalize(&"ab ".repeat(MAX_BYTES)).is_err());
        assert!(normalize(&(0..4097).map(|i| format!("e{i}.com ")).collect::<String>()).is_err());
    }
}
