//! Shared grammar for the Steam observer, the CLI, and nftables counters.
pub fn number(s: &str) -> Option<u32> {
    if s.is_empty() || s.len() > 10 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok().filter(|n| *n != 0)
}

/// Avoid using user-supplied cgroup names as nft syntax. Accept only identifiers
/// that require no quoting escapes. Unrecognised paths are diagnostic-only.
pub fn safe_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 768
        && path.split('/').count() <= 12
        && path.split('/').all(|part| {
            !matches!(part, "" | "." | "..")
                && part.len() <= 255
                && part
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"-_.:@".contains(&c))
        })
}

pub fn legacy_id(path: &str) -> Option<u32> {
    let (a, p) = path
        .rsplit('/')
        .next()?
        .strip_prefix("app-steam-app")?
        .strip_suffix(".scope")?
        .split_once('-')?;
    number(p)?;
    number(a)
}
