//! Explicit, local, unprivileged import. No URLs, proxy configuration,
//! provider keys or file names from the profile are followed. Save only
//! canonical DNS names after the user previews and accepts the snapshot.
use crate::happ_rules;
use serde_json::{json, Value};
use std::{
    env, fs,
    io::{self, Read},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

const INVALID: &str = "Не удалось безопасно прочитать правила Happ. Укажите прямые домены вручную.";
const PROFILE:&str="Нужен один выбранный профиль Happ без FakeDNS и дополнительных блокировок. Можно ввести домены вручную.";
const FORMAT:&str="Профиль содержит неподдерживаемые правила. Импорт отменён целиком. Введите прямые домены вручную.";
const LIMIT: usize = 64 * 1024 * 1024;
type Result<T> = std::result::Result<T, &'static str>;

fn bounded(base: &Path, parts: &[&str], max: usize) -> Result<Vec<u8>> {
    if !base.is_absolute() || parts.is_empty() {
        return Err(INVALID);
    }
    let mut path = base.to_owned();
    for piece in parts {
        if matches!(*piece, "" | "." | "..")
            || piece.len() > 255
            || piece.contains(['/', '\\'])
            || piece.chars().any(|c| c.is_control())
        {
            return Err(INVALID);
        }
        path.push(piece);
        let m = fs::symlink_metadata(&path).map_err(|_| INVALID)?;
        if m.file_type().is_symlink()
            || m.uid() != fs::metadata("/proc/self").map_err(|_| INVALID)?.uid()
        {
            return Err(INVALID);
        }
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| INVALID)?;
    let st = file.metadata().map_err(|_| INVALID)?;
    if !st.is_file()
        || st.len() > max as u64
        || st.uid() != fs::metadata("/proc/self").map_err(|_| INVALID)?.uid()
    {
        return Err(INVALID);
    }
    let mut buf = Vec::new();
    file.take(max as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|_| INVALID)?;
    if buf.len() > max || buf.len() != st.len() as usize {
        return Err(INVALID);
    }
    Ok(buf)
}

// Only protobuf varints and length-delimited fields used in GeoSiteList.
// Reject every truncated or unsupported entry in the selected category.
fn var(input: &mut &[u8]) -> Result<u64> {
    let mut out = 0;
    for n in (0..64).step_by(7) {
        let (&b, rest) = input.split_first().ok_or(FORMAT)?;
        *input = rest;
        if n == 63 && b > 1 {
            return Err(FORMAT);
        }
        out |= u64::from(b & 127) << n;
        if b & 128 == 0 {
            return Ok(out);
        }
    }
    Err(FORMAT)
}
enum Field<'a> {
    Number(u64),
    Bytes(&'a [u8]),
}
fn take<'a>(input: &mut &'a [u8]) -> Result<(u64, Field<'a>)> {
    let key = var(input)?;
    if key < 8 {
        return Err(FORMAT);
    }
    let value = match key & 7 {
        0 => Field::Number(var(input)?),
        2 => {
            let len = usize::try_from(var(input)?).map_err(|_| FORMAT)?;
            let (s, rest) = input.split_at_checked(len).ok_or(FORMAT)?;
            *input = rest;
            Field::Bytes(s)
        }
        _ => return Err(FORMAT),
    };
    Ok((key >> 3, value))
}
fn domain(mut item: &[u8]) -> Result<String> {
    let mut kind = None;
    let mut value = None;
    while !item.is_empty() {
        match take(&mut item)? {
            (1, Field::Number(n)) if kind.is_none() => kind = Some(n),
            (2, Field::Bytes(s)) if value.is_none() && s.len() <= 253 => {
                value = Some(
                    std::str::from_utf8(s)
                        .map_err(|_| FORMAT)?
                        .to_ascii_lowercase(),
                )
            }
            (3, Field::Bytes(_)) => (), // attributes, only unfiltered categories are allowed
            _ => return Err(FORMAT),
        }
    }
    let name = value.filter(|n| happ_rules::valid(n)).ok_or(FORMAT)?;
    match kind {
        Some(2) => Ok(name),
        Some(3) => Ok(format!("full:{name}")),
        _ => Err(FORMAT),
    }
}
fn category(mut data: &[u8], out: &mut Vec<String>) -> Result<()> {
    let mut found = false;
    while !data.is_empty() {
        let (1, Field::Bytes(mut entry)) = take(&mut data)? else {
            return Err(FORMAT);
        };
        let (1, Field::Bytes(tag)) = take(&mut entry)? else {
            return Err(FORMAT);
        };
        if !tag.eq_ignore_ascii_case(b"CATEGORY-RU") {
            continue;
        }
        if found || entry.is_empty() {
            return Err(FORMAT);
        }
        found = true;
        while !entry.is_empty() {
            let (2, Field::Bytes(v)) = take(&mut entry)? else {
                return Err(FORMAT);
            };
            if out.len() >= 4096 {
                return Err(FORMAT);
            }
            out.push(domain(v)?);
        }
    }
    if found {
        Ok(())
    } else {
        Err(FORMAT)
    }
}

fn selected(v: &Value) -> Result<&Value> {
    let profiles = v["routings"].as_array().ok_or(PROFILE)?;
    let mut sources = v["subConfigs"]
        .as_array()
        .ok_or(PROFILE)?
        .iter()
        .filter(|x| x["enabled"] == true);
    let s = sources.next().ok_or(PROFILE)?;
    if sources.next().is_some()
        || s["ignoreProfile"] == true
        || s["selectedProfile"].as_str().is_none_or(str::is_empty)
    {
        return Err(PROFILE);
    }
    let mut matching = profiles.iter().filter(|p| {
        p["subscriptionId"] == s["subscriptionId"] && p["name"] == s["selectedProfile"]
    });
    let p = matching.next().ok_or(PROFILE)?;
    if matching.next().is_some()
        || p["notAvailable"] == true
        || p["fakeDns"] != false
        || p["globalProxy"] != true
        || v["activeRoutingName"]
            .as_str()
            .is_some_and(|s| !s.is_empty() && p["name"] != s)
        || ["blockSites", "proxySites"]
            .iter()
            .any(|k| p[k].as_array().is_none_or(|a| !a.is_empty()))
    {
        return Err(PROFILE);
    }
    Ok(p)
}
fn extract(p: &Value, load: impl FnOnce() -> Result<Vec<u8>>) -> Result<Value> {
    let sites = p["directSites"].as_array().ok_or(PROFILE)?;
    if sites.is_empty() || sites.len() > 4096 {
        return Err(FORMAT);
    }
    let mut rules = vec![];
    let mut include = false;
    for item in sites {
        let v = item.as_str().ok_or(FORMAT)?.to_ascii_lowercase();
        if v == "geosite:category-ru" {
            include = true;
            continue;
        }
        let (prefix, n) = if let Some(d) = v.strip_prefix("domain:") {
            ("", d.strip_prefix('.').unwrap_or(d))
        } else if let Some(d) = v.strip_prefix("full:") {
            ("full:", d)
        } else {
            return Err(FORMAT);
        };
        if !happ_rules::valid(n) {
            return Err(FORMAT);
        }
        rules.push(format!("{prefix}{n}"));
    }
    if include {
        if p["geoSiteFailed"] == true || p["geoFilesError"].as_u64().is_some_and(|n| n != 0) {
            return Err(FORMAT);
        }
        category(&load()?, &mut rules)?;
    }
    let canonical = happ_rules::normalize(&rules.join(" ")).map_err(|_| FORMAT)?;
    if canonical.is_empty() {
        return Err(FORMAT);
    }
    Ok(
        json!({"rules":canonical,"count":canonical.split_ascii_whitespace().count(),"geo":include,"hasIp":p["directIp"].as_array().is_some_and(|v|!v.is_empty())}),
    )
}
fn read_local() -> Result<Value> {
    let base = env::var_os("HOME").ok_or(INVALID)?;
    let home = Path::new(&base);
    let data = bounded(home, &[".config", "Happ", "routing.json"], 1024 * 1024)?;
    let v: Value = serde_json::from_slice(&data).map_err(|_| INVALID)?;
    let p = selected(&v)?;
    extract(p, || {
        let id = p["subscriptionId"].as_u64().ok_or(PROFILE)?.to_string();
        let name = p["name"].as_str().ok_or(PROFILE)?;
        bounded(
            home,
            &[
                ".local",
                "share",
                "Happ",
                "routing",
                &id,
                name,
                "geosite.dat",
            ],
            LIMIT,
        )
    })
}
pub fn local() -> io::Result<Value> {
    read_local().map_err(io::Error::other)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn field(k: u8, data: &[u8]) -> Vec<u8> {
        assert!(data.len() < 128);
        [vec![k * 8 + 2, data.len() as u8], data.to_vec()].concat()
    }
    fn group(n: u8) -> Vec<u8> {
        let domain = [vec![8, n], field(2, b"Vk.COM")].concat();
        field(1, &[field(1, b"CATEGORY-RU"), field(2, &domain)].concat())
    }
    #[test]
    fn exact_subdomains_and_bad_lists() {
        let p = json!({"directSites":["domain:.ru","geosite:category-ru","full:ONE.test"],"directIp":[1]});
        assert_eq!(
            extract(&p, || Ok(group(2))).unwrap()["rules"],
            "full:one.test ru vk.com"
        );
        assert!(extract(&p, || Ok(group(3))).unwrap()["rules"]
            .as_str()
            .unwrap()
            .contains("full:vk.com"));
        let g = group(2);
        for n in 0..g.len() {
            assert!(extract(&p, || Ok(g[..n].to_vec())).is_err())
        }
        assert!(extract(&p, || Ok(group(1))).is_err());
        assert!(extract(&p, || Ok([g.clone(), g].concat())).is_err());
        for v in [
            "keyword:ru",
            "domain:.ru com",
            "full:*.ru",
            "geoip:ru",
            "site.test",
            "geosite:category-ru@special",
        ] {
            assert!(extract(&json!({"directSites":[v]}), || panic!()).is_err())
        }
        let mut bytes = [255; 20].as_slice();
        assert!(var(&mut bytes).is_err());
    }
    #[test]
    fn ambiguous_profiles_are_not_imported() {
        let s = json!({"selectedProfile":"x","subscriptionId":1,"enabled":true});
        let p = json!({"name":"x","subscriptionId":1,"fakeDns":false,"globalProxy":true,"blockSites":[],"proxySites":[]});
        let mut v = json!({"subConfigs":[s],"routings":[p]});
        assert!(selected(&v).is_ok());
        v["subConfigs"] = json!([s, s]);
        assert!(selected(&v).is_err());
        v["subConfigs"] = json!([s]);
        v["routings"][0]["blockSites"] = json!(["full:blocked.test"]);
        assert!(selected(&v).is_err());
        v["routings"][0] = p;
        v["routings"][0]["fakeDns"] = json!(true);
        assert!(selected(&v).is_err());
    }
}
