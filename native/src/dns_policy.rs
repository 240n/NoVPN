//! Two independent preferences, one encrypted upstream. An adapter-wide
//! request also protects direct app groups, including the strict launcher:
//! a device-bound DNS socket must never fall back to a public port 53.
use std::{collections::BTreeMap, io};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsPolicy {
    pub apps: bool,
    pub adapter: bool,
    pub happ: bool,
}
impl DnsPolicy {
    pub fn parse(fields: &BTreeMap<String, String>) -> io::Result<Self> {
        let flag = |name: &str| match fields.get(name).map(String::as_str).unwrap_or("0") {
            "0" => Ok(false),
            "1" => Ok(true),
            _ => Err(io::Error::other(format!("Проверьте NOVPN_{name}."))),
        };
        let policy = Self {
            apps: flag("DNS_TLS")?,
            adapter: flag("ADAPTER_DNS_TLS")?,
            happ: flag("HAPP_DNS")?,
        };
        if policy.happ && !policy.adapter {
            return Err(io::Error::other(
                "Для разделения DNS включите защищённый DNS на адаптере.",
            ));
        }
        if policy.secure() && fields.get("BPF").is_some_and(|s| s != "1") {
            return Err(io::Error::other(
                "Для защищённого DNS нужна маркировка BPF.",
            ));
        }
        Ok(policy)
    }
    pub fn secure(self) -> bool {
        self.apps || self.adapter
    }
    pub fn runtime_matches(self, text: &str, dev: &str, mark: &str) -> bool {
        text.starts_with(&format!("# novpn-dot-v1 {dev} {mark}\n"))
            && text.lines().any(|l| l == "# novpn-adapter-dot-v1") == self.adapter
            && text.lines().any(|l| l == "# novpn-happ-dot-v1") == self.happ
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn split_requires_explicit_adapter_and_matching_runtime() {
        let mut f = BTreeMap::from([("HAPP_DNS".into(), "1".into())]);
        assert!(DnsPolicy::parse(&f).is_err());
        f.insert("ADAPTER_DNS_TLS".into(), "1".into());
        let p = DnsPolicy::parse(&f).unwrap();
        let text = "# novpn-dot-v1 eth0 0x2024\n# novpn-adapter-dot-v1\n";
        assert!(p.happ && !p.runtime_matches(text, "eth0", "0x2024"));
        assert!(p.runtime_matches(&format!("{text}# novpn-happ-dot-v1\n"), "eth0", "0x2024"));
        f.insert("BPF".into(), "0".into());
        assert!(DnsPolicy::parse(&f).is_err());
    }
    #[test]
    fn separate_preferences_preserve_the_old_choice() {
        for (a, w) in [(false, false), (true, false), (false, true), (true, true)] {
            let fields = BTreeMap::from([
                ("DNS_TLS".into(), u8::from(a).to_string()),
                ("ADAPTER_DNS_TLS".into(), u8::from(w).to_string()),
            ]);
            let p = DnsPolicy::parse(&fields).unwrap();
            assert_eq!(
                p,
                DnsPolicy {
                    apps: a,
                    adapter: w,
                    happ: false
                }
            );
            assert_eq!(p.secure(), a || w);
            let text = "# novpn-dot-v1 en3 0x2024\n";
            assert_eq!(p.runtime_matches(text, "en3", "0x2024"), !w);
            assert_eq!(
                p.runtime_matches(&format!("{text}# novpn-adapter-dot-v1\n"), "en3", "0x2024"),
                w
            );
        }
        assert!(!DnsPolicy::parse(&BTreeMap::new()).unwrap().secure());
        for v in ["", "on", "2", "true"] {
            assert!(
                DnsPolicy::parse(&BTreeMap::from([("ADAPTER_DNS_TLS".into(), v.into())])).is_err()
            );
        }
    }
}
