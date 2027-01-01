//! Resolve BTF function IDs and field offsets on the *running* kernel.
//! We only consume a handful of named UAPI-independent fields. An unknown
//! record or a missing field disables this opt-in mechanism before attachment.
use crate::invalid;
use std::{collections::BTreeMap, fs, io};

#[derive(Default)]
pub(super) struct Kernel {
    symbols: BTreeMap<String, u32>,
    offsets: BTreeMap<String, i16>,
    pub sockaddr_in6: Option<u32>,
}

fn word(bytes: &[u8], at: usize) -> io::Result<usize> {
    Ok(u32::from_le_bytes(
        bytes
            .get(at..at + 4)
            .ok_or_else(invalid)?
            .try_into()
            .unwrap(),
    ) as usize)
}

impl Kernel {
    pub fn running() -> io::Result<Self> {
        Self::parse(&fs::read("/sys/kernel/btf/vmlinux")?)
    }
    fn parse(data: &[u8]) -> io::Result<Self> {
        if data.get(..3) != Some(&[0x9f, 0xeb, 1]) {
            return Err(invalid());
        }
        let base = word(data, 4)?;
        if base < 24 {
            return Err(invalid());
        }
        let section = |field| {
            let at = base + word(data, field)?;
            data.get(at..at + word(data, field + 4)?)
                .ok_or_else(invalid)
        };
        let mut types = section(8)?;
        let strings = section(16)?;
        let name = |bytes: &[u8], at| -> io::Result<&str> {
            let value = strings.get(word(bytes, at)?..).ok_or_else(invalid)?;
            let n = value.iter().position(|&b| b == 0).ok_or_else(invalid)?;
            std::str::from_utf8(&value[..n]).map_err(|_| invalid())
        };
        let mut kernel = Self::default();
        let mut id = 0;
        let mut records = vec![&data[..0]];
        let mut wanted = Vec::new();
        while !types.is_empty() {
            id += 1;
            let info = word(types, 4)?;
            let kind = (info >> 24) & 127;
            let n = info & 0x00ff_ffff;
            let len = match kind {
                1 | 14 | 17 => 4,
                2 | 7..=12 | 16 | 18 => 0,
                3 => 12,
                4 | 5 | 15 | 19 | 22 => 12 * n,
                6 | 13 => 8 * n,
                20 => 4 + 4 * n,
                21 => 4 * n,
                _ => return Err(io::Error::other(format!("Неизвестный тип BTF {kind}"))),
            };
            let (item, rest) = types.split_at_checked(12 + len).ok_or_else(invalid)?;
            types = rest;
            records.push(item);
            if !matches!(kind, 4 | 12) {
                continue;
            }
            let key = name(item, 0)?;
            if kind == 4 {
                if key == "sockaddr_in6" {
                    kernel.sockaddr_in6 = Some(id);
                }
                if !matches!(
                    key,
                    "task_struct"
                        | "bpf_sock_addr_kern"
                        | "sockaddr_in6"
                        | "css_set"
                        | "cgroup"
                        | "kernfs_node"
                        | "linux_binprm"
                        | "file"
                        | "inode"
                        | "super_block"
                        | "unix_sock"
                        | "unix_address"
                        | "socket"
                        | "sock"
                        | "sock_common"
                ) {
                    continue;
                }
                wanted.push((key, item, 0usize, 0u8));
            } else if kind == 12
                && (key.starts_with("bpf_lsm_")
                    || matches!(
                        key,
                        "bpf_path_d_path" | "bpf_cast_to_kern_ctx" | "bpf_rdonly_cast"
                    ))
            {
                kernel.symbols.insert(key.to_owned(), id);
            }
        }
        // The layout of struct file on recent kernels includes an anonymous
        // union around f_path. Resolve nested aggregates, never guess offsets.
        while let Some((key, item, base, depth)) = wanted.pop() {
            if depth > 8 || !matches!((word(item, 4)? >> 24) & 127, 4 | 5) {
                return Err(invalid());
            }
            for at in (12..item.len()).step_by(12) {
                let field = name(item, at)?;
                let bits = word(item, at + 8)?;
                if bits % 8 != 0 || bits > i16::MAX as usize * 8 {
                    continue;
                }
                let offset = base + bits / 8;
                if field.is_empty() {
                    let nested = *records.get(word(item, at + 4)?).ok_or_else(invalid)?;
                    if matches!((word(nested, 4)? >> 24) & 127, 4 | 5) {
                        wanted.push((key, nested, offset, depth + 1))
                    }
                } else if let Ok(offset) = i16::try_from(offset) {
                    kernel.offsets.insert(format!("{key}.{field}"), offset);
                }
            }
        }
        Ok(kernel)
    }
    pub fn symbol(&self, name: &str) -> io::Result<u32> {
        self.symbols
            .get(name)
            .copied()
            .ok_or_else(|| io::Error::other(format!("Ядро не поддерживает {name}")))
    }
    pub fn field(&self, name: &str) -> io::Result<i16> {
        self.offsets
            .get(name)
            .copied()
            .ok_or_else(|| io::Error::other(format!("Нет поля BTF {name}")))
    }
}

/// BTF for kernel-managed task and socket local storage. Keys are signed
/// PID/socket descriptors in userspace. Object lifetimes are kernel-owned.
pub fn local_types() -> Vec<u8> {
    let strings =
        b"\0int\0u32\0u64\0nv_task\0active\0next\0exec_ns\0first_ns\0generation\0nv_sock\0ifindex\0peer\0";
    let at = |s: &str| {
        strings
            .split(|&v| v == 0)
            .scan(0, |p, v| {
                let pos = *p;
                *p += v.len() + 1;
                Some((pos, v))
            })
            .find(|(_, v)| *v == s.as_bytes())
            .unwrap()
            .0 as u32
    };
    let types = [
        at("int"),
        1 << 24,
        4,
        0x01000020,
        at("u32"),
        1 << 24,
        4,
        32,
        at("u64"),
        1 << 24,
        8,
        64,
        at("nv_task"),
        (4 << 24) | 5,
        32,
        at("active"),
        2,
        0,
        at("next"),
        2,
        32,
        at("exec_ns"),
        3,
        64,
        at("first_ns"),
        3,
        128,
        at("generation"),
        3,
        192,
        at("nv_sock"),
        (4 << 24) | 2,
        8,
        at("ifindex"),
        2,
        0,
        at("peer"),
        2,
        32,
    ];
    let n = std::mem::size_of_val(&types) as u32;
    let header = [0x0001eb9f, 24, 0, n, n, strings.len() as u32];
    let mut bytes = header
        .into_iter()
        .chain(types)
        .flat_map(u32::to_le_bytes)
        .collect::<Vec<_>>();
    bytes.extend_from_slice(strings);
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn malformed_btf_is_not_a_layout() {
        let data = local_types();
        Kernel::parse(&data).unwrap();
        for n in 0..data.len() {
            assert!(Kernel::parse(&data[..n]).is_err());
        }
        let mut wrong = data;
        wrong[31] = 120;
        assert!(Kernel::parse(&wrong).is_err());
    }
    #[test]
    fn resolves_real_offsets_if_available() {
        if !std::path::Path::new("/sys/kernel/btf/vmlinux").exists() {
            return;
        }
        let k = Kernel::running().unwrap();
        assert_ne!(
            k.field("linux_binprm.file").unwrap(),
            k.field("linux_binprm.filename").unwrap()
        );
        assert!(k.symbol("bpf_lsm_bprm_committed_creds").is_ok());
        assert!(k.field("task_struct.self_exec_id").is_ok());
        assert!(k.field("file.f_path").is_ok());
        assert!(k.field("no_such.offset").is_err());
    }
}
