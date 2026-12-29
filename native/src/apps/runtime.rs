//! Policy for the installed Linux build. No switches or path names supplied
//! by a desktop client can enroll a UID, authorize diagnostics or pick a NIC.
use crate::{invalid, CORE};
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

pub(super) fn installed() -> bool {
    if !std::env::current_exe().is_ok_and(|p| p == Path::new(CORE)) {
        return false;
    }
    let lib = Path::new("/usr/local/lib/novpn");
    let version = lib.join("VERSION");
    lib.ancestors().all(|d| {
        d.symlink_metadata()
            .is_ok_and(|m| m.is_dir() && m.uid() == 0 && m.mode() & 0o022 == 0)
    }) && [Path::new(CORE), version.as_path()].into_iter().all(|p| {
        p.symlink_metadata()
            .is_ok_and(|m| m.is_file() && m.uid() == 0 && m.mode() & 0o6022 == 0)
    }) && fs::read_to_string(version)
        .is_ok_and(|v| v.trim() == concat!("v", env!("CARGO_PKG_VERSION")))
}

fn allowed(uid: u32, args: &[&str]) -> bool {
    matches!(args, ["resume" | "serve" | "resolve" | "disarm", id]
             if uid != 0 && uid != u32::MAX && uid != 65534 && *id == uid.to_string())
}

pub(super) fn authorize(uid: u32, args: &[&str]) -> io::Result<()> {
    if !allowed(uid, args) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    // Root may explicitly retire its own pins even if a settings file is missing.
    if args[0] == "disarm" {
        return Ok(());
    }
    let base = Path::new("/etc/novpn-apps");
    let m = base.symlink_metadata()?;
    if m.uid() != 0 || !m.is_dir() || m.mode() & 0o077 != 0 {
        return Err(invalid());
    }
    for ext in ["rules", "paths", "steam"] {
        let path = base.join(format!("{uid}.{ext}"));
        let m = match path.symlink_metadata() {
            Err(e) if e.kind() == io::ErrorKind::NotFound && ext != "rules" => continue,
            other => other?,
        };
        if !m.is_file()
            || m.nlink() != 1
            || m.uid() != 0
            || m.mode() & 0o077 != 0
            || m.len() > 512 * 1024 + 64
        {
            return Err(invalid());
        }
    }
    Ok(())
}

pub(super) fn supported() -> bool {
    super::bpf_lsm().unwrap_or(false)
        && crate::config::Config::load().is_ok_and(|config| config.bpf)
        && Path::new("/sys/kernel/btf/vmlinux").is_file()
        && Path::new("/sys/fs/cgroup/cgroup.controllers").is_file()
        && fs::read_to_string("/proc/self/mountinfo").is_ok_and(|text| {
            text.lines().any(|line| {
                line.split_ascii_whitespace().nth(4) == Some("/sys/fs/bpf")
                    && line.contains(" - bpf ")
            })
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_session_services_are_available_outside_the_fixture() {
        for verb in ["resume", "resolve", "serve", "disarm"] {
            assert!(allowed(1000, &[verb, "1000"]));
            for bad in ["0", "001000", "1001", "1000\n", "-1", ""] {
                assert!(!allowed(1000, &[verb, bad]));
            }
            assert!(!allowed(0, &[verb, "0"]));
            assert!(!allowed(65534, &[verb, "65534"]));
            assert!(!allowed(1000, &[verb, "1000", "extra"]));
        }
        for verb in [
            "arm",
            "reload",
            "measure",
            "sample",
            "prepare",
            "restore",
            "resolver-child",
        ] {
            assert!(!allowed(1000, &[verb, "1000"]));
        }
    }
    #[test]
    fn portable_build_is_not_installed() {
        assert!(!installed());
    }
}
