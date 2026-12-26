//! Atomic, read-only snapshots. Never write process names, commands or raw environment data.
use crate::model::{legacy_id, safe_path, Decision, Route};
use crate::scan::Roots;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

pub fn atomic(path: &Path, data: &[u8], mode: u32) -> io::Result<()> {
    let tmp = path.with_file_name(format!(
        ".steam-{}-{}.tmp",
        std::process::id(),
        path.file_name().unwrap().to_string_lossy()
    ));
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp)?;
    let result = f.write_all(data).and_then(|_| fs::rename(&tmp, path));
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}

fn mode(route: Option<Route>) -> &'static str {
    route.map(Route::label).unwrap_or("?")
}

pub fn render(rows: &[Decision], degraded: bool, limited: bool) -> (String, String) {
    use std::fmt::Write as _;
    let mut simple = String::new();
    let mut detail = format!(
        "v21\t{}\t{}\n",
        if degraded { "poll" } else { "events" },
        if limited { "limited" } else { "ok" }
    );
    for r in rows {
        let path = if safe_path(&r.path) {
            r.path.clone()
        } else {
            format!("unsupported-{}", r.ino)
        };
        if r.effective.is_some() {
            let key = if legacy_id(&path).is_some() && path.matches('/').count() == 1 {
                path.rsplit('/').next().unwrap()
            } else {
                &path
            };
            let _ = writeln!(simple, "{key} {}", mode(r.effective));
        }
        let chain = r
            .chain
            .iter()
            .map(|(pid, start, role)| format!("{pid}:{start}:{role}"))
            .collect::<Vec<_>>()
            .join(",");
        let extra = if r.system_dns { "\tsystem-dns" } else { "" };
        let _ = writeln!(
            detail,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}{extra}",
            path,
            r.ino,
            r.id,
            mode(r.wanted),
            mode(r.effective),
            r.reason,
            r.evidence,
            r.status,
            r.count,
            chain
        );
    }
    (simple, detail)
}

#[derive(Default)]
pub struct Writer {
    previous: Option<(String, String)>,
}

impl Writer {
    pub fn save(
        &mut self,
        roots: &Roots,
        rows: &[Decision],
        degraded: bool,
        limited: bool,
    ) -> io::Result<()> {
        let docs = render(rows, degraded, limited);
        let path = roots.run.join(format!("steam-{}", roots.uid));
        let detail = path.with_extension("tsv");
        if self.previous.as_ref() == Some(&docs) && path.is_file() && detail.is_file() {
            return Ok(());
        }
        atomic(&path, docs.0.as_bytes(), 0o644)?;
        atomic(&detail, docs.1.as_bytes(), 0o644)?;
        self.previous = Some(docs);
        Ok(())
    }

    pub fn remove(&self, roots: &Roots) {
        let path = roots.run.join(format!("steam-{}", roots.uid));
        let _ = fs::remove_file(path.with_extension("tsv"));
        let _ = fs::remove_file(path);
    }
}
