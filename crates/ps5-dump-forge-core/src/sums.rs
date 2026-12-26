//! A dumped folder checked against ps5-app-dumper's checksum list, `<folder>.sha256` beside it
//! ([`crate::ConvertRequest::verify_sums`]); reads only.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::{Context, bail};
use sha2::{Digest, Sha256};

use crate::ConvertRequest;
use crate::jobs::Ctx;
use crate::lz4::first_ten;
use crate::scan::open_nofollow;

const HEAD: &str = "# ps5-app-dumper SHA-256 list 1";
/// A game of 300,000 files is about 40 MiB of list.
const MAX_LIST: u64 = 256 * 1024 * 1024;
const WORKERS: usize = 4;
const BLOCK: usize = 1 << 20;

#[derive(Debug, Default, PartialEq)]
struct List {
    sums: BTreeMap<String, [u8; 32]>,
    /// What the dumper itself couldn't copy.
    failed: Vec<String>,
}

fn unhex(s: &str) -> Option<[u8; 32]> {
    let s = s.as_bytes();
    let mut out = [0; 32];
    if s.len() != 64 {
        return None;
    }
    for (i, b) in out.iter_mut().enumerate() {
        let digit = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
        *b = digit(s[2 * i])? << 4 | digit(s[2 * i + 1])?;
    }
    Some(out)
}

/// The list's lines; one that is damaged, unsafe or cut short is an error (by its line, never its text).
fn parse(text: &str) -> anyhow::Result<List> {
    let mut lines = text.lines();
    if lines.next() != Some(HEAD) {
        bail!("not a checksum list of ps5-app-dumper");
    }
    let mut list = List::default();
    let mut end = None;
    for (n, line) in lines.enumerate() {
        if let Some(path) = line.strip_prefix("# FAILED ") {
            list.failed.push(path.to_string());
        } else if let Some(counts) = line.strip_prefix("# end ") {
            end = Some(counts.to_string());
        } else if !line.starts_with('#') {
            let (sum, path) = (line.split_once("  "))
                .and_then(|(sum, path)| Some((unhex(sum)?, path)))
                .with_context(|| format!("line {} is damaged", n + 2))?;
            let safe = !path.contains(['\\', ':'])
                && path.split('/').all(|p| !matches!(p, "" | "." | ".."));
            if !safe {
                bail!("line {} holds an unsafe path", n + 2);
            }
            list.sums.insert(path.to_string(), sum);
        }
    }
    if end != Some(format!("{} {}", list.sums.len(), list.failed.len())) {
        bail!("the list itself is cut short");
    }
    Ok(list)
}

/// `<folder>.sha256`.
fn list_path(folder: &Path) -> Option<PathBuf> {
    let folder = std::path::absolute(folder).ok()?;
    let mut name = folder.file_name()?.to_os_string();
    name.push(".sha256");
    Some(folder.with_file_name(name))
}

/// A file's SHA-256 and whether it is a SELF; `done` counts the bytes read.
fn digest(
    path: &Path,
    done: &AtomicU64,
    stop: &dyn Fn() -> bool,
) -> anyhow::Result<([u8; 32], bool)> {
    let mut file = open_nofollow(path)?;
    if !file.metadata()?.is_file() {
        bail!("not a regular file");
    }
    let mut hash = Sha256::new();
    let mut buf = vec![0; BLOCK];
    let (mut head, mut first) = (false, true);
    loop {
        if stop() {
            bail!("cancelled");
        }
        let n = match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        if std::mem::take(&mut first) {
            head = buf[..n].starts_with(b"\x4f\x15\x3d\x1d")
                || buf[..n].starts_with(b"\x54\x14\xf5\xee");
        }
        hash.update(&buf[..n]);
        done.fetch_add(n as u64, Ordering::Relaxed);
    }
    Ok((hash.finalize().into(), head))
}

#[derive(Default)]
struct Bad {
    different: Vec<String>,
    missing: Vec<String>,
    unreadable: Vec<String>,
}

/// Checks each folder the job reads; a difference is an error, no list a note.
pub(crate) fn run(req: &ConvertRequest, ctx: &Ctx) -> anyhow::Result<()> {
    ctx.progress("sums", 0, 1);
    for source in std::iter::once(&req.source).chain(&req.patch_base) {
        let line = match folder(source, ctx)? {
            Ok(files) => format!("checksums match: {} ({files} files)", source.display()),
            Err(why) => format!("checksums not checked: {why}"),
        };
        ctx.log(line.clone());
        ctx.sums.borrow_mut().push(line);
    }
    Ok(())
}

/// How many files matched; the inner error is why there was nothing to check against.
fn folder(root: &Path, ctx: &Ctx) -> anyhow::Result<Result<usize, String>> {
    if crate::net::is_network(root) {
        return Ok(Err(format!("{} is not on this device", root.display())));
    }
    if !root.is_dir() {
        return Ok(Err(format!("{} is not a folder", root.display())));
    }
    let Some(at) = list_path(root) else {
        return Ok(Err(format!("{} has no name", root.display())));
    };
    let mut text = Vec::new();
    match open_nofollow(&at) {
        Ok(f) => {
            f.take(MAX_LIST + 1)
                .read_to_end(&mut text)
                .with_context(|| at.display().to_string())?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Err(format!("there is no {}", at.display())));
        }
        Err(e) => return Err(anyhow::Error::new(e).context(at.display().to_string())),
    }
    if text.len() as u64 > MAX_LIST {
        bail!("{}: too large for a checksum list", at.display());
    }
    let list = (String::from_utf8(text).context("not UTF-8"))
        .and_then(|t| parse(&t))
        .with_context(|| format!("the checksum list {} can't be used", at.display()))?;

    let mut bad = Bad::default();
    let mut total = 0u64;
    let mut files = Vec::new();
    for (path, sum) in &list.sums {
        match root.join(path).symlink_metadata() {
            Ok(meta) => {
                total = total.saturating_add(meta.len());
                files.push((path, sum));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => bad.missing.push(path.clone()),
            Err(e) => bad.unreadable.push(format!("{path} ({e})")),
        }
    }
    let (next, done, running) = (
        AtomicUsize::new(0),
        AtomicU64::new(0),
        AtomicUsize::new(WORKERS),
    );
    let found = Mutex::new(&mut bad);
    let cancel: &AtomicBool = ctx.cancel;
    let work = || {
        let stop = || cancel.load(Ordering::Relaxed);
        while let Some((path, sum)) = files.get(next.fetch_add(1, Ordering::Relaxed)) {
            if stop() {
                break;
            }
            let read = digest(&root.join(path), &done, &stop);
            if read.as_ref().is_ok_and(|(got, _)| got == *sum) {
                continue;
            }
            // Fake-signed after the list was made: the dumper keeps what it signed in `decrypted/`.
            let plain = root.join("decrypted").join(path);
            if matches!(read, Ok((_, true)))
                && digest(&plain, &AtomicU64::new(0), &stop).is_ok_and(|(got, _)| got == **sum)
            {
                continue;
            }
            let mut bad = found.lock().unwrap_or_else(|e| e.into_inner());
            match read {
                Ok(_) => bad.different.push(path.to_string()),
                Err(e) => bad.unreadable.push(format!("{path} ({e})")),
            }
        }
    };
    // Counts down also when the worker panics (the scope then passes the panic on).
    struct Leaves<'a>(&'a AtomicUsize);
    impl Drop for Leaves<'_> {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::Release);
        }
    }
    std::thread::scope(|s| {
        for _ in 0..WORKERS {
            s.spawn(|| {
                let _leaves = Leaves(&running);
                work();
            });
        }
        while running.load(Ordering::Acquire) > 0 {
            std::thread::sleep(Duration::from_millis(20));
            // A file that grew meanwhile must not pass the total.
            ctx.progress("sums", done.load(Ordering::Relaxed).min(total), total);
        }
    });
    ctx.check()?;
    ctx.progress("sums", total, total);

    let mut wrong = Vec::new();
    for (what, mut paths) in [
        ("different", bad.different),
        ("missing", bad.missing),
        ("unreadable", bad.unreadable),
        ("not copied by the dumper", list.failed),
    ] {
        if !paths.is_empty() {
            paths.sort();
            wrong.push(format!("{} {what}: {}", paths.len(), first_ten(&paths)));
        }
    }
    if !wrong.is_empty() {
        bail!(
            "{} does not match its checksum list {}: {}. Copy it from the console again or dump it again",
            root.display(),
            at.display(),
            wrong.join("; ")
        );
    }
    Ok(Ok(list.sums.len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_list_is_refused_when_damaged() {
        let sum = "ab".repeat(32);
        let good = format!("{HEAD}\n{sum}  a/b  c.bin\n# FAILED x\n# NOT INSTALLED y\n# end 1 1\n");
        let list = parse(&good).unwrap();
        assert_eq!(list.sums["a/b  c.bin"], [0xab; 32]);
        assert_eq!(list.failed, ["x"]);
        assert!(parse(&good.replace('\n', "\r\n")).is_ok());
        for bad in [
            good.replace(HEAD, "# other"),
            good.replace("# end 1 1\n", ""),
            good.replace("end 1", "end 2"),
            good.replace("a/b", "a/../b"),
            good.replace("a/b", "/b"),
            good.replace("a/b", "C:/b"),
            good.replace(&sum, "zz"),
        ] {
            assert!(parse(&bad).is_err(), "{bad}");
        }
    }
}
