//! ps5-app-dumper's helper for a PS4 or PS5 package made while the game is dumped (core `ps4_parts`, `ps5_parts`). The
//! dumper sends it to elfldr, which starts it without arguments and passes its output on, so they
//! come from a file, one a line:
//!
//! ```text
//! begin  <part> <state> <game image> <game folder> [<update image> <update folder>]
//! finish <part> <state> <output folder> <game folder> [<update folder>]
//! begin-update  <part> <state> <update image> <update folder>
//! finish-update <part> <state> <output folder> <update folder> <the game's package>
//! addon  <part> <output folder> <mounted DLC> <folder with its sce_sys>
//! owned  <output folder> <entitlement4.db> <title id> [<label of an installed DLC>...]
//! begin-ps5  <part> <state> <mounted game> <game folder> [<list of files to leave out>]
//! finish-ps5 <part> <state> <output folder> <game folder>
//! addon-ps5  <part> <output folder> <mounted DLC> <folder with its sce_sys>
//! ```
//!
//! `owned` makes the packages of the title's DLC that hold no files, as far as the console's
//! account has them; the size it answers is how many. A PS5 one that has an entitlement key gets none
//! when that is not known. One with files that is not installed is only named, but for a PS5 one whose
//! size says that it has none. The labels are of the DLC to leave alone: installed, or packed before.
//!
//! Two more lines may come before these: `keys` and a file of `<label> <32 hex digits>` lines, for
//! `owned`, or `key` and 32 hex digits, for `addon` and `addon-ps5`. Before those, a line `titles`
//! has these three name a package by the DLC's title and not by its content id.
//!
//! Each line of output starts with `P` (done, total, what is done), `L` (for the log), `OK` (the
//! package's size and path) or `ERR` (why not). It stops when the cancel file appears.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use ps5_dump_forge_core::entitlements::{self, Keys};
use ps5_dump_forge_core::ps4_parts::{Half, addon, begin, begin_update, finish, licence};
use ps5_dump_forge_core::ps5_parts;
use ps5_dump_forge_core::settle_name;

/// ps5-app-dumper's `GPUDEC_WORK`.
const WORK: &str = "/data/ps5-app-dumper-work";

fn say(line: std::fmt::Arguments) {
    let mut out = std::io::stdout().lock();
    // One line each, whatever is in an error or a name.
    let line = line.to_string().replace(['\n', '\r'], " ");
    let _ = writeln!(out, "{line}").and_then(|()| out.flush());
}

fn run(args: &[String], cancel: &AtomicBool) -> anyhow::Result<String> {
    let (mut keys, mut key) = (Keys::default(), None);
    let titles = args.first().is_some_and(|a| a == "titles");
    let args = &args[usize::from(titles)..];
    let args = match args {
        [what, file, rest @ ..] if what == "keys" => {
            keys = Keys::read(Path::new(file))?;
            rest
        }
        [what, hex, rest @ ..] if what == "key" => {
            key = Some(entitlements::key(hex).context("the key is not 32 hex digits")?);
            rest
        }
        _ => args,
    };
    let mut last: Option<(Instant, &'static str)> = None;
    let mut progress = |what: &'static str, done: u64, of: u64| {
        let due = last.is_none_or(|(t, w)| w != what || t.elapsed() > Duration::from_millis(500));
        if due || done == of {
            last = Some((Instant::now(), what));
            say(format_args!("P {done} {of} {what}"));
        }
    };
    let half = |a: &[String]| Half {
        image: a[0].clone().into(),
        loose: a[1].clone().into(),
    };
    if let [cmd, part, dir, mount, loose] = args
        && (cmd == "addon" || cmd == "addon-ps5")
    {
        let [mount, loose, part, dir] = [mount, loose, part, dir].map(Path::new);
        let made = match cmd.as_str() {
            "addon" => addon(mount, loose, part, dir, key, &mut progress, cancel)?,
            _ => ps5_parts::addon(mount, loose, part, dir, key, &mut progress, cancel)?,
        };
        let path = settle_name(&made.path, titles)?;
        return Ok(format!("{} {}", made.size, path.display()));
    }
    if let [cmd, dir, db, title_id, installed @ ..] = args
        && cmd == "owned"
    {
        let owned = ps5_dump_forge_core::entitlements::licences(Path::new(db), title_id)?;
        let mut made = 0;
        for l in &owned {
            let key = keys.of(&l.content_id);
            if l.keyed && key.is_none() {
                // Nothing reads a PS4 game's keys yet, and many such games never ask for one.
                let ps5 = title_id.starts_with("PPSA");
                say(format_args!(
                    "L WARNING: DLC {} ({}) has an entitlement key, which is not known: {}",
                    l.name,
                    l.content_id,
                    match ps5 {
                        true => "LEFT OUT, the game would not take it",
                        false => "the game may not take its package",
                    }
                ));
                if ps5 {
                    continue;
                }
            }
            let old = Path::new(dir).join(format!("{}.pkg", l.content_id));
            if old.exists() {
                std::fs::remove_file(old)?;
            }
            let one = match title_id.starts_with("PPSA") {
                true => ps5_parts::licence(&l.content_id, &l.name, key, true, Path::new(dir))?,
                false => licence(&l.content_id, &l.name, key, Path::new(dir))?,
            };
            settle_name(&one.path, titles)?;
            made += 1;
            say(format_args!(
                "L DLC without files: {} ({})",
                l.name, l.content_id
            ));
        }
        // Those have to be downloaded before anything can be made of them.
        for l in ps5_dump_forge_core::entitlements::with_files(Path::new(db), title_id)? {
            if installed.iter().any(|i| l.content_id.ends_with(i.as_str())) {
                continue;
            }
            // Sony's own type, as it is not the unlock-only one: only its size says that it is empty.
            let key = keys.of(&l.content_id);
            if title_id.starts_with("PPSA") && l.looks_empty() && key.is_some() {
                let old = Path::new(dir).join(format!("{}.pkg", l.content_id));
                if old.exists() {
                    std::fs::remove_file(old)?;
                }
                let one = ps5_parts::licence(&l.content_id, &l.name, key, false, Path::new(dir))?;
                settle_name(&one.path, titles)?;
                made += 1;
                say(format_args!(
                    "L DLC that is not installed: {} ({}). Its package is made without files, as Sony's is \
                     only {} KB. Should the game miss something, install Sony's and dump that",
                    l.name,
                    l.content_id,
                    l.size >> 10
                ));
            } else {
                say(format_args!(
                    "L DLC you own that is NOT INSTALLED here: {} ({})",
                    l.name, l.content_id
                ));
            }
        }
        return Ok(format!("{made} {dir}"));
    }
    let (part, state) = match args {
        [_, part, state, ..] => (Path::new(part), Path::new(state)),
        _ => bail!("too few arguments"),
    };
    match (args[0].as_str(), &args[3..]) {
        ("begin", rest) if matches!(rest.len(), 2 | 4) => {
            let update = (rest.len() == 4).then(|| half(&rest[2..]));
            begin(
                &half(rest),
                update.as_ref(),
                part,
                state,
                &mut |done, of| progress("Packing the game", done, of),
                cancel,
            )?;
            let size = std::fs::metadata(part)?.len();
            Ok(format!("{size} {}", part.display()))
        }
        ("begin-update", rest) if rest.len() == 2 => {
            begin_update(
                &half(rest),
                part,
                state,
                &mut |done, of| progress("Packing the update", done, of),
                cancel,
            )?;
            let size = std::fs::metadata(part)?.len();
            Ok(format!("{size} {}", part.display()))
        }
        ("begin-ps5", [mount, loose, skip @ ..]) if skip.len() < 2 => {
            ps5_parts::begin(
                Path::new(mount),
                Path::new(loose),
                skip.first().map(Path::new),
                None,
                part,
                state,
                &mut |line| say(format_args!("L {line}")),
                &mut progress,
                cancel,
            )?;
            let size = std::fs::metadata(part)?.len();
            Ok(format!("{size} {}", part.display()))
        }
        ("finish-ps5", [dir, loose]) => {
            let made = ps5_parts::finish(
                Path::new(loose),
                part,
                state,
                Path::new(dir),
                &mut |line| say(format_args!("L {line}")),
                &mut progress,
                cancel,
            )?;
            Ok(format!("{} {}", made.size, made.path.display()))
        }
        ("finish-update", [dir, update, base]) => {
            let made = finish(
                Path::new(update),
                None,
                part,
                state,
                Path::new(dir),
                Some(Path::new(base)),
                &mut |line| say(format_args!("L {line}")),
                &mut progress,
                cancel,
            )?;
            Ok(format!("{} {}", made.size, made.path.display()))
        }
        ("finish", [dir, game, update @ ..]) if update.len() < 2 => {
            let made = finish(
                Path::new(game),
                update.first().map(Path::new),
                part,
                state,
                Path::new(dir),
                None,
                &mut |line| say(format_args!("L {line}")),
                &mut progress,
                cancel,
            )?;
            Ok(format!("{} {}", made.size, made.path.display()))
        }
        _ => bail!("unknown arguments"),
    }
}

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let work = std::env::var_os("FPKG_WORK").map_or_else(|| PathBuf::from(WORK), PathBuf::from);
    let result = (|| {
        if args.is_empty() {
            let file = work.join("fpkg-args");
            let text =
                std::fs::read_to_string(&file).with_context(|| file.display().to_string())?;
            std::fs::remove_file(&file)?;
            args = text.lines().map(str::to_string).collect();
        }
        let cancel = Arc::new(AtomicBool::new(false));
        let (flag, file) = (cancel.clone(), work.join("fpkg-cancel"));
        std::thread::spawn(move || {
            while !file.exists() {
                std::thread::sleep(Duration::from_millis(500));
            }
            flag.store(true, Ordering::Relaxed);
        });
        run(&args, &cancel)
    })();
    match result {
        Ok(line) => say(format_args!("OK {line}")),
        Err(e) => {
            say(format_args!("ERR {e:#}"));
            std::process::exit(1);
        }
    }
}
