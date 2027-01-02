//! A PS5 package made in two parts while its game is dumped, for ps5-app-dumper (see `ps4_parts`
//! for why). [`begin`] builds a whole package of the running game without its executables, a
//! stand-in for `eboot.bin`. [`finish`] cuts everything behind that package's image off, appends
//! the decrypted and signed executables and makes the rest anew: the game's data is neither
//! written nor hashed again (`delta::Kept`). The state file has what the package itself lacks.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use anyhow::{Context, bail};
use ps5_dump_forge_fpkg::FpkgSource;
use ps5_dump_forge_fpkg::lih_write::PatchBase;
use ps5upload_fpkg::BLOCK;
use ps5upload_fpkg::build::{self, BuildControl, BuildReport, BuildRequest, Prepared, Stage};
use ps5upload_fpkg::source::{SourceFile, SourceTree};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};

use crate::ps4_parts::{Finished, Laid, Listing, SELF, SELF_PS5, encrypted, file_name, listing};

const EBOOT: &str = "eboot.bin";
const STAND_IN: &[u8] = b"added when it is decrypted";
/// Of Sony's PlayGo tables only the chunk count and the languages are of use: the game's own
/// layout is built around where its files lie, which the appended ones would break.
const LAYOUT: [&str; 2] = ["sce_sys/playgo-hash-table.dat", "sce_sys/playgo-ficm.dat"];

type Report<'a> = &'a mut dyn FnMut(&'static str, u64, u64);

#[derive(Serialize, Deserialize)]
struct State {
    version: u32,
    game: Listing,
    /// The executables, all to come.
    late: Vec<String>,
    languages: Option<String>,
    /// SHA3 of each file packed so far, in hex.
    digests: Vec<(String, String)>,
}

/// `inner` without `hidden`, `eboot.bin` a stand-in when that is.
struct View {
    inner: Box<dyn SourceTree>,
    files: Vec<SourceFile>,
    stand_in: bool,
}

impl View {
    fn new(inner: Box<dyn SourceTree>, hidden: &HashSet<String>) -> Self {
        let mut files: Vec<SourceFile> = (inner.files().iter())
            .filter(|f| !hidden.contains(&f.path) && !LAYOUT.contains(&f.path.as_str()))
            .cloned()
            .collect();
        let stand_in = hidden.contains(EBOOT);
        if stand_in {
            files.push(SourceFile {
                path: EBOOT.into(),
                size: STAND_IN.len() as u64,
            });
            files.sort_by(|a, b| a.path.cmp(&b.path));
        }
        Self {
            inner,
            files,
            stand_in,
        }
    }

    /// The builder asks for the tables by name, listed or not.
    fn lists(&self, path: &str) -> ps5upload_fpkg::Result<()> {
        match LAYOUT.contains(&path) {
            true => Err(ps5upload_fpkg::Error::Format(format!("{path} is left out"))),
            false => Ok(()),
        }
    }
}

impl SourceTree for View {
    fn files(&self) -> &[SourceFile] {
        &self.files
    }
    fn empty_dirs(&self) -> &[String] {
        self.inner.empty_dirs()
    }
    fn read(&mut self, path: &str) -> ps5upload_fpkg::Result<Vec<u8>> {
        self.lists(path)?;
        match self.stand_in && path == EBOOT {
            true => Ok(STAND_IN.to_vec()),
            false => self.inner.read(path),
        }
    }
    fn read_range(
        &mut self,
        path: &str,
        offset: u64,
        len: usize,
    ) -> ps5upload_fpkg::Result<Vec<u8>> {
        self.lists(path)?;
        if self.stand_in && path == EBOOT {
            let from = STAND_IN.len().min(offset as usize);
            return Ok(STAND_IN[from..STAND_IN.len().min(from.saturating_add(len))].to_vec());
        }
        self.inner.read_range(path, offset, len)
    }
    fn describe(&self) -> String {
        "a running PS5 game".into()
    }
}

fn is_self(head: &[u8]) -> bool {
    head == SELF || head == SELF_PS5
}

fn executable_name(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    p == EBOOT
        || [".prx", ".sprx", ".self", ".elf"]
            .iter()
            .any(|e| p.ends_with(e))
}

/// The game at `mount` without the files `skip` lists (paths in it, one a line), under those of
/// `loose`. The skipped ones were never installed: reading one can hang the console.
fn open(mount: &Path, loose: &Path, skip: Option<&Path>) -> anyhow::Result<(Listing, Laid)> {
    let image = ps5upload_fpkg::source::FolderSource::open(mount)
        .with_context(|| mount.display().to_string())?;
    let mut list = listing(&image);
    if let Some(skip) = skip {
        let text = std::fs::read_to_string(skip).with_context(|| skip.display().to_string())?;
        let out: HashSet<&str> = text.lines().collect();
        list.files.retain(|(path, _)| !out.contains(path.as_str()));
    }
    let laid = Laid::new(&list, Some(Box::new(image)), loose)?;
    Ok((list, laid))
}

/// The folder's executables, by what is in them.
fn executables(tree: &mut Laid) -> anyhow::Result<Vec<String>> {
    let mut paths: Vec<String> = tree.ours.keys().cloned().collect();
    paths.sort();
    let mut out = Vec::new();
    for path in paths {
        let head = tree.read_range(&path, 0, 4)?;
        if is_self(&head) || head == crate::sdk::ELF {
            out.push(path);
        }
    }
    Ok(out)
}

fn request(part: &Path, languages: Option<&str>) -> BuildRequest {
    let dir = part.parent().unwrap_or(Path::new("."));
    let mut request = BuildRequest::production(dir, dir);
    request.language = languages.map(str::to_string);
    request.level = ps5upload_fpkg::kraken::Level::Fast;
    request
}

/// The game's title and trophy bindings: a retail package holds them encrypted, the console's
/// `appmeta` has them plain. Encrypted ones make a package whose trophies can't work.
fn bindings(tree: &mut dyn SourceTree) -> anyhow::Result<()> {
    for f in tree.files().to_vec() {
        let want: &[u8] = match f.path.rsplit('/').next() {
            Some("nptitle.dat") => b"NPTD",
            Some("npbind.dat") => &[0xD2, 0x94, 0xA0, 0x18],
            _ => continue,
        };
        if f.path.starts_with("sce_sys/") && tree.read_range(&f.path, 0, 4)? != want {
            bail!("{} is still encrypted", f.path);
        }
    }
    Ok(())
}

/// The package's title, title id and what stops it.
fn check(tree: &mut dyn SourceTree) -> anyhow::Result<(crate::preflight::GameInfo, bool)> {
    let (info, mut findings) = crate::preflight::input(tree);
    let (more, _, ampr) = crate::package::source_findings(tree, &info);
    findings.extend(more);
    if !findings.is_empty() {
        bail!("{}", findings.join("; "));
    }
    Ok((info, ampr))
}

/// `sample`: check a sample of what was written, not all of it.
#[allow(clippy::too_many_arguments)]
fn write(
    prepared: &Prepared,
    tree: Box<dyn SourceTree>,
    out: &mut File,
    part: &Path,
    sample: bool,
    what: [&'static str; 2],
    progress: Report,
    cancel: &AtomicBool,
) -> anyhow::Result<BuildReport> {
    let stage = std::cell::Cell::new(what[0]);
    let mut bytes = |done: u64, of: u64| progress(stage.get(), done, of);
    let mut stages = |s: Stage| {
        if s == Stage::Verify {
            stage.set(what[1]);
        }
    };
    let mut control = BuildControl {
        bytes: Some(&mut bytes),
        cancel: Some(cancel),
        stage: Some(&mut stages),
        sample: match sample {
            true => Some(crate::verify::fresh_seed()?),
            false => None,
        },
        ..BuildControl::default()
    };
    let mut tree = crate::prefetch::Prefetch::with_window(tree, 4 << 20)?;
    Ok(build::write_package(
        prepared,
        &mut tree,
        out,
        part,
        &mut |_| {},
        &mut control,
    )?)
}

fn create(part: &Path) -> anyhow::Result<File> {
    File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(part)
        .with_context(|| part.display().to_string())
}

fn hex(b: &[u8; 32]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Option<[u8; 32]> {
    let mut out = [0; 32];
    if s.len() != 64 || !s.is_ascii() {
        return None;
    }
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

/// Packs the running game at `mount` but its executables into `part` (made anew) and writes `state`
/// last. `loose` holds its whole `sce_sys` and every executable, encrypted or not; `languages` as
/// `ConvertRequest::playgo_languages`.
#[allow(clippy::too_many_arguments)]
pub fn begin(
    mount: &Path,
    loose: &Path,
    skip: Option<&Path>,
    languages: Option<&str>,
    part: &Path,
    state: &Path,
    log: &mut dyn FnMut(String),
    progress: Report,
    cancel: &AtomicBool,
) -> anyhow::Result<()> {
    let _ = std::fs::remove_file(state);
    let (game, mut laid) = open(mount, loose, skip)?;
    let late = executables(&mut laid)?;
    if !late.iter().any(|p| p == EBOOT) {
        bail!("the dump's folder holds no eboot.bin");
    }
    if let Some(f) = (laid.files().iter())
        .find(|f| executable_name(&f.path) && f.size > 0 && !laid.ours.contains_key(&f.path))
    {
        bail!("{} is not in the dump's folder", f.path);
    }
    let hidden: HashSet<String> = late.iter().cloned().collect();
    let mut tree: Box<dyn SourceTree> = Box::new(View::new(Box::new(laid), &hidden));
    let (_, _) = check(tree.as_mut())?;
    bindings(tree.as_mut())?;
    if languages.is_none()
        && let Some(hint) = crate::languages::missing_voices(tree.as_mut())
    {
        log(hint);
    }
    let request = request(part, languages);
    let mut control = BuildControl {
        cancel: Some(cancel),
        ..BuildControl::default()
    };
    let prepared = build::prepare(tree.as_mut(), &request, &mut control)?;
    let mut out = create(part)?;
    let what = ["Packing the game", "Checking a sample"];
    let made = write(
        &prepared, tree, &mut out, part, true, what, progress, cancel,
    )?;
    let kept = State {
        version: 1,
        game,
        late,
        languages: languages.map(str::to_string),
        digests: (made.file_digests.iter())
            .map(|(p, d)| (p.clone(), hex(d)))
            .collect(),
    };
    let tmp = state.with_extension("tmp");
    let mut file = File::create(&tmp).with_context(|| tmp.display().to_string())?;
    serde_json::to_writer(std::io::BufWriter::new(&mut file), &kept)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&tmp, state)?;
    Ok(())
}

/// Adds the executables from `loose`, decrypted by then, to what [`begin`] left in `part`, checks
/// all of the package and gives it its name in `dir`. `state` goes when `part` can't be begun from
/// again; an executable that is still encrypted ends it before that.
pub fn finish(
    loose: &Path,
    part: &Path,
    state: &Path,
    dir: &Path,
    log: &mut dyn FnMut(String),
    progress: Report,
    cancel: &AtomicBool,
) -> anyhow::Result<Finished> {
    let read = File::open(state).with_context(|| state.display().to_string())?;
    let kept: State = serde_json::from_reader(std::io::BufReader::new(read))
        .with_context(|| state.display().to_string())?;
    if kept.version != 1 {
        bail!("another version of this program began the package");
    }
    let base = Arc::new(PatchBase::open(part)?);
    let digests = (kept.digests.iter())
        .map(|(p, d)| Some((p.clone(), unhex(d)?)))
        .collect::<Option<HashMap<_, _>>>()
        .context("the state file is damaged")?;
    let mut laid = Laid::new(
        &kept.game,
        Some(Box::new(FpkgSource::open(part, None)?)),
        loose,
    )?;
    let ours: HashSet<String> = laid.ours.keys().cloned().collect();
    // By content: the game loads what was encrypted, whatever it is called.
    let mut plain = Vec::new();
    for path in &kept.late {
        if !laid.ours.contains_key(path) {
            bail!("{path} is gone from the dump's folder");
        }
        if laid.read_range(path, 0, 4)? == crate::sdk::ELF {
            plain.push(path.clone());
        }
    }
    let (mut tree, signed, refused) = crate::fself::Signed::of(Box::new(laid), plain);
    if let Some((path, why)) = refused.into_iter().next() {
        bail!("can't sign {path}: {why}");
    }
    log(format!("signed {} executables", signed.len()));
    for path in &kept.late {
        if encrypted(&tree.read_range(path, 0, 4096)?).unwrap_or(true) {
            bail!("{path} is not decrypted");
        }
    }
    let mut tree: Box<dyn SourceTree> = Box::new(View::new(Box::new(tree), &HashSet::new()));
    let (info, ampr) = check(tree.as_mut())?;
    bindings(tree.as_mut())?;
    let mut request = request(part, kept.languages.as_deref());
    request.imports_ampr = Some(ampr);
    // What was put right in the folder since goes in anew too.
    let mut changed: HashSet<String> = kept.late.iter().cloned().collect();
    for (path, digest) in &digests {
        if ours.contains(path)
            && !changed.contains(path)
            && ps5upload_fpkg::crypto::sha3(&tree.read(path)?) != *digest
        {
            changed.insert(path.clone());
        }
    }
    request.delta = Some(Arc::new(base.in_place(changed, digests)?));
    let mut control = BuildControl {
        cancel: Some(cancel),
        ..BuildControl::default()
    };
    let prepared = build::prepare(tree.as_mut(), &request, &mut control)?;
    // As they are packed: the builder mends what it knows of in a signed one.
    let mut late = Vec::new();
    for path in &kept.late {
        let size = (prepared.manifest().iter())
            .find(|e| e.path == *path)
            .with_context(|| format!("{path} is not packed"))?
            .size;
        let digest = sha3_of(size, |at, len| {
            prepared.read_range(tree.as_mut(), path, at, len)
        })
        .with_context(|| path.clone())?;
        late.push((path, size, digest));
    }

    let mut out = File::options()
        .read(true)
        .write(true)
        .open(part)
        .with_context(|| part.display().to_string())?;
    // From here on `part` is no package until it is the finished one.
    std::fs::remove_file(state)?;
    out.set_len(BLOCK + base.image_len)?;
    let what = ["Adding the executables", "Checking the package"];
    let made = write(
        &prepared, tree, &mut out, part, false, what, progress, cancel,
    )?;
    drop(out);
    compare(&prepared, &made, part, &late)?;

    let id = info.title_id.as_deref().unwrap_or(&made.content_id);
    let title = (info.param_json.as_ref())
        .and_then(crate::inspect::title_name)
        .unwrap_or_default();
    let path = dir.join(file_name(&title, id, None));
    std::fs::rename(part, &path).with_context(|| path.display().to_string())?;
    Ok(Finished {
        path,
        size: made.size,
    })
}

/// The SHA3 of a file of any size: an executable can be larger than a whole read may be.
fn sha3_of(
    size: u64,
    mut read: impl FnMut(u64, usize) -> ps5upload_fpkg::Result<Vec<u8>>,
) -> anyhow::Result<[u8; 32]> {
    const CHUNK: u64 = 8 << 20;
    let (mut sum, mut at) = (Sha3_256::new(), 0);
    while at < size {
        let bytes = read(at, CHUNK.min(size - at) as usize)?;
        if bytes.is_empty() {
            bail!("it ends at {at} of {size} bytes");
        }
        sum.update(&bytes);
        at += bytes.len() as u64;
    }
    Ok(sum.finalize().into())
}

/// The package holds the files it was prepared for, and the executables read back as they went in
/// (its blocks were all checked already).
fn compare(
    prepared: &Prepared,
    made: &BuildReport,
    part: &Path,
    late: &[(&String, u64, [u8; 32])],
) -> anyhow::Result<()> {
    let mut back = FpkgSource::open(part, None)?;
    back.drop_playgo_tables();
    let mut want: Vec<(&str, u64)> = (prepared.manifest().iter())
        .chain(prepared.container_only())
        .map(|e| (e.path.as_str(), e.size))
        .collect();
    want.sort();
    let mut got: Vec<(&str, u64)> = (back.files().iter())
        .map(|f| (f.path.as_str(), f.size))
        .collect();
    got.sort();
    if got != want {
        let odd = (want.iter().find(|w| !got.contains(w)))
            .or_else(|| got.iter().find(|g| !want.contains(g)));
        bail!(
            "the package read back with other files than were written ({})",
            odd.map_or("one twice", |o| o.0)
        );
    }
    let written: HashMap<&str, &[u8; 32]> = (made.file_digests.iter())
        .map(|(p, d)| (p.as_str(), d))
        .collect();
    for (path, size, digest) in late {
        let read = sha3_of(*size, |at, len| back.read_range(path, at, len))
            .with_context(|| path.to_string())?;
        if read != *digest || written.get(path.as_str()) != Some(&digest) {
            let repaired = (prepared.manifest().iter())
                .any(|e| e.path == **path && e.origin != build::Origin::Source);
            bail!("{path} read back otherwise than it was written (mended: {repaired})");
        }
    }
    Ok(())
}

/// Packs a mounted DLC of a PS5 game into `dir`, named by its content id. `loose` holds what the
/// mount lacks of `sce_sys`. A DLC with an encrypted executable is refused.
pub fn addon(
    mount: &Path,
    loose: &Path,
    part: &Path,
    dir: &Path,
    key: Option<[u8; 16]>,
    progress: Report,
    cancel: &AtomicBool,
) -> anyhow::Result<Finished> {
    let (_, mut laid) = open(mount, loose, None)?;
    for f in laid.files().to_vec() {
        if f.size >= 4
            && is_self(&laid.read_range(&f.path, 0, 4)?)
            && encrypted(&laid.read_range(&f.path, 0, 4096)?).unwrap_or(true)
        {
            bail!("{} is encrypted", f.path);
        }
    }
    if laid.files().iter().any(|f| f.path == EBOOT) {
        bail!("it has an eboot.bin, which a DLC has not");
    }
    let mut tree: Box<dyn SourceTree> = Box::new(View::new(Box::new(laid), &HashSet::new()));
    build_addon(tree.as_mut())?;
    pack_addon(tree, part, dir, (key, false), progress, cancel)
}

/// A tree of one generated `param.json`.
struct Alone(Vec<SourceFile>, Vec<u8>);

impl SourceTree for Alone {
    fn files(&self) -> &[SourceFile] {
        &self.0
    }
    fn read(&mut self, path: &str) -> ps5upload_fpkg::Result<Vec<u8>> {
        match path == self.0[0].path {
            true => Ok(self.1.clone()),
            false => Err(ps5upload_fpkg::Error::Format(format!(
                "{path} is not in it"
            ))),
        }
    }
    fn describe(&self) -> String {
        "a DLC without files".into()
    }
}

/// Writes `<content id>.pkg` into `dir`: a DLC of a PS5 game that holds no files and only unlocks
/// what the game has, as `dlc::package` makes of a `[PSAL]` entry. A game that asks for the DLC's
/// entitlement key `key` takes no package without it, and one that looks for an unlock-only DLC
/// takes none that is not: `unlock_only` is what Sony's is (`PSAL`, and not `PSAC`). Never replaces a
/// file.
pub fn licence(
    content_id: &str,
    title: &str,
    key: Option<[u8; 16]>,
    unlock_only: bool,
    dir: &Path,
) -> anyhow::Result<Finished> {
    if crate::dlc::content_id_of(content_id).as_deref() != Some(content_id) {
        bail!("{content_id} is not a content id");
    }
    let path = dir.join(format!("{content_id}.pkg"));
    if path.exists() {
        bail!("{} is there already", path.display());
    }
    let param = crate::dlc::generated_param(content_id, title)?;
    let file = SourceFile {
        path: "sce_sys/param.json".into(),
        size: param.len() as u64,
    };
    let part = dir.join(format!("{content_id}.pkg.part"));
    let quiet = &mut |_: &'static str, _: u64, _: u64| {};
    let tree = Box::new(Alone(vec![file], param));
    let made = pack_addon(
        tree,
        &part,
        dir,
        (key, unlock_only),
        quiet,
        &AtomicBool::new(false),
    );
    if made.is_err() {
        let _ = std::fs::remove_file(&part);
    }
    made
}

fn build_addon(tree: &mut dyn SourceTree) -> anyhow::Result<()> {
    let (info, _) = check(tree)?;
    let param = info.param_json.unwrap_or_default();
    // Either makes it a game's package.
    if let Some(key) = ["applicationCategoryType", "applicationDrmType"]
        .into_iter()
        .find(|k| param.get(k).is_some())
    {
        bail!("its param.json has {key}, which a game's has, not a DLC's");
    }
    Ok(())
}

fn pack_addon(
    mut tree: Box<dyn SourceTree>,
    part: &Path,
    dir: &Path,
    (key, unlock_only): (Option<[u8; 16]>, bool),
    progress: Report,
    cancel: &AtomicBool,
) -> anyhow::Result<Finished> {
    let mut control = BuildControl {
        cancel: Some(cancel),
        ..BuildControl::default()
    };
    let mut request = request(part, None);
    request.entitlement_key = key;
    request.unlock_only = unlock_only;
    let prepared = build::prepare(tree.as_mut(), &request, &mut control)?;
    let mut out = create(part)?;
    let what = ["Packing DLC", "Checking the DLC"];
    let made = write(
        &prepared, tree, &mut out, part, false, what, progress, cancel,
    )?;
    drop(out);
    compare(&prepared, &made, part, &[])?;
    let path = dir.join(format!("{}.pkg", made.content_id));
    std::fs::rename(part, &path).with_context(|| path.display().to_string())?;
    Ok(Finished {
        path,
        size: made.size,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ps5upload_fpkg::{PkgFile, cnt, fih};

    fn put(root: &Path, rel: &str, bytes: &[u8]) {
        let path = root.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes).unwrap();
    }

    fn locked(len: usize) -> Vec<u8> {
        let mut b = vec![0xA5; len];
        b[..4].copy_from_slice(&SELF);
        b[24..26].copy_from_slice(&1u16.to_le_bytes());
        b[32] = 2;
        b
    }

    fn data(seed: u32, len: usize) -> Vec<u8> {
        let mut x = seed.wrapping_mul(2_654_435_761) | 1;
        (0..len)
            .map(|i| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                if i % 4096 < 2048 {
                    x as u8
                } else {
                    (i / 512) as u8
                }
            })
            .collect()
    }

    const PARAM: &[u8] = br#"{"applicationCategoryType":0,"contentId":"UP0000-PPSA01234_00-TESTTESTTESTTEST","contentVersion":"01.002.000","titleId":"PPSA01234","localizedParameters":{"defaultLanguage":"en-US","en-US":{"titleName":"Test: Game"}}}"#;

    #[test]
    fn a_running_ps5_game_becomes_a_package() {
        let dir = crate::test_dir("ps5-parts");
        let (mount, loose) = (dir.join("mount"), dir.join("loose"));
        let (part, state) = (dir.join("package.part"), dir.join("package.state"));
        let big = data(1, 3 << 20);
        for i in 0..20 {
            put(&mount, &format!("data/n{i:02}.bin"), &data(i + 2, 200_000));
        }
        put(&mount, "data/big.bin", &big);
        put(&mount, "data/never.bin", b"never installed");
        put(&mount, "data/empty.bin", b"");
        std::fs::create_dir_all(mount.join("data/none")).unwrap();
        for root in [&mount, &loose] {
            put(root, "eboot.bin", &locked(5000));
            let mut other = locked(9000);
            other[..4].copy_from_slice(&SELF_PS5);
            put(root, "sce_module/libc.prx", &other);
            put(root, "data/plugin.dat", &locked(7000));
        }
        let (title, bind) = ("sce_sys/nptitle.dat", "sce_sys/trophy2/npbind.dat");
        put(&loose, title, b"NPTD first");
        put(&loose, bind, &[0x5A; 532]);
        put(&loose, "sce_sys/param.json", PARAM);
        put(&loose, "sce_sys/icon0.png", b"\x89PNG not really");
        let scenario =
            br#"{"chunkDefaultLanguage":"en-US","chunkSupportedLanguages":["en-US","fr-FR"]}"#;
        put(&loose, "sce_sys/playgo-scenario.json", scenario);
        put(
            &loose,
            "sce_sys/playgo-chunkdefs.xml",
            br#"<chunks><chunk id="5"/></chunks>"#,
        );
        let skip = dir.join("skip");
        std::fs::write(&skip, "data/never.bin\n").unwrap();

        let cancel = AtomicBool::new(false);
        let (log, quiet) = (
            &mut |_: String| {},
            &mut |_: &'static str, _: u64, _: u64| {},
        );
        let why = begin(
            &mount, &loose, None, None, &part, &state, log, quiet, &cancel,
        );
        assert!(why.err().unwrap().to_string().contains("npbind.dat is"));
        put(&loose, bind, b"\xD2\x94\xA0\x18 plain");
        begin(
            &mount,
            &loose,
            Some(&skip),
            None,
            &part,
            &state,
            log,
            quiet,
            &cancel,
        )
        .unwrap();
        let begun = std::fs::read(&part).unwrap();
        // Not decrypted: nothing is touched, so it can go on from there.
        let why = finish(&loose, &part, &state, &dir, log, quiet, &cancel);
        assert!(why.err().unwrap().to_string().contains("is not decrypted"));
        assert!(state.exists() && std::fs::read(&part).unwrap() == begun);

        for rel in ["eboot.bin", "sce_module/libc.prx", "data/plugin.dat"] {
            put(&loose, rel, &crate::fself::tests::elf(0xFE10));
        }
        put(&loose, title, b"NPTD later");
        // The game is closed by then.
        std::fs::remove_dir_all(&mount).unwrap();
        let made = finish(&loose, &part, &state, &dir, log, quiet, &cancel).unwrap();
        assert_eq!(
            made.path.file_name().unwrap(),
            "[Test Game]-[PPSA01234].pkg"
        );
        assert!(!part.exists() && !state.exists());
        let whole = std::fs::read(&made.path).unwrap();
        assert_eq!(whole.len() as u64, made.size);
        let image = u32::from_le_bytes(begun[0x90..0x94].try_into().unwrap()) as usize;
        let at = BLOCK as usize;
        assert!(whole[at..at + image * at] == begun[at..at + image * at]);

        let mut pkg = FpkgSource::open(&made.path, None).unwrap();
        assert_eq!(pkg.read("data/big.bin").unwrap(), big);
        assert_eq!(pkg.read(title).unwrap(), b"NPTD later");
        for i in 0..20 {
            let path = format!("data/n{i:02}.bin");
            assert!(pkg.read(&path).unwrap() == data(i + 2, 200_000), "{path}");
        }
        assert!(!pkg.files().iter().any(|f| f.path == "data/never.bin"));
        for path in ["eboot.bin", "sce_module/libc.prx", "data/plugin.dat"] {
            let head = pkg.read(path).unwrap();
            assert_eq!(encrypted(&head), Some(false), "{path}");
        }
        let table = pkg.read("sce_sys/playgo-chunk.dat").unwrap();
        assert!(u16::from_le_bytes([table[10], table[11]]) >= 6);
        let json = pkg.read("sce_sys/playgo-scenario.json").unwrap();
        let json: serde_json::Value = serde_json::from_slice(&json).unwrap();
        assert_eq!(
            json["chunkSupportedLanguages"],
            serde_json::json!(["en-US", "fr-FR"])
        );
        assert!(!crate::inspect(&made.path).unwrap().patch);

        // A retail game has all of the layout's tables, which must not shape the package.
        let mut file = PkgFile::open(&made.path).unwrap();
        let head = file.read_at(0, fih::HEADER_LEN).unwrap();
        let c = cnt::read(&mut file, fih::parse(&head).unwrap().cnt_offset).unwrap();
        for (id, name) in [
            (cnt::ids::PLAYGO_CHUNK, "chunk.dat"),
            (cnt::ids::PLAYGO_HASH_TABLE, "hash-table.dat"),
            (cnt::ids::PLAYGO_FICM, "ficm.dat"),
            (cnt::ids::PLAYGO_SCENARIO_JSON, "scenario.json"),
        ] {
            let bytes = c.payload(c.entry(id).unwrap());
            put(&loose, &format!("sce_sys/playgo-{name}"), bytes);
        }
        for i in 0..20 {
            let path = format!("data/n{i:02}.bin");
            put(&mount, &path, &pkg.read(&path).unwrap());
        }
        for rel in ["eboot.bin", "sce_module/libc.prx", "data/plugin.dat"] {
            put(&mount, rel, &locked(5000));
            put(&loose, rel, &locked(5000));
        }
        begin(
            &mount, &loose, None, None, &part, &state, log, quiet, &cancel,
        )
        .unwrap();
        let flags = PatchBase::open(&part).unwrap().content_flags;
        assert_eq!(flags & 0x0800_0000, 0);
        for rel in ["eboot.bin", "sce_module/libc.prx", "data/plugin.dat"] {
            put(&loose, rel, &crate::fself::tests::elf(0xFE10));
        }
        let made = finish(&loose, &part, &state, &dir, log, quiet, &cancel).unwrap();
        let mut pkg = FpkgSource::open(&made.path, None).unwrap();
        assert!(pkg.read("data/n07.bin").unwrap() == data(9, 200_000));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Minecraft's has 325 MB.
    #[test]
    fn an_executable_over_a_whole_read_is_packed() {
        let dir = crate::test_dir("ps5-parts-large");
        let (mount, loose) = (dir.join("mount"), dir.join("loose"));
        let (part, state) = (dir.join("package.part"), dir.join("package.state"));
        put(&mount, "data/a.bin", &data(1, 200_000));
        for root in [&mount, &loose] {
            put(root, "eboot.bin", &locked(5000));
        }
        put(&loose, "sce_sys/param.json", PARAM);
        put(&loose, "sce_sys/icon0.png", b"\x89PNG not really");
        let cancel = AtomicBool::new(false);
        let (log, quiet) = (
            &mut |_: String| {},
            &mut |_: &'static str, _: u64, _: u64| {},
        );
        begin(
            &mount, &loose, None, None, &part, &state, log, quiet, &cancel,
        )
        .unwrap();

        let mut elf = crate::fself::tests::elf(0xFE10);
        let whole = ps5_dump_forge_fpkg::MAX_WHOLE_READ;
        while elf.len() as u64 <= whole {
            let mut block = [0u8; 4096];
            block[..8].copy_from_slice(&(elf.len() as u64).to_le_bytes());
            elf.extend_from_slice(&block);
        }
        // The first segment, a PT_LOAD at 0x1000, reaches to the end.
        let size = elf.len() as u64 - 0x1000;
        elf[0x60..0x68].copy_from_slice(&size.to_le_bytes());
        elf[0x68..0x70].copy_from_slice(&size.to_le_bytes());
        put(&loose, "eboot.bin", &elf);

        let made = finish(&loose, &part, &state, &dir, log, quiet, &cancel).unwrap();
        let pkg = FpkgSource::open(&made.path, None).unwrap();
        let eboot = pkg.files().iter().find(|f| f.path == "eboot.bin").unwrap();
        assert!(eboot.size > whole);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_mounted_ps5_dlc_becomes_a_package() {
        let dir = crate::test_dir("ps5-parts-dlc");
        let (mount, loose, part) = (dir.join("mount"), dir.join("loose"), dir.join("dlc.part"));
        let cancel = AtomicBool::new(false);
        let quiet = &mut |_: &'static str, _: u64, _: u64| {};
        put(&mount, "maps/a.bin", &data(9, 500_000));
        put(&loose, "sce_sys/param.json", br#"{"contentId":"UP0000-PPSA01234_00-TESTDLC000000001","contentVersion":"01.000.000","titleId":"PPSA01234","localizedParameters":{"defaultLanguage":"en-US","en-US":{"titleName":"Maps"}}}"#);
        let made = addon(&mount, &loose, &part, &dir, None, quiet, &cancel).unwrap();
        let name = made.path.file_name().unwrap();
        assert_eq!(name, "UP0000-PPSA01234_00-TESTDLC000000001.pkg");
        let (id, name) = ("UP0000-PPSA01234_00-COSTUME000000001", "Costume: \"A\"");
        let one = licence(id, name, Some([7; 16]), true, &dir).unwrap();
        assert_eq!(one.path, dir.join(format!("{id}.pkg")));
        let mut pkg = FpkgSource::open(&one.path, None).unwrap();
        let param = pkg.read("sce_sys/param.json").unwrap();
        let param: serde_json::Value = serde_json::from_slice(&param).unwrap();
        assert_eq!(param["contentId"], id);
        assert_eq!(param["localizedParameters"]["en-US"]["titleName"], name);
        let seen = crate::inspect(&one.path).unwrap();
        assert!(seen.additional_content);
        assert_eq!(seen.entitlement_key, Some("07".repeat(16)));
        let licence_of = |p: &Path| crate::package::dlc_licence(p);
        assert_eq!(licence_of(&one.path), Some(([7; 16], true)));
        assert_eq!(licence_of(&made.path), Some(([0; 16], false)));
        assert!(licence(id, name, None, true, &dir).is_err());
        assert!(licence("../x", name, None, true, &dir).is_err());

        let mut pkg = FpkgSource::open(&made.path, None).unwrap();
        assert!(pkg.read("maps/a.bin").unwrap() == data(9, 500_000));
        put(&mount, "lib.prx", &locked(5000));
        assert!(addon(&mount, &loose, &part, &dir, None, quiet, &cancel).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
