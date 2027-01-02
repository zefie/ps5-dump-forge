//! A PS4 package made in two parts while its game is dumped, for ps5-app-dumper: a 14.xx console
//! decrypts a game's executables only once the game is closed, and its files can be read only while
//! it runs. [`begin`] packs the running game's image (and its update's over it) without what a loose
//! folder beside it holds: `sce_sys` and the executables, still encrypted. [`finish`] adds those from
//! the same folders, decrypted by then. What it needs of `begin` is in a state file, so a console
//! that went down in between can go on (`ps4_pkg_write::begin`, `finish`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

use anyhow::{Context, bail};
use ps5upload_fpkg::ps4_merge::Ps4Merged;
use ps5upload_fpkg::ps4_pkg_write::{self as write, Step};
use ps5upload_fpkg::source::{SourceFile, SourceTree};
use serde::{Deserialize, Serialize};

pub(crate) const SELF: [u8; 4] = [0x4F, 0x15, 0x3D, 0x1D];
/// The other magic a PS5 title's executables have; the header is laid out alike.
pub(crate) const SELF_PS5: [u8; 4] = [0x54, 0x14, 0xF5, 0xEE];
/// zlib as Build's "Balanced".
const LEVEL: u32 = 6;

/// A game or its update: its unencrypted `pfs_image.dat` while it runs, and its loose folder.
pub struct Half {
    pub image: PathBuf,
    pub loose: PathBuf,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Listing {
    pub(crate) files: Vec<(String, u64)>,
    pub(crate) empty_dirs: Vec<String>,
}

#[derive(Serialize, Deserialize)]
struct State {
    version: u32,
    game: Listing,
    update: Option<Listing>,
    stash: write::Stash,
}

/// An image's files with a folder's over them. Without the image only the folder's can be read.
pub(crate) struct Laid {
    image: Option<Box<dyn SourceTree>>,
    loose: Box<dyn SourceTree>,
    files: Vec<SourceFile>,
    empty_dirs: Vec<String>,
    /// A listed path -> the folder's.
    pub(crate) ours: HashMap<String, String>,
}

impl Laid {
    pub(crate) fn new(
        listing: &Listing,
        image: Option<Box<dyn SourceTree>>,
        loose: &Path,
    ) -> anyhow::Result<Self> {
        let loose = ps5upload_fpkg::source::FolderSource::open(loose)
            .with_context(|| loose.display().to_string())?;
        let mut files: Vec<SourceFile> = (listing.files.iter())
            .map(|(path, size)| SourceFile {
                path: path.clone(),
                size: *size,
            })
            .collect();
        let at: HashMap<String, usize> = (files.iter().enumerate())
            .map(|(i, f)| (f.path.to_ascii_lowercase(), i))
            .collect();
        let mut ours = HashMap::new();
        for f in loose.files() {
            match at.get(&f.path.to_ascii_lowercase()) {
                Some(&i) => {
                    files[i].size = f.size;
                    ours.insert(files[i].path.clone(), f.path.clone());
                }
                None => {
                    files.push(f.clone());
                    ours.insert(f.path.clone(), f.path.clone());
                }
            }
        }
        files.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(Self {
            image,
            loose: Box::new(loose),
            files,
            empty_dirs: listing.empty_dirs.clone(),
            ours,
        })
    }
}

impl SourceTree for Laid {
    fn files(&self) -> &[SourceFile] {
        &self.files
    }
    fn empty_dirs(&self) -> &[String] {
        &self.empty_dirs
    }
    fn read(&mut self, path: &str) -> ps5upload_fpkg::Result<Vec<u8>> {
        match (self.ours.get(path), &mut self.image) {
            (Some(p), _) => self.loose.read(p),
            (None, Some(image)) => image.read(path),
            (None, None) => Err(gone(path)),
        }
    }
    fn read_range(
        &mut self,
        path: &str,
        offset: u64,
        len: usize,
    ) -> ps5upload_fpkg::Result<Vec<u8>> {
        match (self.ours.get(path), &mut self.image) {
            (Some(p), _) => self.loose.read_range(p, offset, len),
            (None, Some(image)) => image.read_range(path, offset, len),
            (None, None) => Err(gone(path)),
        }
    }
    fn describe(&self) -> String {
        "a running PS4 game".into()
    }
}

fn gone(path: &str) -> ps5upload_fpkg::Error {
    ps5upload_fpkg::Error::Format(format!(
        "{path} is neither in the package nor in the dump's folder"
    ))
}

fn merged(game: Laid, update: Option<Laid>) -> anyhow::Result<Box<dyn SourceTree>> {
    Ok(match update {
        Some(update) => Box::new(Ps4Merged::new(Box::new(game), Box::new(update))?),
        None => Box::new(game),
    })
}

pub(crate) fn listing(image: &dyn SourceTree) -> Listing {
    Listing {
        files: (image.files().iter())
            .map(|f| (f.path.clone(), f.size))
            .collect(),
        empty_dirs: image.empty_dirs().to_vec(),
    }
}

fn open_half(half: &Half) -> anyhow::Result<(Listing, Laid)> {
    let name = half.image.display().to_string();
    let file = File::open(&half.image).with_context(|| name.clone())?;
    let image = ps5upload_fpkg::pfs_source::open(Box::new(file), name)?;
    let listing = listing(image.as_ref());
    let laid = Laid::new(&listing, Some(image), &half.loose)?;
    Ok((listing, laid))
}

/// [`begin`] for an update that stays a package of its own, over one of its game.
pub fn begin_update(
    update: &Half,
    part: &Path,
    state: &Path,
    progress: &mut dyn FnMut(u64, u64),
    cancel: &AtomicBool,
) -> anyhow::Result<()> {
    start(update, None, true, part, state, progress, cancel)
}

/// Packs everything but the executables into `part` (made anew) and writes `state` last.
pub fn begin(
    game: &Half,
    update: Option<&Half>,
    part: &Path,
    state: &Path,
    progress: &mut dyn FnMut(u64, u64),
    cancel: &AtomicBool,
) -> anyhow::Result<()> {
    start(game, update, false, part, state, progress, cancel)
}

fn start(
    game: &Half,
    update: Option<&Half>,
    alone: bool,
    part: &Path,
    state: &Path,
    progress: &mut dyn FnMut(u64, u64),
    cancel: &AtomicBool,
) -> anyhow::Result<()> {
    let _ = std::fs::remove_file(state);
    let (game_list, game) = open_half(game)?;
    let update = update.map(open_half).transpose()?;
    let mut loose: HashSet<String> = (game.ours.keys()).map(|p| p.to_ascii_lowercase()).collect();
    if let Some((_, u)) = &update {
        loose.extend(u.ours.keys().map(|p| p.to_ascii_lowercase()));
    }
    let (update_list, update) = update.unzip();
    let mut tree = merged(game, update)?;
    let base = match alone {
        true => Some(write::Base::later(&content_id(tree.as_mut())?)),
        false => match write::refusal(tree.as_mut()) {
            Some(why) => bail!(why),
            None => None,
        },
    };
    // Decrypted and signed they have other sizes: a compressed one grows, never eightfold.
    let mut late = BTreeMap::new();
    for f in tree.files().to_vec() {
        if !loose.contains(&f.path.to_ascii_lowercase()) {
            continue;
        }
        let head = tree.read_range(&f.path, 0, 4)?;
        if head == SELF || head == crate::sdk::ELF {
            late.insert(f.path, f.size.saturating_mul(8).saturating_add(1 << 20));
        }
    }
    // An update may change data alone.
    if late.is_empty() && !alone {
        bail!("the dump's folder holds no executable");
    }
    let mut out = File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(part)
        .with_context(|| part.display().to_string())?;
    let options = write::Options {
        zlib_level: LEVEL,
        base,
        ..Default::default()
    };
    let stash = write::begin(
        tree.as_mut(),
        &mut out,
        &options,
        &late,
        &mut |_, done, of| progress(done, of),
        cancel,
    )?;
    let made = State {
        version: 1,
        game: game_list,
        update: update_list,
        stash,
    };
    let tmp = state.with_extension("tmp");
    let mut file = File::create(&tmp).with_context(|| tmp.display().to_string())?;
    serde_json::to_writer(std::io::BufWriter::new(&mut file), &made)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&tmp, state)?;
    Ok(())
}

fn app_version(tree: &mut dyn SourceTree) -> anyhow::Result<String> {
    let bytes = ps5upload_fpkg::source::read_small(
        tree,
        "sce_sys/param.sfo",
        ps5upload_fpkg::source::MAX_PARAM_BYTES,
    )?;
    let version = (ps5upload_pkg::sfo_params(&bytes).ok())
        .and_then(|p| ps5upload_fpkg::ps4_pkg::sfo_text(&p, "APP_VER"))
        .unwrap_or_default();
    Ok((version.chars())
        .filter(|c| c.is_ascii_digit() || *c == '.')
        .collect())
}

fn content_id(tree: &mut dyn SourceTree) -> anyhow::Result<String> {
    let bytes = ps5upload_fpkg::source::read_small(
        tree,
        "sce_sys/param.sfo",
        ps5upload_fpkg::source::MAX_PARAM_BYTES,
    )?;
    ps5upload_pkg::sfo_params(&bytes)
        .ok()
        .and_then(|p| ps5upload_fpkg::ps4_pkg::sfo_text(&p, "CONTENT_ID"))
        .context("its param.sfo has no CONTENT_ID")
}

/// Whether one of a SELF's segments is encrypted (a fake-signed one has none); `None`: not a SELF.
pub(crate) fn encrypted(head: &[u8]) -> Option<bool> {
    let head = (head.strip_prefix(&SELF)).or_else(|| head.strip_prefix(&SELF_PS5))?;
    let count = u16::from_le_bytes(head.get(20..22)?.try_into().ok()?) as usize;
    Some(count == 0 || (0..count).any(|i| head.get(28 + i * 32).is_none_or(|b| b & 2 != 0)))
}

/// `[Title]-[CUSA01234].pkg`, as Build names one; an update's has its `version` behind it.
pub(crate) fn file_name(title: &str, title_id: &str, version: Option<&str>) -> String {
    let title: String = (title.chars())
        .filter(|c| !c.is_control() && !"<>:\"/\\|?*™®©".contains(*c))
        .collect();
    let title: String = title.split_whitespace().collect::<Vec<_>>().join(" ");
    let version = version.map_or_else(String::new, |v| format!("-[v{v}]"));
    match title.trim_matches([' ', '.']) {
        "" => format!("[{title_id}]{version}.pkg"),
        t => format!(
            "[{}]-[{title_id}]{version}.pkg",
            t.chars().take(80).collect::<String>()
        ),
    }
}

/// What [`finish`] made.
pub struct Finished {
    pub path: PathBuf,
    pub size: u64,
}

/// Adds the executables from the loose folders to what [`begin`] left in `part`, checks the package
/// by reading all of it back and gives it its name in `dir`. `state` goes when `part` can't be
/// begun from again. An executable that is still encrypted ends it before anything is changed.
/// `base`: the finished package of the game, for an update that was begun on its own (`game` then).
#[allow(clippy::too_many_arguments)]
pub fn finish(
    game: &Path,
    update: Option<&Path>,
    part: &Path,
    state: &Path,
    dir: &Path,
    base: Option<&Path>,
    log: &mut dyn FnMut(String),
    progress: &mut dyn FnMut(&'static str, u64, u64),
    cancel: &AtomicBool,
) -> anyhow::Result<Finished> {
    let read = File::open(state).with_context(|| state.display().to_string())?;
    let kept: State = serde_json::from_reader(std::io::BufReader::new(read))
        .with_context(|| state.display().to_string())?;
    if kept.version != 1 {
        bail!("another version of this program began the package");
    }
    let game = Laid::new(&kept.game, None, game)?;
    let update = match (&kept.update, update) {
        (Some(list), Some(loose)) => Some(Laid::new(list, None, loose)?),
        (None, None) => None,
        _ => bail!("the package was begun with another set of folders"),
    };
    let mut tree = merged(game, update)?;
    // By content: the game loads what was encrypted, whatever it is called.
    let mut plain = Vec::new();
    for path in kept.stash.late.keys() {
        if tree.read_range(path, 0, 4)? == crate::sdk::ELF {
            plain.push(path.clone());
        }
    }
    let (mut tree, signed, refused) = crate::fself::Signed::of(tree, plain);
    if let Some((path, why)) = refused.into_iter().next() {
        bail!("can't sign {path}: {why}");
    }
    log(format!("signed {} executables", signed.len()));
    for path in kept.stash.late.keys() {
        let head = tree.read_range(path, 0, 4096)?;
        if encrypted(&head).unwrap_or(true) {
            bail!("{path} is not decrypted");
        }
    }
    let version = match base {
        Some(_) => Some(app_version(&mut tree)?),
        None => None,
    };
    let mut out = File::options()
        .read(true)
        .write(true)
        .open(part)
        .with_context(|| part.display().to_string())?;
    let written = write::finish(
        &mut tree,
        &mut out,
        &kept.stash,
        base.map(write::Base::read).transpose()?,
        &mut || Ok(std::fs::remove_file(state)?),
        &mut |step, done, of| {
            let what = match step {
                Step::Write => "Adding the executables",
                Step::Hash => "Checking the package",
            };
            progress(what, done, of);
        },
        cancel,
    )?;
    drop(out);
    // Every block was read and found as it was signed: what is left to see is that they unpack.
    let small = std::cell::Cell::new(512u64 << 20);
    write::read_back_some(
        part,
        &written,
        &|f| {
            let late = (kept.stash.late.keys()).any(|p| p.eq_ignore_ascii_case(&f.path));
            let left = small.get().checked_sub(f.size);
            if let (false, Some(left)) = (late, left) {
                small.set(left);
            }
            late || left.is_some()
        },
        &mut |done, of| progress("Unpacking a part to check", done, of),
        cancel,
    )?;
    let id = written.title_id.as_deref().unwrap_or(&written.content_id);
    let title = written.title.as_deref().unwrap_or_default();
    let path = dir.join(file_name(title, id, version.as_deref()));
    std::fs::rename(part, &path).with_context(|| path.display().to_string())?;
    Ok(Finished {
        path,
        size: written.size,
    })
}

/// Makes the package of an update by itself, from its dumped folder or anything else that holds its
/// files, over the finished package `base` of its game. Unsigned executables are signed.
pub fn update(
    source: &Path,
    base: &Path,
    dir: &Path,
    progress: &mut dyn FnMut(&'static str, u64, u64),
    cancel: &AtomicBool,
) -> anyhow::Result<Finished> {
    let tree = ps5upload_fpkg::source::open(source)?;
    let (mut tree, _, refused) = crate::fself::Signed::new(tree);
    if let Some((path, why)) = refused.into_iter().next() {
        bail!("can't sign {path}: {why}");
    }
    let options = write::Options {
        zlib_level: LEVEL,
        base: Some(write::Base::read(base)?),
        ..Default::default()
    };
    let part = dir.join(format!("update-{}.part", std::process::id()));
    let mut out = File::options()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&part)
        .with_context(|| part.display().to_string())?;
    let mut make = || -> anyhow::Result<Finished> {
        let version = app_version(&mut tree)?;
        let written = write::write(
            &mut tree,
            &mut out,
            &options,
            &mut |_, done, of| progress("Packing the update", done, of),
            cancel,
        )?;
        write::read_back(
            &part,
            &written,
            &mut |done, of| progress("Checking the update", done, of),
            cancel,
        )?;
        let id = written.title_id.as_deref().unwrap_or(&written.content_id);
        let title = written.title.as_deref().unwrap_or_default();
        let path = dir.join(file_name(title, id, Some(&version)));
        if path.exists() {
            bail!("{} is there already", path.display());
        }
        std::fs::rename(&part, &path)?;
        Ok(Finished {
            path,
            size: written.size,
        })
    };
    let made = make();
    if made.is_err() {
        let _ = std::fs::remove_file(&part);
    }
    made
}

/// A tree of files made here.
struct Made(Vec<SourceFile>, Vec<Vec<u8>>);

impl SourceTree for Made {
    fn files(&self) -> &[SourceFile] {
        &self.0
    }
    fn read(&mut self, path: &str) -> ps5upload_fpkg::Result<Vec<u8>> {
        match self.0.iter().position(|f| f.path == path) {
            Some(i) => Ok(self.1[i].clone()),
            None => Err(ps5upload_fpkg::Error::Format(format!(
                "{path} is not in it"
            ))),
        }
    }
    fn describe(&self) -> String {
        "a DLC without files".into()
    }
}

/// Writes `<content id>.pkg` into `dir`: a DLC of a PS4 game that holds no files and only unlocks
/// what the game has, with its entitlement key if it has one. Never replaces a file.
///
/// It is the package of a DLC with files, of one that says what it is. Sony's type for these (AL,
/// `write::write_licence`) installs on a PS5 as well, but the console then tells the game that it
/// is still being downloaded (status 2), where its account does not own the DLC; this one is
/// installed (4). Seen on 14.10 with made-up DLC of Sonic Mania.
pub fn licence(
    content_id: &str,
    title: &str,
    key: Option<[u8; 16]>,
    dir: &Path,
) -> anyhow::Result<Finished> {
    if crate::dlc::content_id_of(content_id).as_deref() != Some(content_id) {
        bail!("{content_id} is not a content id");
    }
    let path = dir.join(format!("{content_id}.pkg"));
    if path.exists() {
        bail!("{} is there already", path.display());
    }
    // As much as the 128 bytes of TITLE take, with their end mark.
    let mut fits = title.len().min(127);
    while !title.is_char_boundary(fits) {
        fits -= 1;
    }
    let info = format!("c_date={}", write::today());
    let sfo = write::param_sfo(&[
        ("ATTRIBUTE", write::SfoField::Number(0)),
        ("CATEGORY", write::SfoField::Text("ac", 4)),
        ("CONTENT_ID", write::SfoField::Text(content_id, 48)),
        ("FORMAT", write::SfoField::Text("obs", 4)),
        ("PUBTOOLINFO", write::SfoField::Text(&info, 0x200)),
        ("PUBTOOLVER", write::SfoField::Number(0x0289_0000)),
        ("TITLE", write::SfoField::Text(&title[..fits], 128)),
        ("TITLE_ID", write::SfoField::Text(&content_id[7..16], 12)),
        ("VERSION", write::SfoField::Text("01.00", 8)),
    ])?;
    let note = b"This DLC holds no files, it unlocks what the game has.\n".to_vec();
    let held = vec![sfo, note];
    let files = (["sce_sys/param.sfo", "unlock.txt"].iter().zip(&held))
        .map(|(path, bytes)| SourceFile {
            path: path.to_string(),
            size: bytes.len() as u64,
        })
        .collect();
    let part = dir.join(format!("{content_id}.pkg.part"));
    let (cancel, quiet) = (
        AtomicBool::new(false),
        &mut |_: &'static str, _: u64, _: u64| {},
    );
    let made = pack_addon(&mut Made(files, held), &part, dir, key, quiet, &cancel);
    if made.is_err() {
        let _ = std::fs::remove_file(&part);
    }
    made
}

/// Packs a mounted DLC of a PS4 game, `mount`, into `dir`, named by its content id. `loose` holds
/// what the mount lacks of `sce_sys`. A DLC with an encrypted executable is refused: nothing here
/// decrypts those. `key` is its entitlement key.
pub fn addon(
    mount: &Path,
    loose: &Path,
    part: &Path,
    dir: &Path,
    key: Option<[u8; 16]>,
    progress: &mut dyn FnMut(&'static str, u64, u64),
    cancel: &AtomicBool,
) -> anyhow::Result<Finished> {
    let image = ps5upload_fpkg::source::FolderSource::open(mount)
        .with_context(|| mount.display().to_string())?;
    let mut tree = Laid::new(&listing(&image), Some(Box::new(image)), loose)?;
    for f in tree.files().to_vec() {
        // Its image holds no sce_sys: that is the container's.
        if f.size < 4 || f.path.starts_with("sce_sys/") {
            continue;
        }
        if tree.read_range(&f.path, 0, 4)? == SELF
            && encrypted(&tree.read_range(&f.path, 0, 4096)?).unwrap_or(true)
        {
            bail!("{} is encrypted", f.path);
        }
    }
    pack_addon(&mut tree, part, dir, key, progress, cancel)
}

fn pack_addon(
    tree: &mut dyn SourceTree,
    part: &Path,
    dir: &Path,
    key: Option<[u8; 16]>,
    progress: &mut dyn FnMut(&'static str, u64, u64),
    cancel: &AtomicBool,
) -> anyhow::Result<Finished> {
    let mut out = File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(part)
        .with_context(|| part.display().to_string())?;
    let options = write::Options {
        zlib_level: LEVEL,
        entitlement_key: key,
        ..Default::default()
    };
    let written = write::write(
        tree,
        &mut out,
        &options,
        &mut |_, done, of| progress("Packing DLC", done, of),
        cancel,
    )?;
    drop(out);
    if written.kind != ps5upload_fpkg::ps4_pkg::Ps4Kind::Addon {
        bail!("its param.sfo is not a DLC's");
    }
    write::read_back(
        part,
        &written,
        &mut |done, of| progress("Checking the DLC", done, of),
        cancel,
    )?;
    let path = dir.join(format!("{}.pkg", written.content_id));
    std::fs::rename(part, &path).with_context(|| path.display().to_string())?;
    Ok(Finished {
        path,
        size: written.size,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ps5upload_fpkg::ps4_pkg_write::{SfoField, param_sfo};

    fn put(root: &Path, rel: &str, bytes: &[u8]) {
        let path = root.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes).unwrap();
    }

    fn sfo(category: &str, version: &str) -> Vec<u8> {
        param_sfo(&[
            ("APP_VER", SfoField::Text(version, 8)),
            ("CATEGORY", SfoField::Text(category, 4)),
            (
                "CONTENT_ID",
                SfoField::Text("UP0000-CUSA01234_00-TESTGAME00000000", 48),
            ),
            ("TITLE", SfoField::Text("Test™: Game", 128)),
            ("TITLE_ID", SfoField::Text("CUSA01234", 12)),
        ])
        .unwrap()
    }

    /// An encrypted SELF of `len` bytes: one segment, its encrypted flag set.
    fn locked(len: usize) -> Vec<u8> {
        let mut b = vec![0xA5; len];
        b[..4].copy_from_slice(&SELF);
        b[24..26].copy_from_slice(&1u16.to_le_bytes());
        b[32] = 2;
        b
    }

    /// The image a console mounts for the game in `src`.
    fn image(dir: &Path, src: &Path, name: &str) -> PathBuf {
        let req: crate::ConvertRequest = serde_json::from_value(serde_json::json!({
            "source": src, "format": "ffpfs", "output": dir.join(format!("{name}.ffpfs"))
        }))
        .unwrap();
        let (cancel, emit) = (
            AtomicBool::new(false),
            Box::new(|_: crate::Event| {}) as Box<dyn Fn(crate::Event) + Send + Sync>,
        );
        let ctx = crate::jobs::Ctx::new(1, &emit, &cancel);
        crate::convert::run(&req, &ctx).unwrap().output
    }

    #[test]
    fn a_mounted_dlc_becomes_a_package() {
        let dir = crate::test_dir("ps4-parts-dlc");
        let (mount, loose, part) = (dir.join("mount"), dir.join("loose"), dir.join("part"));
        let cid = "UP0000-CUSA01234_00-TESTDLC000000001";
        let big: Vec<u8> = (0..200_000u32)
            .flat_map(|i| (i / 9).to_le_bytes())
            .collect();
        put(&mount, "data/map.bin", &big);
        put(&mount, "sce_sys/pfs-version.dat", b"1");
        let params = param_sfo(&[
            ("CATEGORY", SfoField::Text("ac", 4)),
            ("CONTENT_ID", SfoField::Text(cid, 48)),
            ("TITLE", SfoField::Text("Test DLC", 128)),
            ("TITLE_ID", SfoField::Text("CUSA01234", 12)),
        ])
        .unwrap();
        put(&loose, "sce_sys/param.sfo", &params);
        let cancel = AtomicBool::new(false);
        let make = |key: Option<[u8; 16]>| {
            addon(&mount, &loose, &part, &dir, key, &mut |_, _, _| {}, &cancel)
        };
        let key_of = |path: &Path| -> [u8; 16] {
            let mut pkg = crate::ps4::open_pkg(path).unwrap().with_entries();
            pkg.read("sce_sys/license.info").unwrap()[48..64]
                .try_into()
                .unwrap()
        };
        // The entitlement key goes into its licence, and without one zeros do.
        assert_eq!(key_of(&make(None).unwrap().path), [0; 16]);
        let made = make(Some([7; 16])).unwrap();
        assert_eq!(key_of(&made.path), [7; 16]);
        // One without files is packed the same way.
        let id = "UP0000-CUSA01234_00-TESTDLC000000002";
        let only = licence(id, "Hat", Some([9; 16]), &dir).unwrap();
        assert_eq!(key_of(&only.path), [9; 16]);
        let mut pkg = crate::ps4::open_pkg(&only.path).unwrap();
        assert_eq!(pkg.info().kind, ps5upload_fpkg::ps4_pkg::Ps4Kind::Addon);
        assert!(pkg.read("unlock.txt").unwrap().starts_with(b"This DLC"));
        assert!(
            licence(id, "Hat", None, &dir).is_err() && licence("../x", "Hat", None, &dir).is_err()
        );
        let long = licence(
            "UP0000-CUSA01234_00-TESTDLC000000003",
            &"é".repeat(90),
            None,
            &dir,
        );
        assert_eq!(key_of(&long.unwrap().path), [0; 16]);
        assert_eq!(made.path, dir.join(format!("{cid}.pkg")));
        let mut pkg = crate::ps4::open_pkg(&made.path).unwrap();
        assert_eq!(pkg.info().kind, ps5upload_fpkg::ps4_pkg::Ps4Kind::Addon);
        assert_eq!(pkg.read("data/map.bin").unwrap(), big);
        put(&mount, "data/code.dat", &locked(5000));
        let why = format!("{:#}", make(None).err().unwrap());
        assert!(why.contains("data/code.dat is encrypted"), "{why}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_running_game_and_its_update_become_a_package() {
        let dir = crate::test_dir("ps4-parts");
        let elf = crate::fself::tests::elf;
        let big: Vec<u8> = (0..900_000u32)
            .flat_map(|i| (i / 7).to_le_bytes())
            .collect();
        let (game, update) = (dir.join("game"), dir.join("update"));
        for root in [&game, &update] {
            // An image of a bare update isn't made: the folder's param.sfo is the one that counts.
            put(root, "sce_sys/param.sfo", &sfo("gd", "00.01"));
            put(root, "eboot.bin", &locked(5000));
        }
        put(&game, "sce_module/libc.prx", &locked(9000));
        put(&game, "data/overlay.dat", &locked(7000));
        put(&game, "data/big.bin", &big);
        put(&game, "data/old.bin", b"old");
        put(&update, "data/old.bin", b"new and longer");
        put(&update, "data/more.bin", &big[..200_000]);
        let halves: Vec<Half> = [
            ("game", &game, sfo("gd", "01.00")),
            ("update", &update, sfo("gp", "01.02")),
        ]
        .iter()
        .map(|(name, src, params)| {
            let loose = dir.join(format!("{name}-loose"));
            put(&loose, "sce_sys/param.sfo", params);
            put(&loose, "sce_sys/trophy/trophy00.trp", b"trophies");
            put(&loose, "eboot.bin", &locked(5000));
            if *name == "game" {
                // The console's file system may spell it another way.
                put(&loose, "sce_module/LIBC.prx", &locked(9000));
                // An executable by no usual name.
                put(&loose, "data/overlay.dat", &locked(7000));
            }
            Half {
                image: image(&dir, src, name),
                loose,
            }
        })
        .collect();
        let (part, state) = (
            dir.join("CUSA01234.fpkg-part"),
            dir.join("CUSA01234.fpkg-state"),
        );
        let cancel = AtomicBool::new(false);
        begin(
            &halves[0],
            Some(&halves[1]),
            &part,
            &state,
            &mut |_, _| {},
            &cancel,
        )
        .unwrap();
        // The game is closed: its image is gone.
        for h in &halves {
            std::fs::remove_file(&h.image).unwrap();
        }
        let end = || {
            finish(
                &halves[0].loose,
                Some(&halves[1].loose),
                &part,
                &state,
                &dir,
                None,
                &mut |_| {},
                &mut |_, _, _| {},
                &cancel,
            )
        };
        let why = format!("{:#}", end().err().unwrap());
        assert!(why.contains("is not decrypted"), "{why}");
        put(&halves[0].loose, "sce_module/LIBC.prx", &elf(0xFE18));
        put(&halves[0].loose, "data/overlay.dat", &elf(0xFE18));
        put(&halves[0].loose, "eboot.bin", &elf(0xFE10));
        // The update's eboot.bin is the one that counts.
        assert!(end().is_err() && state.exists());
        put(&halves[1].loose, "eboot.bin", &elf(0xFE00));
        let made = end().unwrap();
        assert_eq!(
            made.path.file_name().unwrap(),
            "[Test Game]-[CUSA01234].pkg"
        );
        assert!(!part.exists() && !state.exists());

        let mut pkg = crate::ps4::open_pkg(&made.path).unwrap();
        assert_eq!(pkg.info().kind, ps5upload_fpkg::ps4_pkg::Ps4Kind::Game);
        assert_eq!(pkg.read("data/big.bin").unwrap(), big);
        assert_eq!(pkg.read("data/old.bin").unwrap(), b"new and longer");
        assert_eq!(pkg.read("data/more.bin").unwrap(), &big[..200_000]);
        assert_eq!(
            pkg.read("sce_sys/trophy/trophy00.trp").unwrap(),
            b"trophies"
        );
        for path in ["eboot.bin", "sce_module/libc.prx", "data/overlay.dat"] {
            let head = pkg.read(path).unwrap();
            assert_eq!(encrypted(&head), Some(false), "{path}");
        }
        let params = ps5upload_pkg::sfo_params(&pkg.read("sce_sys/param.sfo").unwrap()).unwrap();
        assert_eq!(
            ps5upload_fpkg::ps4_pkg::sfo_text(&params, "APP_VER").unwrap(),
            "01.02"
        );
        // The update as a package of its own, over that of the game.
        put(&halves[1].loose, "sce_sys/app/playgo-chunk.dat", &[4; 416]);
        for h in &halves {
            put(&h.loose, "eboot.bin", &locked(5000));
        }
        put(&halves[0].loose, "sce_module/LIBC.prx", &locked(9000));
        put(&halves[0].loose, "data/overlay.dat", &locked(7000));
        let halves: Vec<Half> = (halves.iter().zip(["game", "update"]))
            .map(|(h, name)| Half {
                image: image(&dir, &dir.join(name), &format!("{name}-again")),
                loose: h.loose.clone(),
            })
            .collect();
        let (part2, state2) = (dir.join("update.part"), dir.join("update.state"));
        let quiet = &mut |_: u64, _: u64| {};
        begin(&halves[0], None, &part, &state, quiet, &cancel).unwrap();
        begin_update(&halves[1], &part2, &state2, quiet, &cancel).unwrap();
        put(&halves[0].loose, "sce_module/LIBC.prx", &elf(0xFE18));
        put(&halves[0].loose, "data/overlay.dat", &elf(0xFE18));
        for h in &halves {
            put(&h.loose, "eboot.bin", &elf(0xFE10));
        }
        let end = |loose: &Path, part: &Path, state: &Path, base: Option<&Path>| {
            let (log, progress) = (&mut |_| {}, &mut |_, _, _| {});
            finish(loose, None, part, state, &dir, base, log, progress, &cancel)
        };
        let game = end(&halves[0].loose, &part, &state, None).unwrap();
        let made = end(&halves[1].loose, &part2, &state2, Some(&game.path)).unwrap();
        let name = made.path.file_name().unwrap();
        assert_eq!(name, "[Test Game]-[CUSA01234]-[v01.02].pkg");
        let mut pkg = crate::ps4::open_pkg(&made.path).unwrap();
        assert_eq!(pkg.info().kind, ps5upload_fpkg::ps4_pkg::Ps4Kind::Patch);
        assert_eq!(pkg.read("data/more.bin").unwrap(), &big[..200_000]);
        assert!(!pkg.files().iter().any(|f| f.path == "data/big.bin"));
        // The same from a folder, by hand.
        std::fs::remove_file(&made.path).unwrap();
        for (rel, bytes) in [("data/more.bin", &big[..200_000]), ("data/old.bin", b"new")] {
            put(&halves[1].loose, rel, bytes);
        }
        let by_hand = update_alone(&halves[1].loose, &game.path, &dir, &cancel).unwrap();
        assert_eq!(by_hand.path, made.path);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn update_alone(
        folder: &Path,
        base: &Path,
        dir: &Path,
        cancel: &AtomicBool,
    ) -> anyhow::Result<Finished> {
        super::update(folder, base, dir, &mut |_, _, _| {}, cancel)
    }
}
