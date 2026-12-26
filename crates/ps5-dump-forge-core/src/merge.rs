//! An update dumped as a folder merged into its game (a folder or image): a PS5 game's here, a PS4 one's in
//! `ps4::open_merged`; and [`beside`], the update folder a dumper left next to the game.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use ps5upload_fpkg::source::{SourceFile, SourceTree};
use ps5upload_pkg::kind::version_cmp;

use crate::convert::{Kind, SourceStamp, open_source, preflight_failed, refuse_interrupted_edit};
use crate::delete::{FolderListing, ReadSource};
use crate::jobs::Ctx;
use crate::{ConvertRequest, preflight};

/// The game's files, each one the update carries (in any letter case) replaced by its copy, the new ones added.
struct Merged {
    game: Box<dyn SourceTree>,
    update: Box<dyn SourceTree>,
    files: Vec<SourceFile>,
    empty_dirs: Vec<String>,
    /// Listed path -> its path in the update; any other is the game's.
    from_update: HashMap<String, String>,
}

impl Merged {
    fn new(game: Box<dyn SourceTree>, update: Box<dyn SourceTree>) -> (Self, usize, usize) {
        let mut files = game.files().to_vec();
        let mut index: HashMap<String, usize> = (files.iter().enumerate())
            .map(|(i, f)| (f.path.to_ascii_lowercase(), i))
            .collect();
        // Each folder as first spelled, the game first: two spellings of one don't fit an image.
        let mut dirs = HashMap::new();
        for f in game.files() {
            spell_dirs(&f.path, &mut dirs);
        }
        for d in game.empty_dirs() {
            spell_dirs(&format!("{d}/"), &mut dirs);
        }
        let mut from_update = HashMap::new();
        let (mut replaced, mut added) = (0, 0);
        for f in update.files() {
            let path = match index.get(&f.path.to_ascii_lowercase()) {
                Some(&i) => {
                    files[i].size = f.size;
                    replaced += 1;
                    files[i].path.clone()
                }
                None => {
                    let path = spell_dirs(&f.path, &mut dirs);
                    index.insert(path.to_ascii_lowercase(), files.len());
                    files.push(SourceFile {
                        path: path.clone(),
                        size: f.size,
                    });
                    added += 1;
                    path
                }
            };
            from_update.insert(path, f.path.clone());
        }
        files.sort_by(|a, b| a.path.cmp(&b.path));
        let mut empty = game.empty_dirs().to_vec();
        for d in update.empty_dirs() {
            if !empty.iter().any(|e| e.eq_ignore_ascii_case(d)) {
                let path = spell_dirs(&format!("{d}/"), &mut dirs);
                empty.push(path.trim_end_matches('/').to_string());
            }
        }
        // A folder empty on one side may hold files or folders of the other.
        let mut used = HashSet::new();
        for path in files.iter().map(|f| &f.path).chain(&empty) {
            let path = path.to_ascii_lowercase();
            used.extend(path.match_indices('/').map(|(i, _)| path[..i].to_string()));
        }
        empty.retain(|d| !used.contains(&d.to_ascii_lowercase()));
        let merged = Self {
            game,
            update,
            files,
            empty_dirs: empty,
            from_update,
        };
        (merged, replaced, added)
    }

    fn side<'a>(&'a mut self, path: &'a str) -> (&'a mut dyn SourceTree, &'a str) {
        match self.from_update.get(path) {
            Some(own) => (self.update.as_mut(), own),
            None => (self.game.as_mut(), path),
        }
    }
}

/// `path` with its folders as `dirs` spells them (lowercase -> spelling); one not there yet is added.
fn spell_dirs(path: &str, dirs: &mut HashMap<String, String>) -> String {
    let mut out = String::new();
    let mut rest = path;
    while let Some((name, tail)) = rest.split_once('/') {
        out.push_str(name);
        out = dirs.entry(out.to_ascii_lowercase()).or_insert(out).clone();
        out.push('/');
        rest = tail;
    }
    out + rest
}

impl SourceTree for Merged {
    fn release(&mut self) {
        self.game.release();
        self.update.release();
    }
    fn files(&self) -> &[SourceFile] {
        &self.files
    }
    fn empty_dirs(&self) -> &[String] {
        &self.empty_dirs
    }
    fn read(&mut self, path: &str) -> ps5upload_fpkg::Result<Vec<u8>> {
        let (tree, path) = self.side(path);
        tree.read(path)
    }
    fn read_range(
        &mut self,
        path: &str,
        offset: u64,
        len: usize,
    ) -> ps5upload_fpkg::Result<Vec<u8>> {
        let (tree, path) = self.side(path);
        tree.read_range(path, offset, len)
    }
    fn describe(&self) -> String {
        format!(
            "{} with its update {} merged in",
            self.game.describe(),
            self.update.describe()
        )
    }
}

/// Why `req`'s output or its two sides don't go together, before anything is opened.
pub(crate) fn refuse_nested(req: &ConvertRequest, game: &Path) -> anyhow::Result<()> {
    if let (Ok(game), Ok(update)) = (game.canonicalize(), req.source.canonicalize())
        && (game.starts_with(&update) || update.starts_with(&game))
    {
        return Err(preflight_failed(vec![
            "the update and its game are the same folder or one is inside the other".into(),
        ]));
    }
    // The source's own check covers only the update.
    if game.is_dir() && !crate::net::is_network(&req.output) {
        let findings = preflight::output(game, &preflight::output_path(&req.output)?, req.format);
        if !findings.is_empty() {
            return Err(preflight_failed(findings));
        }
    }
    Ok(())
}

/// The stamp of an update and its game; a folder has none of its own (its files are checked as they are read).
pub(crate) fn stamp(update: &Path, kind: Kind, game: &Path) -> anyhow::Result<SourceStamp> {
    let stamp = SourceStamp::take(update, kind)?;
    match game.is_dir() {
        true => Ok(stamp),
        false => stamp.with_parts(&[game.to_path_buf()]),
    }
}

/// One side of a merge opened; with `delete_source` what is read of it is recorded, to be deleted after the job.
pub(crate) fn open_side(
    req: &ConvertRequest,
    path: &Path,
    kind: Kind,
    ctx: &Ctx,
) -> anyhow::Result<Box<dyn SourceTree>> {
    if !req.delete_source {
        return open_source(path, kind, ctx.cancel);
    }
    let (tree, read) = match kind {
        Kind::Folder => {
            let (tree, listing) = FolderListing::open(path, ctx.cancel)?;
            (tree, ReadSource::Folder(path.to_path_buf(), listing))
        }
        _ => {
            // Stamped before the open.
            let stamp = SourceStamp::take(path, kind)?;
            let tree = open_source(path, kind, ctx.cancel)?;
            (tree, ReadSource::File(stamp))
        }
    };
    ctx.read.borrow_mut().push(read);
    Ok(tree)
}

/// The PS5 update folder `req.source` merged into `game`, a folder or image.
pub(crate) fn open_ps5(
    req: &ConvertRequest,
    game: &Path,
    ctx: &Ctx,
) -> anyhow::Result<(Box<dyn SourceTree>, SourceStamp)> {
    let update = &req.source;
    ctx.log(format!(
        "merge: {} into {}",
        update.display(),
        game.display()
    ));
    let refused = |why: String| Err(preflight_failed(vec![why]));
    let kind = Kind::of(game)?;
    if matches!(kind, Kind::Pkg | Kind::Archive(_)) {
        return refused("a PS5 update folder is merged into its game's folder or image".into());
    }
    refuse_interrupted_edit(game, kind)?;
    let stamp = stamp(update, Kind::Folder, game)?;
    // The update first, as the job deletes them.
    let update = open_side(req, update, Kind::Folder, ctx)?;
    let mut trees = [open_side(req, game, kind, ctx)?, update];
    let mut facts = Vec::new();
    for (tree, what) in trees.iter_mut().zip(["game", "update"]) {
        // A loose file over a packed one: the runtime would still read the pack's old copy.
        if (tree.files().iter()).any(|f| {
            [ps5_dump_forge_lz4::MANIFEST, crate::zstd_pack::PACK_INDEX]
                .iter()
                .any(|p| f.path.eq_ignore_ascii_case(p))
        }) {
            return refused(format!(
                "the {what} holds LZ4 or zstd packs: unpack it into a folder first, then merge"
            ));
        }
        let info = preflight::input(tree.as_mut()).0;
        let version = (info.param_json.as_ref())
            .and_then(|p| p.get("contentVersion")?.as_str())
            .map(str::to_string);
        match (info.title_id, version) {
            (Some(id), Some(v)) if id.starts_with("PPSA") => facts.push((id, v)),
            _ => {
                return refused(format!(
                    "the {what} has no sce_sys/param.json with a PS5 title id and contentVersion"
                ));
            }
        }
    }
    let ((id, old), (update_id, new)) = (&facts[0], &facts[1]);
    if id != update_id {
        return refused(format!(
            "the update is for {update_id}, and the game is {id}"
        ));
    }
    if version_cmp(new, old) != std::cmp::Ordering::Greater {
        return refused(format!(
            "the update ({new}) isn't newer than the game ({old}): the game already has it, or a later one"
        ));
    }
    let [game, update] = trees;
    let (merged, replaced, added) = Merged::new(game, update);
    ctx.log(format!(
        "merge: {id} {old} -> {new}, {replaced} replaced, {added} added"
    ));
    Ok((Box::new(merged), stamp))
}

/// The newest update folder beside `game` (`<title id>-patch...`, as dumpers name it) that is for `title_id` and
/// newer than `version`; its `param.sfo` or `param.json` decides, the name only picks candidates.
pub(crate) fn beside(game: &Path, title_id: &str, version: &str, ps4: bool) -> Option<PathBuf> {
    let prefix = format!("{title_id}-patch").to_ascii_lowercase();
    let game = std::path::absolute(game).ok()?;
    let named = |name: &std::ffi::OsStr| {
        name.to_str()
            .is_some_and(|n| n.to_ascii_lowercase().starts_with(&prefix))
    };
    if named(game.file_name()?) {
        return None;
    }
    let mut best: Option<(String, PathBuf)> = None;
    for entry in std::fs::read_dir(game.parent()?).ok()?.flatten() {
        // Not a link: `file_type` doesn't follow one.
        if !named(&entry.file_name()) || !entry.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        let path = entry.path();
        let Ok(info) = crate::inspect::game_info(&path, None) else {
            continue;
        };
        let new = (info.param_json.as_ref())
            .and_then(|p| p.get("contentVersion")?.as_str())
            .unwrap_or_default()
            .to_string();
        let newer = |than: &str| version_cmp(&new, than) == std::cmp::Ordering::Greater;
        if info.title_id.as_deref() == Some(title_id)
            && crate::ps4::is_update(&path) == ps4
            && newer(version)
            && best.as_ref().is_none_or(|(v, _)| newer(v))
        {
            best = Some((new, path));
        }
    }
    best.map(|(_, path)| path)
}
