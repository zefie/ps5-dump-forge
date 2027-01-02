//! A PS4 fake package written from a PS4 game: its folder, an image of it, a PS4 package read
//! back, or a game with its update merged in, so the console's package installer (and the
//! etaHEN / ShadowMount+ installers) can install it.
//!
//! The bytes are those maxton/LibOrbisPkg (LGPL-3.0, `6434772`) `PkgTool pkg_build` writes for
//! the project its `pkg_makegp4` would extract from the same game, as fthdgn-gh/Alembic
//! (GPL-3.0-or-later) ports them in `src/core/fpkg_ps4_build.cpp` and `fpkg_ps4_pfs.cpp`, which
//! this module follows (from `PKG/PkgBuilder.cs`, `PKG/PkgWriter.cs`, `PKG/Entry.cs`,
//! `PFS/PFSBuilder.cs`, `PFS/FlatPathTable.cs`, `PFS/PFSCWriter.cs`, `Rif/*.cs`,
//! `PlayGo/ChunkDat.cs`, `PlayGo/Manifest.cs`, `SFO/ParamSfo.cs`, `Util/Crypto.cs`):
//!
//! - a container header (`\x7FCNT`, signed under `PkgPublicKeys[3]`), its entries from 0x2000:
//!   the keys, the image key wrapped under the fake key, digests, names, the PlayGo files, a
//!   debug licence, `param.sfo` (its `PUBTOOLINFO` and `PUBTOOLVER` rewritten), every file
//!   directly in `sce_sys` that has an entry name (`icon0.png`, `pic1.png`, `nptitle.dat`...),
//!   and a game's trophy sets (`trophy/trophyNN.trp`);
//! - from the next 512 KiB on, an outer PFS of 64 KiB blocks, signed and encrypted (AES-XTS per
//!   4 KiB sector) with keys from the content ID and the all-zero passcode, its seed all zeros;
//! - its one file, `pfs_image.dat`: a version-6 PFSC whose blocks are stored (or zlib where that
//!   saves 5%, [`Options::zlib_level`]), around an unsigned PFS of every other file of the game
//!   (a `keystone` made when it has none).
//!
//! Differences from LibOrbisPkg, each where its bytes would be wrong: a directory whose entries
//! spill into another block (LibOrbisPkg moves an entry that would end in a block's last 280
//! bytes to the next block, but sizes the folder by the entries alone) is sized to hold them;
//! only the top `sce_sys` gives entries (LibOrbisPkg also leaves out of the image entry-named
//! files of any folder named `sce_sys`); the licence a game already has is kept (Alembic's
//! choice); a game's trophy sets are entries, as in Sony's packages (LibOrbisPkg leaves them in
//! the image, where the console doesn't look: registering the trophies then fails with
//! 0x80551626 or NP-103284-8 and the game is closed at launch); the chunks, scenarios and labels
//! of the game's own `playgo-chunk.dat` are kept (LibOrbisPkg always writes one chunk, and a game
//! waits for the chunks it expects); a dumper's extra `trophy00.trp` is left out
//! ([`extra_trophy`]). Where none applies, the package is LibOrbisPkg's byte for byte (tests).
//!
//! An add-on with files (CATEGORY `ac`, LibOrbisPkg's `pkg_ps4_ac_data`) is written too: type AC,
//! no PlayGo entries, no keystone, no least image size, and always a debug licence, which carries
//! the entitlement key of the licence it had (else zeros).
//!
//! Otherwise only a game (CATEGORY `gd`). An update (`gp`) is refused: LibOrbisPkg's own project check
//! refuses one, Alembic writes none, and real updates differ (another content type, PlayGo
//! files, delta info), so nothing here could be checked against a writer that is known to
//! work; a game merged with its update is a game, and packages as one.
//!
//! Streamed: the game's files are read once, block by block, signed and encrypted on every core
//! and written in place; what stays in memory grows with the number of files and blocks (36
//! bytes of signature per 64 KiB), never with the game's size. Each file's SHA-256 is taken on
//! the way, so [`read_back`] can compare the finished package with what went in.
//! Compressed, the blocks are first written past where the data will start, then copied down
//! signed and encrypted once the image's size is known: the file grows with what is written, to
//! about the finished package's size, and never outgrows a stored one.
//!
//! In two parts ([`begin`], [`finish`]), for a console whose games can only be decrypted once
//! they are closed: `begin` compresses every file but the executables, which are laid out last,
//! and returns a [`Stash`] to keep; `finish`, with the executables decrypted, appends them, writes
//! the header and inodes (stored, as only they depend on those files' sizes) and goes on as above.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::sync::atomic::AtomicBool;

use num_bigint::BigUint;
use sha2::{Digest, Sha256};

use crate::crypto::{hmac_sha256, XtsKeys, DEFAULT_PASSCODE};
use crate::ps4_pkg::{package_key, Ps4Kind};
use crate::source::SourceTree;
use crate::workshop;
use crate::xts::Xts;
use crate::{format_err, keys, license, Error, Result};

const BS: u64 = 0x10000;
const SECTOR: u64 = 0x1000;
const BODY_OFFSET: u64 = 0x2000;
const CONTENT_TYPE_GD: u32 = 0x1A;
const CONTENT_TYPE_AC: u32 = 0x1B;
const CONTENT_TYPE_AL: u32 = 0x1C;
const DRM_PS4: u32 = 0xF;
/// Blocks read, signed and encrypted together: 8 MiB.
const BATCH: usize = 128;

fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

fn put16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}
fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_le_bytes());
}
fn put_be16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_be_bytes());
}
fn put_be32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_be_bytes());
}
fn put_be64(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_be_bytes());
}

fn align(v: u64, to: u64) -> u64 {
    v.div_ceil(to) * to
}

// ── .NET's string order ──────────────────────────────────────────────────────────────────────

/// A byte's rank in .NET's default (culture-aware, ICU root) order for ASCII: whitespace, then
/// punctuation and symbols, then digits, then letters ignoring case (Alembic's
/// `unicode::dotnet_compare`, checked there against .NET 10). Other bytes after ASCII.
fn weight(c: u8) -> u32 {
    const ORDER: &[u8] = b" _-,;:!?.'\"()[]{}@*/\\&#%`^+<=>|~$0123456789";
    let c = c.to_ascii_lowercase();
    if c.is_ascii_lowercase() {
        return 100 + u32::from(c - b'a');
    }
    if c != 0 {
        if let Some(i) = ORDER.iter().position(|o| *o == c) {
            return i as u32;
        }
    }
    200 + u32::from(c)
}

/// `String.CompareTo` as LibOrbisPkg sorts names and paths with it: by weight, then the shorter
/// first, then the first lowercase letter first.
pub(crate) fn dotnet_cmp(a: &str, b: &str) -> Ordering {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let n = a.len().min(b.len());
    for i in 0..n {
        let (wa, wb) = (weight(a[i]), weight(b[i]));
        if wa != wb {
            return wa.cmp(&wb);
        }
    }
    if a.len() != b.len() {
        return a.len().cmp(&b.len());
    }
    for i in 0..n {
        let (ua, ub) = (a[i].is_ascii_uppercase(), b[i].is_ascii_uppercase());
        if ua != ub {
            return if ua {
                Ordering::Greater
            } else {
                Ordering::Less
            };
        }
    }
    Ordering::Equal
}

// ── RSA key wrap ─────────────────────────────────────────────────────────────────────────────

/// MT19937 seeded by an array (`init_by_array`), as LibOrbisPkg's `Util/MersenneTwister.cs`.
struct Mt {
    mt: [u32; 624],
    index: usize,
}

impl Mt {
    const N: usize = 624;
    const M: usize = 397;

    fn new(seed: &[u32]) -> Self {
        let mut mt = [0u32; 624];
        mt[0] = 19_650_218;
        for i in 1..Self::N {
            mt[i] = 1_812_433_253u32
                .wrapping_mul(mt[i - 1] ^ (mt[i - 1] >> 30))
                .wrapping_add(i as u32);
        }
        let (mut i, mut j) = (1usize, 0usize);
        for _ in 0..Self::N.max(seed.len()) {
            mt[i] = (mt[i] ^ (mt[i - 1] ^ (mt[i - 1] >> 30)).wrapping_mul(1_664_525))
                .wrapping_add(seed[j])
                .wrapping_add(j as u32);
            i += 1;
            j += 1;
            if i >= Self::N {
                mt[0] = mt[Self::N - 1];
                i = 1;
            }
            if j >= seed.len() {
                j = 0;
            }
        }
        for _ in 0..Self::N - 1 {
            mt[i] = (mt[i] ^ (mt[i - 1] ^ (mt[i - 1] >> 30)).wrapping_mul(1_566_083_941))
                .wrapping_sub(i as u32);
            i += 1;
            if i >= Self::N {
                mt[0] = mt[Self::N - 1];
                i = 1;
            }
        }
        mt[0] = 0x8000_0000;
        Self { mt, index: Self::N }
    }

    fn next(&mut self) -> u32 {
        let (n, m) = (Self::N, Self::M);
        if self.index >= n {
            let mt = &mut self.mt;
            let twist = |a: u32, b: u32, c: u32| {
                let y = (a & 0x8000_0000) | (b & 0x7FFF_FFFF);
                c ^ (y >> 1) ^ if y & 1 != 0 { 0x9908_B0DF } else { 0 }
            };
            for k in 0..n - m {
                mt[k] = twist(mt[k], mt[k + 1], mt[k + m]);
            }
            for k in n - m..n - 1 {
                mt[k] = twist(mt[k], mt[k + 1], mt[k + m - n]);
            }
            mt[n - 1] = twist(mt[n - 1], mt[0], mt[m - 1]);
            self.index = 0;
        }
        let mut x = self.mt[self.index];
        self.index += 1;
        x ^= x >> 11;
        x ^= (x << 7) & 0x9D2C_5680;
        x ^= (x << 15) & 0xEFC6_0000;
        x ^ (x >> 18)
    }
}

/// `Crypto.RSA2048EncryptKey`: EME-PKCS#1 v1.5 encryption whose non-zero padding comes from
/// MT19937 seeded with `SHA256(SHA256(modulus ‖ data))`, so the same input always wraps the same.
pub(crate) fn mt_wrap(modulus: &[u8], data: &[u8]) -> Vec<u8> {
    let size = modulus.len();
    let mut block = vec![0u8; size];
    block[1] = 2;
    let end = size - data.len() - 1;
    let mut seed_in = modulus.to_vec();
    seed_in.extend_from_slice(data);
    let h = sha256(&sha256(&seed_in));
    let words: Vec<u32> = h
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| u32::from_be_bytes(*c))
        .collect();
    let mut rng = Mt::new(&words);
    let mut pos = 2;
    while pos < end {
        let mut w = [0u8; 48];
        for j in 0..12 {
            w[j * 4..j * 4 + 4].copy_from_slice(&rng.next().to_be_bytes());
        }
        for b in sha256(&w) {
            if b != 0 && pos < end {
                block[pos] = b;
                pos += 1;
            }
        }
    }
    block[end + 1..].copy_from_slice(data);
    let n = BigUint::from_bytes_be(modulus);
    let c = BigUint::from_bytes_be(&block)
        .modpow(&BigUint::from(65_537u32), &n)
        .to_bytes_be();
    let mut out = vec![0u8; size];
    out[size - c.len()..].copy_from_slice(&c);
    out
}

pub(crate) fn public_key(i: usize) -> &'static [u8] {
    &keys::PS4_PKG_PUBLIC_MODULI[i * 256..(i + 1) * 256]
}

// ── param.sfo as LibOrbisPkg rewrites it ─────────────────────────────────────────────────────

const SFO_UTF8_SPECIAL: u16 = 0x0004;
const SFO_UTF8: u16 = 0x0204;
const SFO_INTEGER: u16 = 0x0404;

#[derive(Clone)]
struct SfoEntry {
    key: String,
    format: u16,
    text: Vec<u8>,
    number: u32,
    max_length: u32,
}

/// `SFO/ParamSfo.cs`: read, a value set, written back sorted by key in .NET's order.
struct Sfo(Vec<SfoEntry>);

impl Sfo {
    fn read(data: &[u8]) -> Result<Self> {
        let bad = |why: &str| Error::Format(format!("the game's sce_sys/param.sfo {why}"));
        if data.len() < 0x14 || &data[..4] != b"\0PSF" {
            return Err(bad("is not a param.sfo"));
        }
        let le16 = |at: usize| u16::from_le_bytes([data[at], data[at + 1]]);
        let le32 = |at: usize| u32::from_le_bytes(data[at..at + 4].try_into().unwrap());
        let (keys, values, count) = (le32(8) as usize, le32(12) as usize, le32(16) as usize);
        if count > 4096 || 0x14 + count * 16 > data.len() || keys > data.len() {
            return Err(bad("is damaged"));
        }
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let row = 0x14 + i * 16;
            let key_at = keys + le16(row) as usize;
            let format = le16(row + 2);
            let length = le32(row + 4) as usize;
            let max_length = le32(row + 8);
            let value_at = values.saturating_add(le32(row + 12) as usize);
            let key = data
                .get(key_at..)
                .and_then(|k| k.split(|b| *b == 0).next())
                .filter(|_| data[key_at..].contains(&0))
                .ok_or_else(|| bad("is damaged"))?;
            let key = String::from_utf8_lossy(key).into_owned();
            let left = data.len().saturating_sub(value_at);
            let mut e = SfoEntry {
                key,
                format,
                text: Vec::new(),
                number: 0,
                max_length,
            };
            match format {
                SFO_INTEGER => {
                    if left < 4 {
                        return Err(bad("is damaged"));
                    }
                    e.number = le32(value_at);
                    e.max_length = 4;
                }
                SFO_UTF8 | SFO_UTF8_SPECIAL => {
                    let take = if format == SFO_UTF8 {
                        length.saturating_sub(1)
                    } else {
                        length
                    };
                    // A value's slot lies in the file. The slots are added up into the size of
                    // the param.sfo that is written: a damaged one naming a slot of 4 GiB (4096
                    // of them) asked for that much memory, and the engine went down with it.
                    if take > left || max_length as usize > left {
                        return Err(bad("is damaged"));
                    }
                    e.text = data[value_at..value_at + take].to_vec();
                }
                _ => return Err(bad("has a value of a kind LibOrbisPkg can't write")),
            }
            out.push(e);
        }
        Ok(Self(out))
    }

    fn find(&self, key: &str) -> Option<&SfoEntry> {
        self.0.iter().find(|e| e.key == key)
    }

    /// `Value.ToString()`: the text, or `0x%08x` for a number; "" when missing.
    fn display(&self, key: &str) -> String {
        match self.find(key) {
            None => String::new(),
            Some(e) if e.format == SFO_INTEGER => format!("0x{:08x}", e.number),
            Some(e) => String::from_utf8_lossy(&e.text).into_owned(),
        }
    }

    fn set(&mut self, e: SfoEntry) {
        self.0.retain(|v| v.key != e.key);
        self.0.push(e);
    }

    fn write(&self) -> Vec<u8> {
        let mut sorted = self.0.clone();
        sorted.sort_by(|a, b| dotnet_cmp(&a.key, &b.key));
        let key_table = 0x14 + sorted.len() * 16;
        let key_size: usize = sorted.iter().map(|v| v.key.len() + 1).sum();
        let data_size: usize = sorted.iter().map(|v| v.max_length as usize).sum();
        let data_table = align((key_table + key_size) as u64, 4) as usize;
        let mut out = vec![0u8; data_table + data_size];
        // A value longer than its slot grows the file and the next value overwrites, as a
        // MemoryStream does.
        let put = |out: &mut Vec<u8>, at: usize, p: &[u8]| {
            if at + p.len() > out.len() {
                out.resize(at + p.len(), 0);
            }
            out[at..at + p.len()].copy_from_slice(p);
        };
        out[..4].copy_from_slice(b"\0PSF");
        put32(&mut out, 4, 0x101);
        put32(&mut out, 8, key_table as u32);
        put32(&mut out, 12, data_table as u32);
        put32(&mut out, 16, sorted.len() as u32);
        let (mut key_off, mut data_off) = (0usize, 0usize);
        for (i, v) in sorted.iter().enumerate() {
            let bytes = if v.format == SFO_INTEGER {
                v.number.to_le_bytes().to_vec()
            } else {
                let mut b = v.text.clone();
                if v.format == SFO_UTF8 {
                    b.push(0);
                }
                b
            };
            let mut row = [0u8; 16];
            put16(&mut row, 0, key_off as u16);
            put16(&mut row, 2, v.format);
            put32(&mut row, 4, bytes.len() as u32);
            put32(&mut row, 8, v.max_length);
            put32(&mut row, 12, data_off as u32);
            put(&mut out, 0x14 + i * 16, &row);
            let mut key = v.key.as_bytes().to_vec();
            key.push(0);
            put(&mut out, key_table + key_off, &key);
            if !bytes.is_empty() {
                put(&mut out, data_table + data_off, &bytes);
            }
            key_off += v.key.len() + 1;
            data_off += v.max_length as usize;
        }
        out
    }
}

/// One value of a new `param.sfo` ([`param_sfo`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SfoField<'a> {
    /// Text, NUL-terminated, in a slot of this many bytes.
    Text(&'a str, u32),
    Number(u32),
}

/// A new `param.sfo` holding `fields`, sorted by key, each value in a slot of its own size: the
/// bytes LibOrbisPkg's `PkgTool sfo_new` and then `sfo_setentry` for each field write (`--type
/// Utf8` / `Integer`, `--maxsize`). A text longer than its slot is refused.
pub fn param_sfo(fields: &[(&str, SfoField)]) -> Result<Vec<u8>> {
    let mut sfo = Sfo(Vec::new());
    for (key, value) in fields {
        sfo.set(match *value {
            SfoField::Text(text, slot) => {
                if text.len() >= slot as usize {
                    return format_err(format!(
                        "param.sfo {key}: {text:?} does not fit its {slot} bytes"
                    ));
                }
                SfoEntry {
                    key: (*key).to_string(),
                    format: SFO_UTF8,
                    text: text.as_bytes().to_vec(),
                    number: 0,
                    max_length: slot,
                }
            }
            SfoField::Number(number) => SfoEntry {
                key: (*key).to_string(),
                format: SFO_INTEGER,
                text: Vec::new(),
                number,
                max_length: 4,
            },
        });
    }
    Ok(sfo.write())
}

// ── container entry names (PKG/Enums.cs EntryNames) ─────────────────────────────────────────

/// The entry ID of a file directly in `sce_sys`.
fn entry_id_for_name(name: &str) -> Option<u32> {
    const NAMES: [(&str, u32); 27] = [
        ("license.dat", 0x400),
        ("license.info", 0x401),
        ("nptitle.dat", 0x402),
        ("npbind.dat", 0x403),
        ("selfinfo.dat", 0x404),
        ("imageinfo.dat", 0x406),
        ("target-deltainfo.dat", 0x407),
        ("origin-deltainfo.dat", 0x408),
        ("psreserved.dat", 0x409),
        ("param.sfo", 0x1000),
        ("playgo-chunk.dat", 0x1001),
        ("playgo-chunk.sha", 0x1002),
        ("playgo-manifest.xml", 0x1003),
        ("pronunciation.xml", 0x1004),
        ("pronunciation.sig", 0x1005),
        ("pic1.png", 0x1006),
        ("pubtoolinfo.dat", 0x1007),
        ("shareparam.json", 0x100B),
        ("shareoverlayimage.png", 0x100C),
        ("save_data.png", 0x100D),
        ("shareprivacyguardimage.png", 0x100E),
        ("icon0.png", 0x1200),
        ("pic0.png", 0x1220),
        ("snd0.at9", 0x1240),
        ("icon0.dds", 0x1280),
        ("pic0.dds", 0x12A0),
        ("pic1.dds", 0x12C0),
    ];
    if let Some((_, id)) = NAMES.iter().find(|(n, _)| *n == name) {
        return Some(*id);
    }
    // icon0_NN / pic1_NN, .png / .dds, NN 00..30.
    for (prefix, suffix, base) in [
        ("icon0_", ".png", 0x1201),
        ("icon0_", ".dds", 0x1281),
        ("pic1_", ".png", 0x1241),
        ("pic1_", ".dds", 0x12C1),
    ] {
        let Some(nn) = name
            .strip_prefix(prefix)
            .and_then(|r| r.strip_suffix(suffix))
        else {
            continue;
        };
        if nn.len() == 2 && nn.bytes().all(|b| b.is_ascii_digit()) {
            let n: u32 = nn.parse().unwrap_or(99);
            if n < 31 {
                return Some(base + n);
            }
        }
    }
    None
}

/// The entry ID of any path inside `sce_sys`, what `pkg_makegp4` orders a project by.
fn entry_id_for_path(rel: &str) -> Option<u32> {
    if !rel.contains('/') {
        return entry_id_for_name(rel);
    }
    let two = |s: &str| -> Option<u32> {
        (s.len() == 2 && s.bytes().all(|b| b.is_ascii_digit()))
            .then(|| s.parse().ok())
            .flatten()
    };
    match rel {
        "app/playgo-chunk.dat" => return Some(0x1008),
        "app/playgo-chunk.sha" => return Some(0x1009),
        "app/playgo-manifest.xml" => return Some(0x100A),
        "changeinfo/changeinfo.xml" => return Some(0x1260),
        _ => {}
    }
    if let Some(n) = rel
        .strip_prefix("changeinfo/changeinfo_")
        .and_then(|r| r.strip_suffix(".xml"))
        .and_then(two)
    {
        return (n < 31).then_some(0x1261 + n);
    }
    if let Some(n) = rel
        .strip_prefix("trophy/trophy")
        .and_then(|r| r.strip_suffix(".trp"))
        .and_then(two)
    {
        return Some(0x1400 + n);
    }
    if let Some(r) = rel.strip_prefix("keymap_rp/") {
        if r.len() == 7 && r.starts_with('0') && r.ends_with(".png") {
            let n = two(&r[1..3])?;
            return (1..=10).contains(&n).then_some(0x1600 + n - 1);
        }
        if r.len() == 10 && &r[2..4] == "/0" && r.ends_with(".png") {
            let (i, j) = (two(&r[..2])?, two(&r[4..6])?);
            return (i < 31 && (1..=10).contains(&j)).then_some(0x1610 + 16 * i + j - 1);
        }
    }
    None
}

/// The entry ID of a trophy set, by its path inside `sce_sys`.
fn trophy_entry(rel: &str) -> Option<u32> {
    entry_id_for_path(rel).filter(|id| (0x1400..0x1464).contains(id))
}

/// `sce_sys` files the package makes again, never taken from the game; `param.json` is what
/// our images of a PS4 game carry ([`crate::ps4_param`]), never part of a package.
fn generated(name: &str) -> bool {
    matches!(
        name,
        "license.dat"
            | "license.info"
            | "psreserved.dat"
            | "playgo-chunk.dat"
            | "playgo-chunk.sha"
            | "playgo-manifest.xml"
            | "param.json"
    )
}

fn entry_of(sys_rel: Option<&str>) -> Option<u32> {
    let rel = sys_rel?;
    if rel.is_empty() || generated(rel) {
        return None;
    }
    entry_id_for_path(rel)
}

// ── PFS images as LibOrbisPkg builds them ────────────────────────────────────────────────────

#[derive(Clone)]
enum Payload {
    /// A file of the source tree, by its path there.
    Source(String),
    Memory(Vec<u8>),
    /// The outer image's one file, made on the way.
    Inner,
}

struct FsDir {
    name: String,
    parent: Option<usize>,
    dirs: Vec<usize>,
    files: Vec<usize>,
}

struct FsFile {
    name: String,
    parent: usize,
    size: u64,
    /// The inode's second size, and its compressed flag.
    csize: u64,
    compress: bool,
    payload: Payload,
    /// Laid out after every other file: its size isn't known at [`begin`].
    late: bool,
}

/// LibOrbisPkg's `FSDir`/`FSFile` tree: each folder's sub-folders and files in the order added.
struct FsTree {
    dirs: Vec<FsDir>,
    files: Vec<FsFile>,
}

impl FsTree {
    fn new() -> Self {
        Self {
            dirs: vec![FsDir {
                name: String::new(),
                parent: None,
                dirs: Vec::new(),
                files: Vec::new(),
            }],
            files: Vec::new(),
        }
    }

    fn add_dir(&mut self, parent: usize, name: &str) -> usize {
        self.dirs.push(FsDir {
            name: name.to_string(),
            parent: Some(parent),
            dirs: Vec::new(),
            files: Vec::new(),
        });
        let i = self.dirs.len() - 1;
        self.dirs[parent].dirs.push(i);
        i
    }

    fn add_file(&mut self, mut file: FsFile) -> usize {
        let parent = file.parent;
        file.csize = if file.compress { file.csize } else { file.size };
        self.files.push(file);
        let i = self.files.len() - 1;
        self.dirs[parent].files.push(i);
        i
    }

    fn dir_path(&self, d: usize) -> String {
        match self.dirs[d].parent {
            None => String::new(),
            Some(p) => format!("{}/{}", self.dir_path(p), self.dirs[d].name),
        }
    }

    fn file_path(&self, f: usize) -> String {
        format!(
            "{}/{}",
            self.dir_path(self.files[f].parent),
            self.files[f].name
        )
    }
}

const MODE_SIGNED: u16 = 0x1;
const MODE_ENCRYPTED: u16 = 0x4;
const MODE_ALWAYS: u16 = 0x8;
const RX_ONLY: u16 = 0x16D;
const TYPE_DIR: u16 = 0x4000;
const TYPE_FILE: u16 = 0x8000;
const FLAG_COMPRESSED: u32 = 0x1;
const FLAG_UNK2: u32 = 0x4;
const FLAG_UNK3: u32 = 0x8;
const FLAG_READONLY: u32 = 0x10;
const FLAG_INTERNAL: u32 = 0x20000;
const DIRENT_FILE: u32 = 2;
const DIRENT_DIR: u32 = 3;
const DIRENT_DOT: u32 = 4;
const DIRENT_DOTDOT: u32 = 5;
const D32_SIZE: u64 = 0xA8;
const S32_SIZE: u64 = 0x2C8;
/// A folder's next entry starts a new block when this little is left of the block.
const DIRENT_MAX: u64 = 280;

#[derive(Clone)]
struct Dirent {
    ino: u32,
    kind: u32,
    name: String,
}

impl Dirent {
    fn entsize(&self) -> u64 {
        align(self.name.len() as u64 + 17, 8)
    }
    fn write(&self, out: &mut Vec<u8>) {
        let at = out.len();
        out.resize(at + self.entsize() as usize, 0);
        put32(out, at, self.ino);
        put32(out, at + 4, self.kind);
        put32(out, at + 8, self.name.len() as u32);
        put32(out, at + 12, self.entsize() as u32);
        out[at + 16..at + 16 + self.name.len()].copy_from_slice(self.name.as_bytes());
    }
}

#[derive(Clone, Copy, Default)]
struct Inode {
    mode: u16,
    nlink: u16,
    flags: u32,
    size: u64,
    csize: u64,
    blocks: u32,
    db: [i32; 12],
    number: u32,
}

/// Where a block's HMAC (and its number) goes.
#[derive(Clone, Copy)]
struct Sig {
    block: u64,
    offset: u64,
    size: u64,
}

#[derive(Clone, Copy)]
struct NodeRef {
    dir: bool,
    index: usize,
}

struct PfsProps {
    sign: bool,
    encrypt: bool,
    min_blocks: u64,
    time: i64,
    ekpfs: [u8; 32],
    seed: [u8; 16],
    /// Signature blocks for files of at least this many bytes: where the data starts then does not
    /// depend on how long it gets.
    room: u64,
}

/// A planned image (`PfsBuilder` up to `CalculatePfsSize`).
struct Pfs {
    tree: FsTree,
    p: PfsProps,
    inodes: Vec<Inode>,
    cr: Option<usize>,
    dir_ino: Vec<usize>,
    file_ino: Vec<usize>,
    dirents: Vec<Vec<Dirent>>,
    super_root_dirents: Vec<Dirent>,
    all_files: Vec<usize>,
    all_nodes: Vec<NodeRef>,
    fpt_map: BTreeMap<u32, u32>,
    collisions: Vec<Vec<Dirent>>,
    fpt_size: u64,
    cr_size: u64,
    dinode_count: u64,
    dinode_block_count: u64,
    ndblock: u64,
    ibs_blocks: u32,
    ibs_flags: u32,
    ibs_size: u64,
    ibs_db: [i64; 12],
    empty_block: u64,
    final_sigs: Vec<Sig>,
    data_sigs: Vec<Sig>,
    file_start: Vec<u64>,
    file_first_sig: Vec<usize>,
    /// The first block of the late files (the image's end without any).
    first_late: u64,
}

const SUPER_ROOT: usize = 0;
const FPT: usize = 1;

fn path_hash(path: &str) -> u32 {
    path.bytes().fold(0u32, |h, c| {
        u32::from(c.to_ascii_uppercase()).wrapping_add(h.wrapping_mul(31))
    })
}

impl Pfs {
    fn plan(tree: FsTree, p: PfsProps) -> Result<Self> {
        let n_dirs = tree.dirs.len();
        let n_files = tree.files.len();
        let mut s = Self {
            tree,
            p,
            inodes: Vec::new(),
            cr: None,
            dir_ino: vec![usize::MAX; n_dirs],
            file_ino: vec![usize::MAX; n_files],
            dirents: vec![Vec::new(); n_dirs],
            super_root_dirents: Vec::new(),
            all_files: Vec::new(),
            all_nodes: Vec::new(),
            fpt_map: BTreeMap::new(),
            collisions: Vec::new(),
            first_late: 0,
            fpt_size: 0,
            cr_size: 0,
            dinode_count: 0,
            dinode_block_count: 0,
            ndblock: 0,
            ibs_blocks: 0,
            ibs_flags: FLAG_READONLY,
            ibs_size: 0,
            ibs_db: [0; 12],
            empty_block: 4,
            final_sigs: vec![Sig {
                block: 0,
                offset: 0x380,
                size: 0x5A0,
            }],
            data_sigs: Vec::new(),
            file_start: vec![0; n_files],
            file_first_sig: vec![0; n_files],
        };
        s.setup()?;
        s.layout()?;
        Ok(s)
    }

    fn make_inode(
        &self,
        mode: u16,
        size: u64,
        csize: u64,
        nlink: u16,
        number: u32,
        flags: u32,
    ) -> Inode {
        Inode {
            mode,
            nlink,
            flags: if self.p.sign {
                flags | FLAG_UNK2 | FLAG_UNK3
            } else {
                flags
            },
            size,
            csize,
            blocks: 1,
            db: [0; 12],
            number,
        }
    }

    fn path(&self, n: NodeRef) -> String {
        if n.dir {
            self.tree.dir_path(n.index)
        } else {
            self.tree.file_path(n.index)
        }
    }

    fn ino_of(&self, n: NodeRef) -> usize {
        if n.dir {
            self.dir_ino[n.index]
        } else {
            self.file_ino[n.index]
        }
    }

    /// A folder's bytes: its entries, and the room left where one moved to the next block.
    fn node_size(&self, n: NodeRef) -> u64 {
        if !n.dir {
            return self.tree.files[n.index].size;
        }
        let mut at = 0;
        let mut end = 0;
        for d in &self.dirents[n.index] {
            end = at + d.entsize();
            at = end;
            if at % BS > BS - DIRENT_MAX {
                at = (at / BS + 1) * BS;
            }
        }
        end
    }

    fn ino_offset(&self, number: u32, db: u64) -> u64 {
        BS + S32_SIZE * u64::from(number) + 0x64 + 36 * db
    }

    /// `FSDir.GetAllChildrenDirs`: a folder's sub-folders, then each one's, in turn.
    fn children_dirs(&self, d: usize, out: &mut Vec<usize>) {
        out.extend(&self.tree.dirs[d].dirs);
        for &c in &self.tree.dirs[d].dirs {
            self.children_dirs(c, out);
        }
    }

    fn setup(&mut self) -> Result<()> {
        let mut all_dirs = Vec::new();
        self.children_dirs(0, &mut all_dirs);
        let mut in_order = vec![0];
        in_order.extend(&all_dirs);
        for &d in &in_order {
            self.all_files
                .extend(self.tree.dirs[d].files.iter().copied());
        }
        for &d in &all_dirs {
            if !self.tree.dirs[d].name.is_ascii() {
                return format_err(format!(
                    "a PS4 package can only hold names in plain ASCII, and this game has the \
                     folder {}",
                    self.tree.dir_path(d).trim_start_matches('/')
                ));
            }
        }
        for &f in &self.all_files {
            if !self.tree.files[f].name.is_ascii() {
                return format_err(format!(
                    "a PS4 package can only hold names in plain ASCII, and this game has the \
                     file {}",
                    self.tree.file_path(f).trim_start_matches('/')
                ));
            }
        }
        let mut sorted_dirs = all_dirs.clone();
        sorted_dirs.sort_by(|a, b| dotnet_cmp(&self.tree.dir_path(*a), &self.tree.dir_path(*b)));
        let mut sorted_files = self.all_files.clone();
        sorted_files.sort_by(|a, b| dotnet_cmp(&self.tree.file_path(*a), &self.tree.file_path(*b)));
        for &d in &sorted_dirs {
            self.all_nodes.push(NodeRef {
                dir: true,
                index: d,
            });
        }
        for &f in &self.all_files {
            self.all_nodes.push(NodeRef {
                dir: false,
                index: f,
            });
        }

        let mut seen = std::collections::HashSet::new();
        let collision = !self
            .all_nodes
            .iter()
            .all(|n| seen.insert(path_hash(&self.path(*n))));
        if collision && self.p.sign {
            return format_err("a signed PFS can't hold paths whose hashes collide");
        }

        // SetupRootStructure.
        let internal = FLAG_INTERNAL | FLAG_READONLY;
        let mut number = 0u32;
        let sr = self.make_inode(TYPE_DIR | RX_ONLY, 65536, 65536, 1, number, internal);
        number += 1;
        self.inodes.push(sr);
        let fpt = self.make_inode(TYPE_FILE | RX_ONLY, 0, 0, 1, number, internal);
        number += 1;
        self.inodes.push(fpt);
        if collision {
            self.cr = Some(self.inodes.len());
            let cr = self.make_inode(TYPE_FILE | RX_ONLY, 0, 0, 1, number, internal);
            number += 1;
            self.inodes.push(cr);
        }
        let mut uroot = self.make_inode(TYPE_DIR | RX_ONLY, 65536, 65536, 3, number, FLAG_READONLY);
        self.super_root_dirents.push(Dirent {
            ino: self.inodes[FPT].number,
            kind: DIRENT_FILE,
            name: "flat_path_table".into(),
        });
        if let Some(cr) = self.cr {
            self.super_root_dirents.push(Dirent {
                ino: self.inodes[cr].number,
                kind: DIRENT_FILE,
                name: "collision_resolver".into(),
            });
        }
        self.super_root_dirents.push(Dirent {
            ino: uroot.number,
            kind: DIRENT_DIR,
            name: "uroot".into(),
        });
        self.dirents[0] = vec![
            Dirent {
                ino: uroot.number,
                kind: DIRENT_DOT,
                name: ".".into(),
            },
            Dirent {
                ino: uroot.number,
                kind: DIRENT_DOTDOT,
                name: "..".into(),
            },
        ];
        if self.p.sign {
            self.inodes[SUPER_ROOT].flags &= !FLAG_READONLY;
            self.inodes[FPT].flags &= !FLAG_READONLY;
            uroot.flags &= !FLAG_READONLY;
        }

        // addDirInodes.
        self.dir_ino[0] = self.inodes.len();
        self.inodes.push(uroot);
        for &d in &sorted_dirs {
            let n = self.inodes.len() as u32;
            let ino = self.make_inode(TYPE_DIR | RX_ONLY, 65536, 0, 2, n, FLAG_READONLY);
            let parent = self.tree.dirs[d].parent.unwrap_or(0);
            let parent_ino = self.dir_ino[parent];
            self.dirents[d].push(Dirent {
                ino: n,
                kind: DIRENT_DOT,
                name: ".".into(),
            });
            self.dirents[d].push(Dirent {
                ino: self.inodes[parent_ino].number,
                kind: DIRENT_DOTDOT,
                name: "..".into(),
            });
            self.dirents[parent].push(Dirent {
                ino: n,
                kind: DIRENT_DIR,
                name: self.tree.dirs[d].name.clone(),
            });
            self.inodes[parent_ino].nlink += 1;
            self.dir_ino[d] = n as usize;
            self.inodes.push(ino);
        }
        // addFileInodes.
        for &f in &sorted_files {
            let file = &self.tree.files[f];
            let n = self.inodes.len() as u32;
            let flags = FLAG_READONLY | if file.compress { FLAG_COMPRESSED } else { 0 };
            let mut ino = self.make_inode(TYPE_FILE | RX_ONLY, file.size, file.csize, 1, n, flags);
            ino.blocks = file.size.div_ceil(BS) as u32;
            if self.p.sign {
                ino.flags &= !FLAG_READONLY;
            }
            self.file_ino[f] = n as usize;
            let parent = file.parent;
            let name = file.name.clone();
            self.dirents[parent].push(Dirent {
                ino: n,
                kind: DIRENT_FILE,
                name,
            });
            self.inodes.push(ino);
        }

        // FlatPathTable.Create over every node but the root.
        let mut by_hash: BTreeMap<u32, Vec<NodeRef>> = BTreeMap::new();
        for i in 0..self.all_nodes.len() {
            let n = self.all_nodes[i];
            let h = path_hash(&self.path(n));
            let value = self.ino_of(n) as u32 | if n.dir { 0x2000_0000 } else { 0 };
            self.fpt_map
                .entry(h)
                .and_modify(|v| *v = 0x8000_0000)
                .or_insert(value);
            by_hash.entry(h).or_default().push(n);
        }
        if self.cr.is_some() {
            let mut offset = 0u32;
            let keys: Vec<u32> = self.fpt_map.keys().copied().collect();
            for h in keys {
                if self.fpt_map[&h] != 0x8000_0000 {
                    continue;
                }
                self.fpt_map.insert(h, 0x8000_0000 | offset);
                let mut list = Vec::new();
                for &n in &by_hash[&h] {
                    let d = Dirent {
                        ino: self.ino_of(n) as u32,
                        kind: if n.dir { DIRENT_DIR } else { DIRENT_FILE },
                        name: self.path(n),
                    };
                    offset += d.entsize() as u32;
                    list.push(d);
                }
                offset += 0x18;
                self.collisions.push(list);
            }
            for list in &self.collisions {
                self.cr_size += list.iter().map(Dirent::entsize).sum::<u64>() + 0x18;
            }
        }
        self.fpt_size = self.fpt_map.len() as u64 * 8;
        // The table of paths and the list for paths whose hashes meet each get the twelve
        // blocks an inode names directly, as in LibOrbisPkg, and are written in one piece.
        // Larger, they ran over the blocks laid out after them (the other table, then the
        // root folder, then file data), and the package could still read back and be named.
        let most = 12 * BS;
        if self.fpt_size > most || self.cr_size > most {
            return format_err(format!(
                "this game has too many files and folders for a PS4 package: {} (the most is {})",
                self.fpt_map.len(),
                most / 8
            ));
        }
        self.all_nodes.insert(
            0,
            NodeRef {
                dir: true,
                index: 0,
            },
        );
        Ok(())
    }

    fn layout(&mut self) -> Result<()> {
        let bs = BS;
        let sr_number = self.inodes[SUPER_ROOT].number;
        let fpt_number = self.inodes[FPT].number;
        if self.p.sign {
            self.ndblock = 1;
            self.dinode_count = self.inodes.len() as u64;
            self.dinode_block_count = self.dinode_count.div_ceil(bs / S32_SIZE);
            self.ibs_blocks = self.dinode_block_count as u32;
            self.ibs_size = self.dinode_block_count * bs;
            self.ibs_flags = 0;
            for i in 0..self.dinode_block_count {
                if i < 12 {
                    self.ibs_db[i as usize] = 1 + i as i64;
                }
                self.final_sigs.push(Sig {
                    block: 1 + i,
                    offset: 0xB8 + 36 * i,
                    size: bs,
                });
            }
            self.ndblock += self.dinode_block_count;
            let sr_db0 = (self.dinode_block_count + 1) as i32;
            self.inodes[SUPER_ROOT].db[0] = sr_db0;
            self.final_sigs.push(Sig {
                block: sr_db0 as u64,
                offset: self.ino_offset(sr_number, 0),
                size: bs,
            });
            self.ndblock += u64::from(self.inodes[SUPER_ROOT].blocks);

            let fp_db0 = sr_db0 + 1;
            let fp_blocks = self.fpt_size.div_ceil(bs) as u32;
            {
                let fp = &mut self.inodes[FPT];
                fp.db[0] = fp_db0;
                fp.size = self.fpt_size;
                fp.csize = self.fpt_size;
                fp.blocks = fp_blocks;
            }
            self.final_sigs.push(Sig {
                block: fp_db0 as u64,
                offset: self.ino_offset(fpt_number, 0),
                size: bs,
            });
            for i in 1..fp_blocks.min(12) {
                self.inodes[FPT].db[i as usize] = self.ndblock as i32;
                self.ndblock += 1;
                self.final_sigs.push(Sig {
                    block: fp_db0 as u64,
                    offset: self.ino_offset(fpt_number, u64::from(i)),
                    size: bs,
                });
            }
            // An empty block follows the flat path table, and is not encrypted.
            self.ndblock += 1;
            self.empty_block = self.ndblock;
            self.ndblock += 1;

            let mut ib_start = self.ndblock;
            let spb = bs / 36;
            let indirect_blocks = |size: u64| {
                let mut blocks = size.div_ceil(bs);
                let mut ib = 0;
                if blocks > 12 {
                    blocks -= 12;
                    ib += 1;
                }
                if blocks > spb {
                    blocks -= spb;
                    ib += 1 + blocks.div_ceil(spb);
                }
                ib
            };
            for i in 0..self.all_nodes.len() {
                let n = self.all_nodes[i];
                let size = self.node_size(n);
                if size.div_ceil(bs) > 12 + spb + spb * spb {
                    return format_err(
                        "the game is too large for a PS4 package: its image would need more \
                         than about 200 GiB",
                    );
                }
                self.ndblock += indirect_blocks(if n.dir { size } else { size.max(self.p.room) });
            }

            for i in 0..self.all_nodes.len() {
                let n = self.all_nodes[i];
                let size = self.node_size(n);
                let blocks = size.div_ceil(bs);
                let ino_i = self.ino_of(n);
                let number = self.inodes[ino_i].number;
                if !n.dir {
                    self.file_start[n.index] = self.ndblock;
                    self.file_first_sig[n.index] = self.data_sigs.len();
                }
                {
                    let ino = &mut self.inodes[ino_i];
                    ino.db[0] = self.ndblock as i32;
                    ino.blocks = blocks as u32;
                    ino.size = if n.dir { blocks * bs } else { size };
                    if ino.csize == 0 {
                        ino.csize = ino.size;
                    }
                }
                for i in 0..blocks.min(12) {
                    let offset = self.ino_offset(number, i);
                    self.data_sigs.push(Sig {
                        block: self.ndblock,
                        offset,
                        size: bs,
                    });
                    self.ndblock += 1;
                }
                if blocks > 12 {
                    self.final_sigs.push(Sig {
                        block: ib_start,
                        offset: self.ino_offset(number, 12),
                        size: bs,
                    });
                    let mut pointer = 0;
                    for _ in 12..blocks.min(12 + spb) {
                        self.data_sigs.push(Sig {
                            block: self.ndblock,
                            offset: ib_start * bs + pointer,
                            size: bs,
                        });
                        self.ndblock += 1;
                        pointer += 36;
                    }
                    ib_start += 1;
                }
                if blocks > 12 + spb {
                    let mut done = 12 + spb;
                    self.final_sigs.push(Sig {
                        block: ib_start,
                        offset: self.ino_offset(number, 13),
                        size: bs,
                    });
                    let ib1 = ib_start;
                    let mut i = 0;
                    while i < spb && done < blocks {
                        ib_start += 1;
                        self.final_sigs.push(Sig {
                            block: ib_start,
                            offset: ib1 * bs + i * 36,
                            size: bs,
                        });
                        let mut j = 0;
                        while j < spb && done < blocks {
                            self.data_sigs.push(Sig {
                                block: self.ndblock,
                                offset: ib_start * bs + j * 36,
                                size: bs,
                            });
                            self.ndblock += 1;
                            j += 1;
                            done += 1;
                        }
                        i += 1;
                    }
                }
            }
        } else {
            self.ndblock = 1;
            self.dinode_count = self.inodes.len() as u64;
            self.dinode_block_count = self.dinode_count.div_ceil(bs / D32_SIZE);
            self.ibs_blocks = self.dinode_block_count as u32;
            self.ibs_size = self.dinode_block_count * bs;
            self.ibs_db[0] = self.ndblock as i64;
            self.ndblock += 1;
            for i in 1..self.dinode_block_count {
                if i < 12 {
                    self.ibs_db[i as usize] = -1;
                }
                self.ndblock += 1;
            }
            self.inodes[SUPER_ROOT].db[0] = self.ndblock as i32;
            self.ndblock += u64::from(self.inodes[SUPER_ROOT].blocks);

            let fp_blocks = self.fpt_size.div_ceil(bs) as u32;
            {
                let fp = &mut self.inodes[FPT];
                fp.db[0] = self.ndblock as i32;
                fp.size = self.fpt_size;
                fp.csize = self.fpt_size;
                fp.blocks = fp_blocks;
            }
            self.ndblock += 1;
            for i in 1..fp_blocks.min(12) {
                self.inodes[FPT].db[i as usize] = self.ndblock as i32;
                self.ndblock += 1;
            }
            match self.cr {
                None => self.ndblock += 1,
                Some(cr) => {
                    let cr_blocks = self.cr_size.div_ceil(bs) as u32;
                    let c = &mut self.inodes[cr];
                    c.db[0] = self.ndblock as i32;
                    c.size = self.cr_size;
                    c.csize = self.cr_size;
                    c.blocks = cr_blocks;
                    self.ndblock += 1;
                    for i in 1..cr_blocks.min(12) {
                        self.inodes[cr].db[i as usize] = self.ndblock as i32;
                        self.ndblock += 1;
                    }
                }
            }
            let files = &self.tree.files;
            // Stable: nothing moves without late files.
            self.all_nodes
                .sort_by_key(|n| !n.dir && files[n.index].late);
            let mut first_late = None;
            for i in 0..self.all_nodes.len() {
                let n = self.all_nodes[i];
                let size = self.node_size(n);
                let blocks = size.div_ceil(bs);
                let ino_i = self.ino_of(n);
                if !n.dir {
                    self.file_start[n.index] = self.ndblock;
                    if self.tree.files[n.index].late {
                        first_late.get_or_insert(self.ndblock);
                    }
                }
                let ino = &mut self.inodes[ino_i];
                ino.db[0] = self.ndblock as i32;
                ino.blocks = blocks as u32;
                ino.size = if n.dir { blocks * bs } else { size };
                if ino.csize == 0 {
                    ino.csize = ino.size;
                }
                for k in 1..blocks.min(12) {
                    ino.db[k as usize] = -1;
                }
                self.ndblock += blocks;
            }
            self.first_late = first_late.unwrap_or(self.ndblock);
        }
        self.ndblock = self.ndblock.max(self.p.min_blocks);
        Ok(())
    }

    fn size(&self) -> u64 {
        self.ndblock * BS
    }

    /// The metadata blocks (header, inodes, folders, path tables) by block number.
    fn metadata(&self) -> BTreeMap<u64, Vec<u8>> {
        let bs = BS;
        let mut blocks: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
        fn put(blocks: &mut BTreeMap<u64, Vec<u8>>, mut offset: u64, mut data: &[u8]) {
            while !data.is_empty() {
                let (b, within) = (offset / BS, (offset % BS) as usize);
                let block = blocks.entry(b).or_insert_with(|| vec![0u8; BS as usize]);
                let take = data.len().min(BS as usize - within);
                block[within..within + take].copy_from_slice(&data[..take]);
                data = &data[take..];
                offset += take as u64;
            }
        }
        fn touch(blocks: &mut BTreeMap<u64, Vec<u8>>, b: u64) {
            blocks.entry(b).or_insert_with(|| vec![0u8; BS as usize]);
        }

        // The superblock.
        let mut h = vec![0u8; 0x5A0];
        put64(&mut h, 0, 1);
        put64(&mut h, 8, 20_130_315);
        h[0x1A] = 1;
        let mode = (if self.p.sign { MODE_SIGNED } else { 0 })
            | (if self.p.encrypt { MODE_ENCRYPTED } else { 0 })
            | MODE_ALWAYS;
        put16(&mut h, 0x1C, mode);
        put32(&mut h, 0x20, bs as u32);
        put64(&mut h, 0x28, 1);
        put64(&mut h, 0x30, self.dinode_count);
        put64(&mut h, 0x38, self.ndblock);
        put64(&mut h, 0x40, self.dinode_block_count);
        // The inode blocks' own (64-bit, signed) inode.
        put16(&mut h, 0x50, 0);
        put16(&mut h, 0x52, 1);
        put32(&mut h, 0x54, self.ibs_flags);
        put64(&mut h, 0x58, self.ibs_size);
        put64(&mut h, 0x60, self.ibs_size);
        for t in 0..4 {
            put64(&mut h, 0x68 + 8 * t, self.p.time as u64);
        }
        put32(&mut h, 0xB0, self.ibs_blocks);
        for (i, &db) in self.ibs_db.iter().enumerate() {
            put64(&mut h, 0xB8 + 40 * i + 32, db as u64);
        }
        if self.p.sign || self.p.encrypt {
            put32(&mut h, 0x36C, 1);
            h[0x370..0x380].copy_from_slice(&self.p.seed);
        } else {
            put32(&mut h, 0x368, 1);
        }
        put(&mut blocks, 0, &h);

        // The inodes, from block 1; an inode never straddles two blocks.
        let size = if self.p.sign { S32_SIZE } else { D32_SIZE };
        let mut at = bs;
        for i in &self.inodes {
            let mut e = vec![0u8; size as usize];
            put16(&mut e, 0, i.mode);
            put16(&mut e, 2, i.nlink);
            put32(&mut e, 4, i.flags);
            put64(&mut e, 8, i.size);
            put64(&mut e, 0x10, i.csize);
            for t in 0..4 {
                put64(&mut e, 0x18 + 8 * t, self.p.time as u64);
            }
            put32(&mut e, 0x60, i.blocks);
            for (k, &db) in i.db.iter().enumerate() {
                let slot = if self.p.sign {
                    0x64 + 36 * k + 32
                } else {
                    0x64 + 4 * k
                };
                put32(&mut e, slot, db as u32);
            }
            put(&mut blocks, at, &e);
            at += size;
            if at % bs > bs - size {
                at += bs - at % bs;
            }
        }
        for b in 0..self.dinode_block_count {
            touch(&mut blocks, 1 + b);
        }

        // The super root's entries.
        let mut d = Vec::new();
        for e in &self.super_root_dirents {
            e.write(&mut d);
        }
        put(&mut blocks, bs * (self.dinode_block_count + 1), &d);
        touch(&mut blocks, self.dinode_block_count + 1);

        // The flat path table, the collision resolver, then every folder.
        let fp = &self.inodes[FPT];
        let mut t = Vec::new();
        for (h, v) in &self.fpt_map {
            t.extend_from_slice(&h.to_le_bytes());
            t.extend_from_slice(&v.to_le_bytes());
        }
        put(&mut blocks, fp.db[0] as u64 * bs, &t);
        touch(&mut blocks, fp.db[0] as u64);
        if let Some(cr) = self.cr {
            let c = &self.inodes[cr];
            let mut r = Vec::new();
            for list in &self.collisions {
                for e in list {
                    e.write(&mut r);
                }
                r.resize(r.len() + 0x18, 0);
            }
            put(&mut blocks, c.db[0] as u64 * bs, &r);
        }
        for n in &self.all_nodes {
            if !n.dir {
                continue;
            }
            let ino = &self.inodes[self.ino_of(*n)];
            let mut block = ino.db[0] as u64;
            let mut at = block * bs;
            touch(&mut blocks, block);
            for e in &self.dirents[n.index] {
                let mut d = Vec::new();
                e.write(&mut d);
                put(&mut blocks, at, &d);
                at += d.len() as u64;
                if at % bs > bs - DIRENT_MAX {
                    block += 1;
                    at = block * bs;
                }
            }
        }
        blocks
    }

    /// Each file's first block and size, sorted, for finding the file a block belongs to.
    fn extents(&self) -> Vec<(u64, usize)> {
        let mut e: Vec<(u64, usize)> = (0..self.tree.files.len())
            .filter(|f| self.tree.files[*f].size > 0)
            .map(|f| (self.file_start[f], f))
            .collect();
        e.sort();
        e
    }
}

/// `PFSCWriter`: a version-6 header whose block table points at the payload stored as it is;
/// the header is a multiple of 64 KiB.
/// `room`: at least this long, for data that was placed before its size was known.
fn pfsc_header(payload: u64, room: u64) -> Vec<u8> {
    let blocks = payload.div_ceil(BS);
    let table = 8 + blocks as i64 * 8;
    let extra = (table - 0xFC00 + 0xFFFF) / 0x10000; // C# division, toward zero
    let header = (0x10000 + if extra > 0 { extra as u64 * BS } else { 0 }).max(room);
    let mut out = vec![0u8; header as usize];
    out[..4].copy_from_slice(b"PFSC");
    put32(&mut out, 8, 6);
    put32(&mut out, 0x0C, BS as u32);
    put64(&mut out, 0x10, BS);
    put64(&mut out, 0x18, 0x400);
    put64(&mut out, 0x20, header);
    put64(&mut out, 0x28, blocks * BS);
    for i in 0..=blocks {
        put64(&mut out, (0x400 + i * 8) as usize, header + i * BS);
    }
    out
}

// ── the game's files, read once ──────────────────────────────────────────────────────────────

/// One file the package holds and what it should read back as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expected {
    /// Its path as [`crate::ps4_pkg::Ps4Package`] lists it.
    pub path: String,
    pub size: u64,
    pub sha256: [u8; 32],
}

/// Hashes the inner image's files as their bytes go by, in order.
struct Hashes {
    done: HashMap<usize, [u8; 32]>,
    open: Option<(usize, u64, Sha256)>,
}

impl Hashes {
    fn feed(&mut self, f: usize, pos: u64, bytes: &[u8], size: u64) {
        if pos == 0 {
            self.open = Some((f, 0, Sha256::new()));
        }
        match &mut self.open {
            Some((open, next, h)) if *open == f && *next == pos => {
                h.update(bytes);
                *next += bytes.len() as u64;
                if *next >= size {
                    if let Some((_, _, h)) = self.open.take() {
                        self.done.insert(f, h.finalize().into());
                    }
                }
            }
            // Out of order: never happens, as the image is written in order; caught at the end.
            _ => self.open = None,
        }
    }
}

/// The inner image, unsigned and plain, as bytes: metadata from memory, files from the source.
struct InnerImage<'a> {
    pfs: &'a Pfs,
    meta: BTreeMap<u64, Vec<u8>>,
    extents: Vec<(u64, usize)>,
    tree: &'a mut dyn SourceTree,
    hashes: Hashes,
    /// Where [`compress`] wrote its blocks, and their length.
    stash: Option<(u64, u64)>,
    /// They are in place already, but the first so many: each outer block's signature.
    sealed: Option<(u64, Vec<[u8; 32]>)>,
}

impl InnerImage<'_> {
    /// `out.len() / BS` blocks from `first`.
    fn fill(&mut self, first: u64, out: &mut [u8]) -> Result<()> {
        let count = out.len() as u64 / BS;
        let mut k = 0;
        while k < count {
            let b = first + k;
            let at = (k * BS) as usize;
            if let Some(m) = self.meta.get(&b) {
                out[at..at + BS as usize].copy_from_slice(m);
                k += 1;
                continue;
            }
            let found = self.extents.partition_point(|(start, _)| *start <= b);
            let Some(&(start, f)) = found.checked_sub(1).map(|i| &self.extents[i]) else {
                out[at..at + BS as usize].fill(0);
                k += 1;
                continue;
            };
            let file = &self.pfs.tree.files[f];
            let pos = (b - start) * BS;
            if pos >= file.size {
                out[at..at + BS as usize].fill(0);
                k += 1;
                continue;
            }
            let run = (count - k).min((file.size - pos).div_ceil(BS));
            let want = (run * BS).min(file.size - pos) as usize;
            let span = &mut out[at..at + (run * BS) as usize];
            match &file.payload {
                Payload::Source(path) => {
                    let mut got = 0;
                    while got < want {
                        let bytes = self.tree.read_range(path, pos + got as u64, want - got)?;
                        if bytes.is_empty() {
                            return format_err(format!(
                                "{path} ended before its {} bytes while it was being packaged",
                                file.size
                            ));
                        }
                        span[got..got + bytes.len()].copy_from_slice(&bytes);
                        got += bytes.len();
                    }
                }
                Payload::Memory(bytes) => {
                    span[..want].copy_from_slice(&bytes[pos as usize..pos as usize + want]);
                }
                Payload::Inner => unreachable!("an inner image holds no image"),
            }
            span[want..].fill(0);
            self.hashes.feed(f, pos, &span[..want], file.size);
            k += run;
        }
        Ok(())
    }
}

// ── writing ──────────────────────────────────────────────────────────────────────────────────

/// What [`write`] reports as it goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// The game's files into the image: bytes of `pfs_image.dat` done, of its total.
    Write,
    /// The finished image hashed for the container's digests.
    Hash,
}

/// How a package is made.
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// Every time stamp in the image, Unix seconds; and, when `param.sfo` has no creation date,
    /// that date. Default: `param.sfo`'s creation date and time, else now.
    pub time: Option<i64>,
    /// zlib level of `pfs_image.dat`'s 64 KiB blocks, 0..=9; 0 stores every block.
    pub zlib_level: u32,
    /// The package of the game that this one, an update (CATEGORY `gp`), is for.
    pub base: Option<Base>,
    /// An add-on's entitlement key. Default: its `license.info`'s, else zeros.
    pub entitlement_key: Option<[u8; 16]>,
}

/// What an update's package says of the game's it goes over. Read from two of Sony's (Sonic Mania
/// 1.04 and FINAL FANTASY TYPE-0 1.01) against the game's: its general digests are of type 0x101
/// and hold the game's content and image digests, and it carries the game's chunk table. It has
/// no licence of its own and no `nptitle.dat`, and flags 0x62000000 where the game has 0x02000000.
/// So an update is made for one package of its game, and presumably goes over no other.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Base {
    pub content_id: String,
    content: [u8; 32],
    game: [u8; 32],
    chunk_dat: Vec<u8>,
}

impl Base {
    /// The base an update's [`begin`] is told of, before its package is there: only its size counts.
    pub fn later(content_id: &str) -> Self {
        Self {
            content_id: content_id.to_string(),
            content: [0; 32],
            game: [0; 32],
            chunk_dat: vec![0; 416],
        }
    }

    /// Of the game's package at `path`, one of ours.
    pub fn read(path: &std::path::Path) -> Result<Self> {
        let mut file = File::open(path)?;
        let mut head = vec![0u8; 0x80];
        read_at(&mut file, 0, &mut head)?;
        let be32 = |b: &[u8], at: usize| {
            u32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]) as usize
        };
        if &head[..4] != b"\x7FCNT" || be32(&head, 0x74) != CONTENT_TYPE_GD as usize {
            return format_err("the game's package isn't a PS4 game's");
        }
        let mut rows = vec![0u8; be32(&head, 0x10).min(4096) * 32];
        read_at(&mut file, be32(&head, 0x18) as u64, &mut rows)?;
        let mut entry = |id: usize| -> Result<Vec<u8>> {
            let Some(row) = rows.chunks(32).find(|r| be32(r, 0) == id) else {
                return format_err(format!("the game's package has no entry {id:#x}"));
            };
            let mut data = vec![0u8; be32(row, 20).min(1 << 20)];
            read_at(&mut file, be32(row, 16) as u64, &mut data)?;
            Ok(data)
        };
        let (digests, chunk_dat) = (entry(0x80)?, entry(0x1001)?);
        if digests.len() < 0x60 || PlayGo::parse(&chunk_dat).is_none() {
            return format_err("the game's package isn't one made here");
        }
        Ok(Self {
            content_id: String::from_utf8_lossy(&head[0x40..0x64]).into_owned(),
            content: digests[0x20..0x40].try_into().expect("32 bytes"),
            game: digests[0x40..0x60].try_into().expect("32 bytes"),
            chunk_dat,
        })
    }
}

/// What [`write`] made.
#[derive(Debug, Clone)]
pub struct Written {
    /// A game or an add-on.
    pub kind: Ps4Kind,
    pub content_id: String,
    pub title: Option<String>,
    pub title_id: Option<String>,
    pub size: u64,
    /// Every file the package holds, as it should read back.
    pub files: Vec<Expected>,
    /// Folders with nothing in them.
    pub empty_dirs: Vec<String>,
    pub made_licence: bool,
    pub made_keystone: bool,
    /// The malformed `SERVICE_ID_ADDCONT_ADD_n` keys blanked in `param.sfo`.
    pub blanked: Vec<String>,
    /// The PlayGo chunks of the package.
    pub chunks: usize,
    /// A dumper's extra `trophy00.trp`, not packaged ([`extra_trophy`]).
    pub left_out_trophy: Option<String>,
}

/// What [`begin`] wrote, for [`finish`]: kept in a file between them (serde), so a console that
/// went down in between can go on.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Stash {
    pub time: i64,
    pub zlib_level: u32,
    room: Room,
    /// Where the blocks start in the package's file. They are where they stay, signed and
    /// encrypted; before them, from the file's start on, are their signatures and then what is
    /// left of the last one, plain.
    at: u64,
    first_late: u64,
    /// Each block's start in the data, then the data's length.
    offsets: Vec<u64>,
    /// The image's files that are in it: path, size, SHA-256.
    files: Vec<(String, u64, [u8; 32])>,
    /// The files that aren't, by their path in the source, and the most each may take.
    pub late: BTreeMap<String, u64>,
}

/// What is kept free before the image's data for tables whose length [`finish`] only knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct Room {
    /// The container: where the outer image starts.
    body: u64,
    /// The PFSC header.
    header: u64,
    /// `pfs_image.dat` at its longest, for the blocks with its signatures.
    file: u64,
}

/// More than the container is planned to need, for entries that change.
const BODY_ROOM: u64 = 0x80000;

/// The outer image's keys: to encrypt a sector, and to sign a block.
fn outer_keys(ekpfs: &[u8; 32], seed: &[u8; 16]) -> (Xts, [u8; 32]) {
    let mut message = [0u8; 20];
    message[4..].copy_from_slice(seed);
    message[0] = 2;
    let sign = hmac_sha256(ekpfs, &[&message]);
    message[0] = 1;
    let enc = hmac_sha256(ekpfs, &[&message]);
    let mut keys = XtsKeys {
        tweak: [0; 16],
        data: [0; 16],
    };
    keys.tweak.copy_from_slice(&enc[..16]);
    keys.data.copy_from_slice(&enc[16..]);
    (Xts::new(&keys), sign)
}

fn encrypt_block(xts: &Xts, block: u64, data: &mut [u8]) {
    for (s, sector) in data.chunks_mut(SECTOR as usize).enumerate() {
        xts.encrypt(block * (BS / SECTOR) + s as u64, sector);
    }
}

/// Writes the image's data where it stays, signed and encrypted, as it is compressed.
struct Sealer {
    xts: Xts,
    sign: [u8; 32],
    /// Of the first block: its place in the package's file, and its number in the outer image.
    at: u64,
    block: u64,
    sigs: Vec<[u8; 32]>,
    /// Less than a block.
    rest: Vec<u8>,
}

impl Sealer {
    fn len(&self) -> u64 {
        self.sigs.len() as u64 * BS + self.rest.len() as u64
    }

    fn push(&mut self, out: &mut File, data: &[u8]) -> Result<()> {
        self.rest.extend_from_slice(data);
        let whole = self.rest.len() / BS as usize * BS as usize;
        if whole == 0 {
            return Ok(());
        }
        let rest = self.rest.split_off(whole);
        let mut full = std::mem::replace(&mut self.rest, rest);
        let done = self.sigs.len() as u64;
        let slots: Vec<std::sync::Mutex<[u8; 32]>> = (0..whole / BS as usize)
            .map(|_| std::sync::Mutex::new([0; 32]))
            .collect();
        each_block(&mut full, &|k, block| {
            let d = hmac_sha256(&self.sign, &[block]);
            encrypt_block(&self.xts, self.block + done + k as u64, block);
            if let Ok(mut slot) = slots[k].lock() {
                *slot = d;
            }
        });
        write_at(out, self.at + done * BS, &full)?;
        (self.sigs).extend(
            slots
                .into_iter()
                .map(|s| s.into_inner().unwrap_or_default()),
        );
        Ok(())
    }

    /// The last block, filled up with zeros.
    fn end(&mut self, out: &mut File) -> Result<()> {
        let fill = self.rest.len().next_multiple_of(BS as usize) - self.rest.len();
        self.push(out, &vec![0; fill])
    }
}

enum Phase<'a> {
    Whole,
    Begin(&'a BTreeMap<String, u64>),
    /// Called last before what the stash needs is overwritten.
    Finish(&'a Stash, &'a mut dyn FnMut() -> Result<()>),
}

enum Made {
    Stash(Stash),
    Package(Written),
}

/// Writes every file of `tree` but `late` (paths in it, and the most bytes each will have) to
/// `out`, empty and readable. `param.sfo` and what else becomes an entry is only measured.
pub fn begin(
    tree: &mut dyn SourceTree,
    out: &mut File,
    options: &Options,
    late: &BTreeMap<String, u64>,
    progress: &mut dyn FnMut(Step, u64, u64),
    cancel: &AtomicBool,
) -> Result<Stash> {
    match write_phase(tree, out, options, Phase::Begin(late), progress, cancel)? {
        Made::Stash(s) => Ok(s),
        Made::Package(_) => format_err("begin made a package"),
    }
}

/// Makes the package of what [`begin`] left in `out`. `tree` lists the same files at the same
/// sizes, the late ones at their own; only those and the entries are read. Until `commit` is
/// called nothing `begin` wrote has changed, and a failed `finish` can be run again.
pub fn finish(
    tree: &mut dyn SourceTree,
    out: &mut File,
    stash: &Stash,
    base: Option<Base>,
    commit: &mut dyn FnMut() -> Result<()>,
    progress: &mut dyn FnMut(Step, u64, u64),
    cancel: &AtomicBool,
) -> Result<Written> {
    let options = Options {
        entitlement_key: None,
        time: Some(stash.time),
        zlib_level: stash.zlib_level,
        base,
    };
    let phase = Phase::Finish(stash, commit);
    match write_phase(tree, out, &options, phase, progress, cancel)? {
        Made::Package(w) => Ok(w),
        Made::Stash(_) => format_err("finish made no package"),
    }
}

/// Why this tree can't become a PS4 package, in words; `None` when it can.
pub fn refusal(tree: &mut dyn SourceTree) -> Option<String> {
    match game_sfo(tree, false) {
        Ok(_) => None,
        Err(e) => Some(e.to_string()),
    }
}

/// The game's `param.sfo`: its listed path and bytes, after checking it is a PS4 game's.
fn game_sfo(tree: &mut dyn SourceTree, update: bool) -> Result<(String, Sfo)> {
    let Some(path) = tree
        .files()
        .iter()
        .find(|f| f.path.eq_ignore_ascii_case("sce_sys/param.sfo"))
        .map(|f| f.path.clone())
    else {
        return format_err(
            "this isn't a PS4 game: it has no sce_sys/param.sfo, which every PS4 game has (a PS5 \
             game has sce_sys/param.json instead)",
        );
    };
    let bytes = crate::source::read_small(tree, &path, crate::source::MAX_PARAM_BYTES)?;
    let sfo = Sfo::read(&bytes)?;
    let category = sfo.display("CATEGORY");
    match category.as_str() {
        // `gdo`, `gpo`: a PS2 Classic and its update.
        "gp" | "gpo" if update => {}
        _ if update => {
            return format_err(format!(
                "this isn't a PS4 update (its CATEGORY is {category:?}, not \"gp\")"
            ))
        }
        "gd" | "gdo" => {}
        "gp" | "gpo" => {
            return format_err(format!(
            "this is a PS4 update (CATEGORY {category}), and only a game can be made into a PS4 \
                 package here: choose the game too, so the update is merged into it, and package \
                 that",
        ))
        }
        "ac" => {
            // sce_sys is the container's: without another file its image would be empty.
            let holds = |p: &str| !p.to_ascii_lowercase().starts_with("sce_sys/");
            if !tree.files().iter().any(|f| holds(&f.path)) {
                return format_err(
                    "this PS4 add-on holds no files of its own: it only unlocks content in the \
                     game",
                );
            }
        }
        other => {
            return format_err(format!(
                "this isn't a PS4 game: its param.sfo says CATEGORY {other:?}, where a game says \
                 \"gd\""
            ))
        }
    }
    let content_id = sfo.display("CONTENT_ID");
    if content_id.len() != 36 || !content_id.is_ascii() {
        return format_err(
            "the game's param.sfo has no usable CONTENT_ID (36 characters, like \
             UP0000-CUSA00000_00-0000000000000000), which a package is named and keyed by",
        );
    }
    Ok((path, sfo))
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u32;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (i64::from(yoe) + era * 400 + i64::from(m <= 2), m, d)
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = y - i64::from(m <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400) as u32;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + i64::from(doe) - 719_468
}

fn digits(s: &str, n: usize) -> bool {
    s.len() == n && s.bytes().all(|b| b.is_ascii_digit())
}

/// One node of the game's folder tree.
#[derive(Default)]
struct Node {
    dirs: BTreeMap<String, Node>,
    /// Name -> path in the source.
    files: BTreeMap<String, (String, u64)>,
}

/// One container entry: its ID, name (none for most made ones) and bytes.
struct Entry {
    id: u32,
    name: Option<String>,
    data: Vec<u8>,
    flags1: u32,
    flags2: u32,
    name_offset: u32,
    offset: u32,
    size: u32,
}

impl Entry {
    fn new(id: u32, name: Option<&str>, data: Vec<u8>) -> Self {
        Self {
            id,
            name: name.map(str::to_string),
            data,
            flags1: 0,
            flags2: 0,
            name_offset: 0,
            offset: 0,
            size: 0,
        }
    }
    fn row(&self) -> [u8; 32] {
        let mut r = [0u8; 32];
        put_be32(&mut r, 0, self.id);
        put_be32(&mut r, 4, self.name_offset);
        put_be32(&mut r, 8, self.flags1);
        put_be32(&mut r, 12, self.flags2);
        put_be32(&mut r, 16, self.offset);
        put_be32(&mut r, 20, self.size);
        r
    }
}

/// The entry-keys entry (`KeysEntry`): the content ID's digest, each passcode key's digest
/// xored with itself, and each one's RSA wrap (key 0 wraps the passcode).
fn entry_keys(content_id: &str, passcode: &str) -> Vec<u8> {
    let mut cid = [0u8; 48];
    cid[..content_id.len()].copy_from_slice(content_id.as_bytes());
    let mut out = sha256(&cid).to_vec();
    let mut wraps = Vec::new();
    for i in 0..7u32 {
        let key = package_key(content_id, passcode, i);
        let mut d = sha256(&key);
        for (x, k) in d.iter_mut().zip(key) {
            *x ^= k;
        }
        out.extend_from_slice(&d);
        wraps.push(if i == 0 {
            mt_wrap(public_key(0), passcode.as_bytes())
        } else {
            mt_wrap(public_key(i as usize), &key)
        });
    }
    for w in wraps {
        out.extend(w);
    }
    out
}

// ── PlayGo ───────────────────────────────────────────────────────────────────────────────────

/// What a package's PlayGo table says, but for where each chunk's data lies.
#[derive(Debug, PartialEq, Eq)]
struct PlayGo {
    /// (language mask, label).
    chunks: Vec<(u64, Vec<u8>)>,
    /// (type: 1 single player, 2 multiplayer; label; chunk order, every chunk once).
    scenarios: Vec<(u8, Vec<u8>, Vec<u16>)>,
    default: u16,
}

const MAX_PLAYGO_BYTES: u64 = 1 << 20;
// The console SDK's limits; they also bound what a damaged table can make us allocate.
const MAX_CHUNKS: usize = 1000;
const MAX_SCENARIOS: usize = 32;
const MAX_LABEL: usize = 1024;

impl PlayGo {
    /// LibOrbisPkg's one chunk and one scenario.
    fn generated() -> Self {
        Self {
            chunks: vec![(u64::MAX, b"Chunk #0".to_vec())],
            scenarios: vec![(1, b"Scenario #0".to_vec(), vec![0])],
            default: 0,
        }
    }

    /// A `playgo-chunk.dat`'s table; `None` when it isn't a sound one.
    fn parse(data: &[u8]) -> Option<Self> {
        fn le<const N: usize>(b: &[u8], at: usize) -> Option<[u8; N]> {
            b.get(at..at.checked_add(N)?)?.try_into().ok()
        }
        let u16_at = |b: &[u8], at| le(b, at).map(u16::from_le_bytes);
        let u32_at = |b: &[u8], at| le(b, at).map(|v| u32::from_le_bytes(v) as usize);
        let label = |section: &[u8], at: usize| {
            let rest = section.get(at..)?;
            let end = rest.iter().take(MAX_LABEL + 1).position(|b| *b == 0)?;
            Some(rest[..end].to_vec())
        };
        if data.get(..4)? != b"plgo" {
            return None;
        }
        let mut sections: [&[u8]; 8] = [&[]; 8];
        for (i, section) in sections.iter_mut().enumerate() {
            let at = u32_at(data, 0xC0 + 8 * i)?;
            let size = u32_at(data, 0xC4 + 8 * i)?;
            *section = data.get(at..at.checked_add(size)?)?;
        }
        let [chunk_recs, _, chunk_labels, _, scen_recs, scen_chunks, scen_labels, _] = sections;
        let n = usize::from(u16_at(data, 0xA)?);
        let m = usize::from(u16_at(data, 0xE)?);
        let default = u16_at(data, 0x14)?;
        if n == 0 || n > MAX_CHUNKS || m > MAX_SCENARIOS || usize::from(default) >= m {
            return None;
        }
        let chunks = (0..n)
            .map(|i| {
                let r: [u8; 32] = le(chunk_recs, i * 32)?;
                let mask = u64::from_le_bytes(le(&r, 0x10)?);
                Some((mask, label(chunk_labels, u32_at(&r, 0x1C)?)?))
            })
            .collect::<Option<Vec<_>>>()?;
        let scenarios = (0..m)
            .map(|j| {
                let r: [u8; 32] = le(scen_recs, j * 32)?;
                let count = usize::from(u16_at(&r, 0x16)?);
                let at = u32_at(&r, 0x18)?;
                let mut seen = vec![false; n];
                let mut order = Vec::with_capacity(n);
                for k in 0..count {
                    let c = u16_at(scen_chunks, at.checked_add(2 * k)?)?;
                    if !std::mem::replace(seen.get_mut(usize::from(c))?, true) {
                        order.push(c);
                    }
                }
                if order.is_empty() {
                    return None;
                }
                order.extend((0..n as u16).filter(|c| !seen[usize::from(*c)]));
                Some((r[0], label(scen_labels, u32_at(&r, 0x1C)?)?, order))
            })
            .collect::<Option<Vec<_>>>()?;
        Some(Self {
            chunks,
            scenarios,
            default,
        })
    }

    /// `playgo-chunk.dat` (`ChunkDat.FromProject`). Every chunk is initial, as a package is
    /// installed whole. No map of files to chunks exists, so each chunk gets an equal slice of
    /// the package and of the inner image; its length depends on neither size.
    fn chunk_dat(&self, content_id: &str, package_size: u64, inner_size: u64) -> Vec<u8> {
        let n = self.chunks.len();
        let mut ids = Vec::new();
        let mut records = vec![0u8; 32 * n];
        let mut labels = Vec::new();
        for (i, (mask, label)) in self.chunks.iter().enumerate() {
            let r = &mut records[32 * i..32 * (i + 1)];
            r[0] = 0x80;
            r[2] = 3;
            put16(r, 0xE, 1);
            put64(r, 0x10, *mask);
            put32(r, 0x18, ids.len() as u32);
            put32(r, 0x1C, labels.len() as u32);
            ids.extend_from_slice(&(i as u16).to_le_bytes());
            labels.extend_from_slice(label);
            labels.push(0);
        }
        // An empty slice would count as a chunk not installed, so each has at least one unit,
        // shared with its neighbour when there are more chunks than units.
        let mchunks = |size: u64| {
            let (units, n) = (size.div_ceil(BS), n as u64);
            let mut out = vec![0u8; 16 * n as usize];
            for i in 0..n {
                let start = i * units / n;
                let end = ((i + 1) * units / n).max(start + 1);
                put64(&mut out, 16 * i as usize, start * BS);
                put64(&mut out, 16 * i as usize + 8, (end - start) * BS);
            }
            out
        };
        let mut scenarios = vec![0u8; 32 * self.scenarios.len()];
        let (mut order_ids, mut scen_labels) = (Vec::new(), Vec::new());
        for (j, (kind, label, order)) in self.scenarios.iter().enumerate() {
            let r = &mut scenarios[32 * j..32 * (j + 1)];
            r[0] = *kind;
            put16(r, 0x14, order.len() as u16);
            put16(r, 0x16, order.len() as u16);
            put32(r, 0x18, order_ids.len() as u32);
            put32(r, 0x1C, scen_labels.len() as u32);
            order_ids.extend(order.iter().flat_map(|c| c.to_le_bytes()));
            scen_labels.extend_from_slice(label);
            scen_labels.push(0);
        }
        let mut d = vec![0u8; 0x100];
        put32(&mut d, 0, 0x6f67_6c70);
        put16(&mut d, 8, 1);
        put16(&mut d, 0xA, n as u16);
        put16(&mut d, 0xC, n as u16);
        put16(&mut d, 0xE, self.scenarios.len() as u16);
        put16(&mut d, 0x14, self.default);
        put16(&mut d, 0x16, 1);
        d[0x20..0x40].fill(0xFF);
        d[0x40..0x40 + content_id.len()].copy_from_slice(content_id.as_bytes());
        let (outer, inner) = (mchunks(package_size), mchunks(inner_size));
        // In file order, with each section's place in the header's table.
        for (slot, section) in [
            (0, records),
            (1, ids),
            (2, labels),
            (3, outer),
            (7, inner),
            (4, scenarios),
            (5, order_ids),
            (6, scen_labels),
        ] {
            d.resize(d.len().next_multiple_of(16), 0);
            let at = d.len() as u32;
            put32(&mut d, 0xC0 + 8 * slot, at);
            put32(&mut d, 0xC4 + 8 * slot, section.len() as u32);
            d.extend_from_slice(&section);
        }
        d.resize(d.len().next_multiple_of(16), 0);
        let size = d.len() as u32;
        put32(&mut d, 0x10, size);
        d
    }

    /// `playgo-manifest.xml` (`PlayGo/Manifest.cs`).
    fn manifest(&self) -> Vec<u8> {
        let mut scenarios = String::new();
        for (id, (kind, label, order)) in self.scenarios.iter().enumerate() {
            let kind = if *kind == 2 { "mp" } else { "sp" };
            let mut escaped = String::new();
            for c in String::from_utf8_lossy(label).chars() {
                match c {
                    '&' => escaped.push_str("&amp;"),
                    '<' => escaped.push_str("&lt;"),
                    '>' => escaped.push_str("&gt;"),
                    '"' => escaped.push_str("&quot;"),
                    c if c.is_control() || matches!(c, '\u{FFFE}' | '\u{FFFF}') => {
                        escaped.push(' ')
                    }
                    c => escaped.push(c),
                }
            }
            // Runs of chunks as GP4 writes them: "0 2 1 3-7".
            let runs: Vec<String> = order
                .chunk_by(|a, b| u32::from(*a) + 1 == u32::from(*b))
                .map(|run| match run {
                    [one] => one.to_string(),
                    _ => format!("{}-{}", run[0], run[run.len() - 1]),
                })
                .collect();
            scenarios += &format!(
                "\x20       <scenario id=\"{id}\" type=\"{kind}\" initial_chunk_count=\"{}\" \
                 label=\"{escaped}\">{}</scenario>\r\n",
                order.len(),
                runs.join(" ")
            );
        }
        format!(
            "\u{FEFF}<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\"?>\r\n\
             <psproject fmt=\"playgo-manifest\" version=\"0990\">\r\n\
             \x20 <volume>\r\n\
             \x20   <chunk_info chunk_count=\"{}\" scenario_count=\"{}\">\r\n\
             \x20     <scenarios default_id=\"{}\">\r\n\
             {scenarios}\
             \x20     </scenarios>\r\n\
             \x20   </chunk_info>\r\n\
             \x20 </volume>\r\n\
             </psproject>\r\n",
            self.chunks.len(),
            self.scenarios.len(),
            self.default
        )
        .into_bytes()
    }
}

/// The `trophy00.trp` a dumper adds to a game whose sets start at `trophy01.trp`, a copy of
/// that one; a package carrying it is refused at start (upstream #1222). Only when certain:
/// `npbind.dat` names K sets and the files are `trophy00..K`, all trophy files, 00 the bytes of 01.
fn extra_trophy(tree: &mut dyn SourceTree) -> Result<Option<String>> {
    let Some((npbind, size)) = tree
        .files()
        .iter()
        .find(|f| f.path.eq_ignore_ascii_case("sce_sys/npbind.dat"))
        .map(|f| (f.path.clone(), f.size))
    else {
        return Ok(None);
    };
    if size > MAX_PLAYGO_BYTES {
        return Ok(None);
    }
    let bytes = crate::source::read_small(tree, &npbind, MAX_PLAYGO_BYTES)?;
    // The IDs (`NPWR01234_00`), wherever the file puts them.
    let ids: std::collections::BTreeSet<&[u8]> = bytes
        .windows(12)
        .filter(|w| {
            w.starts_with(b"NPWR")
                && w[4..9].iter().all(u8::is_ascii_digit)
                && w[9] == b'_'
                && w[10..].iter().all(u8::is_ascii_digit)
        })
        .collect();
    let mut trophies: Vec<(usize, String, u64)> = tree
        .files()
        .iter()
        .filter_map(|f| {
            let n = f
                .path
                .to_ascii_lowercase()
                .strip_prefix("sce_sys/trophy/trophy")?
                .strip_suffix(".trp")
                // Any other name gets no container entry, so it can't stand in for the one left out.
                .filter(|n| n.len() == 2 && n.bytes().all(|b| b.is_ascii_digit()))?
                .parse()
                .ok()?;
            Some((n, f.path.clone(), f.size))
        })
        .collect();
    trophies.sort();
    if ids.is_empty()
        || trophies.len() != ids.len() + 1
        || trophies.iter().enumerate().any(|(i, t)| t.0 != i)
        || trophies[0].2 != trophies[1].2
    {
        return Ok(None);
    }
    for (_, path, _) in &trophies {
        if tree.read_range(path, 0, 4)? != [0xDC, 0xA2, 0x4D, 0x00] {
            return Ok(None);
        }
    }
    // Any difference and it is a set of its own, which must not be lost.
    const PIECE: usize = 1 << 20;
    let size = trophies[0].2;
    for at in (0..size).step_by(PIECE) {
        let first = tree.read_range(&trophies[0].1, at, PIECE)?;
        // A short read proves nothing.
        if first.len() as u64 != (size - at).min(PIECE as u64)
            || first != tree.read_range(&trophies[1].1, at, PIECE)?
        {
            return Ok(None);
        }
    }
    Ok(Some(trophies.swap_remove(0).1))
}

/// Fields of the container header that `PkgWriter.WriteHeader` writes (big-endian).
#[derive(Default)]
struct Header {
    entry_count: u32,
    main_ent_data_size: u32,
    body_size: u64,
    content_id: String,
    content_type: u32,
    promote_size: u32,
    sc_entries1: [u8; 32],
    sc_entries2: [u8; 32],
    digest_table: [u8; 32],
    body_digest: [u8; 32],
    pfs_offset: u64,
    pfs_size: u64,
    package_size: u64,
    pfs_image_digest: [u8; 32],
    pfs_signed_digest: [u8; 32],
    /// A licence alone (type AL): no image, and nothing said about one.
    bare: bool,
    update: bool,
}

impl Header {
    fn write(&self, h: &mut [u8]) {
        h[..4].copy_from_slice(b"\x7FCNT");
        put_be32(h, 0x04, 1);
        put_be32(h, 0x0C, 0xF);
        put_be32(h, 0x10, self.entry_count);
        put_be16(h, 0x14, 6);
        put_be16(h, 0x16, self.entry_count as u16);
        // Where the table is: an update's general digests before it are longer.
        put_be32(h, 0x18, if self.update { 0x2AC0 } else { 0x2A80 });
        put_be32(h, 0x1C, self.main_ent_data_size);
        put_be64(h, 0x20, BODY_OFFSET);
        put_be64(h, 0x28, self.body_size);
        h[0x40..0x40 + self.content_id.len()].copy_from_slice(self.content_id.as_bytes());
        put_be32(h, 0x70, DRM_PS4);
        put_be32(h, 0x74, self.content_type);
        // Unk_x8000000 | GD_AC
        let flags = match (self.bare, self.update) {
            (true, _) => 0x0800_0000,
            (_, true) => 0x6A00_0000, // and CUMULATIVE_PATCH
            _ => 0x0A00_0000,
        };
        put_be32(h, 0x78, flags);
        put_be32(h, 0x7C, self.promote_size);
        put_be32(h, 0x80, 0x2016_1020);
        put_be32(h, 0x84, 0x0173_8551);
        put_be32(h, 0x9C, 1);
        h[0x100..0x120].copy_from_slice(&self.sc_entries1);
        h[0x120..0x140].copy_from_slice(&self.sc_entries2);
        h[0x140..0x160].copy_from_slice(&self.digest_table);
        h[0x160..0x180].copy_from_slice(&self.body_digest);
        put_be32(h, 0x400, 1);
        if self.bare {
            return;
        }
        put_be32(h, 0x404, 1);
        put_be64(h, 0x408, 0x8000_0000_0000_03CC);
        put_be64(h, 0x410, self.pfs_offset);
        put_be64(h, 0x418, self.pfs_size);
        put_be64(h, 0x428, self.package_size);
        put_be64(h, 0x430, self.package_size);
        put_be32(h, 0x438, 0x10000);
        put_be32(h, 0x43C, 0xD0000);
        h[0x440..0x460].copy_from_slice(&self.pfs_image_digest);
        h[0x460..0x480].copy_from_slice(&self.pfs_signed_digest);
    }

    /// What LibOrbisPkg folds into its header digest: `[0, 64)` and `[0x400, 0x480)`.
    fn digest(&self) -> [u8; 32] {
        let mut h = vec![0u8; 0x1000];
        self.write(&mut h);
        let mut part = h[..64].to_vec();
        part.extend_from_slice(&h[0x400..0x480]);
        sha256(&part)
    }
}

fn write_at(out: &mut File, at: u64, data: &[u8]) -> Result<()> {
    out.seek(SeekFrom::Start(at))?;
    out.write_all(data)?;
    Ok(())
}

fn read_at(out: &mut File, at: u64, buf: &mut [u8]) -> Result<()> {
    out.seek(SeekFrom::Start(at))?;
    out.read_exact(buf)?;
    Ok(())
}

/// Runs `job` over each 64 KiB block of `buf` on every core.
fn each_block(buf: &mut [u8], job: &(dyn Fn(usize, &mut [u8]) + Sync)) {
    let blocks = buf.len() / BS as usize;
    let workers = std::thread::available_parallelism()
        .map_or(4, |n| n.get())
        .min(blocks)
        .max(1);
    let per = blocks.div_ceil(workers);
    let lane = workshop::Lane::current();
    std::thread::scope(|s| {
        for (w, part) in buf.chunks_mut(per * BS as usize).enumerate() {
            s.spawn(move || {
                lane.enter();
                for (k, block) in part.chunks_mut(BS as usize).enumerate() {
                    job(w * per + k, block);
                }
            });
        }
    });
}

/// An entry's two flag words: encrypted or not, and with which key.
fn entry_flags(id: u32) -> (u32, u32) {
    match id {
        0x1 => (0x4000_0000, 0),
        0x10 => (0x6000_0000, 0),
        0x20 => (0xE000_0000, 3 << 12),
        0x80 => (0x6000_0000, 0),
        0x100 => (0x6000_0000, 0),
        0x200 => (0x4000_0000, 0),
        0x400 => (0x8000_0000, 3 << 12),
        0x401 => (0x8000_0000, 2 << 12),
        _ => (0, 0),
    }
}

// The first entries, the same in every package.
const K_KEYS: usize = 0;
const K_IMAGE_KEY: usize = 1;
const K_GENERAL: usize = 2;
const K_METAS: usize = 3;
const K_DIGESTS: usize = 4;
const K_NAMES: usize = 5;

/// FinishPkg's second half: the container of laid out `entries`, with its digests and signature.
fn seal(
    entries: &mut [Entry],
    header: &mut Header,
    content_id: &str,
    passcode: &str,
) -> Result<Vec<u8>> {
    let count = entries.len();
    let mut body = vec![0u8; (BODY_OFFSET + header.body_size) as usize];
    let mut sorted: Vec<usize> = (0..count).collect();
    sorted.sort_by_key(|i| entries[*i].id);
    let mut metas = vec![0u8; count * 32];
    for (i, e) in sorted.iter().enumerate() {
        metas[i * 32..i * 32 + 32].copy_from_slice(&entries[*e].row());
    }
    entries[K_METAS].data = metas;
    for e in entries.iter() {
        let mut data = e.data.clone();
        data.resize(e.size as usize, 0);
        if e.flags1 & 0x8000_0000 != 0 {
            if !data.len().is_multiple_of(16) {
                return format_err("an encrypted entry is not a multiple of 16 bytes");
            }
            let key = package_key(content_id, passcode, (e.flags2 >> 12) & 0xF);
            let mut seed_in = e.row().to_vec();
            seed_in.extend_from_slice(&key);
            let seed = sha256(&seed_in);
            let mut k = [0u8; 16];
            k.copy_from_slice(&seed[16..]);
            let mut iv = [0u8; 16];
            iv.copy_from_slice(&seed[..16]);
            crate::crypto::aes128_cbc_encrypt(&k, iv, &mut data);
        }
        let at = e.offset as usize;
        if at + data.len() > body.len() {
            return format_err("a container entry runs into the image");
        }
        body[at..at + data.len()].copy_from_slice(&data);
    }
    {
        let digests_at = entries[K_DIGESTS].offset as usize;
        for (i, e) in sorted.iter().enumerate().skip(1) {
            let e = &entries[*e];
            let d = sha256(&body[e.offset as usize..(e.offset + e.size) as usize]);
            entries[K_DIGESTS].data[i * 32..i * 32 + 32].copy_from_slice(&d);
            body[digests_at + i * 32..digests_at + i * 32 + 32].copy_from_slice(&d);
        }
        header.body_digest =
            sha256(&body[BODY_OFFSET as usize..(BODY_OFFSET + header.body_size) as usize]);
        header.digest_table = sha256(&entries[K_DIGESTS].data);
        let slice = |e: &Entry, size: u32| &body[e.offset as usize..(e.offset + size) as usize];
        let mut sc = Vec::new();
        for k in [K_KEYS, K_IMAGE_KEY, K_GENERAL, K_METAS, K_DIGESTS] {
            sc.extend_from_slice(slice(&entries[k], entries[k].size));
        }
        header.sc_entries1 = sha256(&sc);
        sc.clear();
        for k in [K_KEYS, K_IMAGE_KEY, K_GENERAL, K_METAS] {
            let size = if k == K_METAS {
                6 * 0x20
            } else {
                entries[k].size
            };
            sc.extend_from_slice(slice(&entries[k], size));
        }
        header.sc_entries2 = sha256(&sc);
    }
    header.write(&mut body);
    let head = sha256(&body[..0xFE0]);
    body[0xFE0..0x1000].copy_from_slice(&head);
    let whole_head = sha256(&body[..0x1000]);
    let signature = mt_wrap(public_key(3), &whole_head);
    body[0x1000..0x1100].copy_from_slice(&signature);
    Ok(body)
}

/// Today (UTC) as `yyyymmdd`.
pub fn today() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    let (y, m, d) = civil_from_days(now.div_euclid(86_400));
    format!("{y:04}{m:02}{d:02}")
}

/// Writes the package of a PS4 DLC that only unlocks what its game has (type AL, LibOrbisPkg's
/// `pkg_ps4_ac_nodata`): `param.sfo` and a debug licence with the entitlement key `key` (zeros:
/// none). `date`: `yyyymmdd`, its creation date.
pub fn write_licence(
    content_id: &str,
    title: &str,
    key: [u8; 16],
    date: &str,
    out: &mut File,
) -> Result<u64> {
    let shaped = content_id.len() == 36
        && content_id.is_ascii()
        && &content_id[6..7] == "-"
        && &content_id[16..20] == "_00-"
        && content_id
            .bytes()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'-' || c == b'_');
    if !shaped {
        return format_err(format!(
            "{content_id} is not a content ID like UP0000-CUSA00000_00-0000000000000000"
        ));
    }
    if !digits(date, 8) {
        return format_err("the date is not yyyymmdd");
    }
    // As much as the 128 bytes of TITLE take, with their end mark.
    let mut fits = title.len().min(127);
    while !title.is_char_boundary(fits) {
        fits -= 1;
    }
    let title = &title[..fits];
    let info = format!("c_date={date}");
    let sfo = param_sfo(&[
        ("ATTRIBUTE", SfoField::Number(0)),
        ("CATEGORY", SfoField::Text("ac", 4)),
        ("CONTENT_ID", SfoField::Text(content_id, 48)),
        ("FORMAT", SfoField::Text("obs", 4)),
        ("PUBTOOLINFO", SfoField::Text(&info, 0x200)),
        ("PUBTOOLVER", SfoField::Number(0x0289_0000)),
        ("TITLE", SfoField::Text(title, 128)),
        ("TITLE_ID", SfoField::Text(&content_id[7..16], 12)),
        ("VERSION", SfoField::Text("01.00", 8)),
    ])?;
    let passcode = DEFAULT_PASSCODE;
    let ekpfs = package_key(content_id, passcode, 1);
    let (licence, licence_info) = license::ps4_license_al(content_id, key);
    // As every package: the fixed ones, then the licence, param.sfo and the reserved one.
    let mut entries = vec![
        Entry::new(0x10, None, entry_keys(content_id, passcode)),
        Entry::new(0x20, None, mt_wrap(&keys::PS4_FAKE_MODULUS, &ekpfs)),
        Entry::new(0x80, None, vec![0u8; 0x180]),
        Entry::new(0x100, None, Vec::new()),
        Entry::new(0x1, None, Vec::new()),
        Entry::new(0x200, None, b"\0param.sfo\0".to_vec()),
        Entry::new(0x400, None, licence),
        Entry::new(0x401, None, licence_info),
        Entry::new(0x1000, Some("param.sfo"), sfo.clone()),
        Entry::new(0x409, None, vec![0u8; 0x2000]),
    ];
    let count = entries.len();
    entries[K_DIGESTS].data = vec![0u8; count * 32];
    let mut offset = BODY_OFFSET;
    for (i, e) in entries.iter_mut().enumerate() {
        (e.flags1, e.flags2) = entry_flags(e.id);
        e.name_offset = u32::from(e.name.is_some());
        e.offset = offset as u32;
        e.size = match i {
            K_METAS => count * 32,
            _ => e.data.len(),
        } as u32;
        offset = align(offset + u64::from(e.size), 16);
    }
    let mut header = Header {
        entry_count: count as u32,
        main_ent_data_size: (2048 + 256 + 0x180 + count * 32 + count * 32) as u32,
        body_size: align(offset, 0x80000) - BODY_OFFSET,
        content_id: content_id.to_string(),
        content_type: CONTENT_TYPE_AL,
        bare: true,
        ..Header::default()
    };
    let major = sha256(b"ATTRIBUTE0x00000000CATEGORYacFORMATobsPUBTOOLVER0x02890000");
    let mut content = vec![0u8; 56];
    content[..36].copy_from_slice(content_id.as_bytes());
    put_be32(&mut content, 48, DRM_PS4);
    put_be32(&mut content, 52, CONTENT_TYPE_AL);
    content.extend_from_slice(&major);
    let g = &mut entries[K_GENERAL].data;
    put_be16(g, 0, 0xD256);
    put_be16(g, 2, 0x100);
    put_be32(g, 0x1C, 0x2 | 0x8 | 0x20 | 0x40); // no digest of a game's image
    g[0x20..0x40].copy_from_slice(&sha256(&content));
    g[0x60..0x80].copy_from_slice(&header.digest());
    g[0xA0..0xC0].copy_from_slice(&major);
    g[0xC0..0xE0].copy_from_slice(&sha256(&sfo));
    let package = seal(&mut entries, &mut header, content_id, passcode)?;
    write_at(out, 0, &package)?;
    out.sync_all()?;
    Ok(package.len() as u64)
}

/// Writes the PS4 package of the game in `tree` to `out` (empty, readable and writable); see
/// the module docs. `progress` hears each step's bytes done and total.
pub fn write(
    tree: &mut dyn SourceTree,
    out: &mut File,
    options: &Options,
    progress: &mut dyn FnMut(Step, u64, u64),
    cancel: &AtomicBool,
) -> Result<Written> {
    match write_phase(tree, out, options, Phase::Whole, progress, cancel)? {
        Made::Package(w) => Ok(w),
        Made::Stash(_) => format_err("no package was made"),
    }
}

fn write_phase(
    tree: &mut dyn SourceTree,
    out: &mut File,
    options: &Options,
    mut phase: Phase,
    progress: &mut dyn FnMut(Step, u64, u64),
    cancel: &AtomicBool,
) -> Result<Made> {
    if !matches!(phase, Phase::Whole) && options.zlib_level == 0 {
        return format_err("a package made in two parts is a compressed one");
    }
    let passcode = DEFAULT_PASSCODE;
    let update = options.base.as_ref();
    let (sfo_path, mut sfo) = game_sfo(tree, update.is_some())?;
    let content_id = sfo.display("CONTENT_ID");
    let addon = sfo.display("CATEGORY") == "ac";
    if update.is_some_and(|b| b.content_id != content_id) {
        return format_err("the update is for another game than the package it is to go over");
    }
    let content_type = if addon {
        CONTENT_TYPE_AC
    } else {
        CONTENT_TYPE_GD
    };
    let text = |s: &Sfo, k: &str| Some(s.display(k).trim().to_string()).filter(|t| !t.is_empty());
    let title = text(&sfo, "TITLE");
    let title_id = text(&sfo, "TITLE_ID");

    // GP4/Gp4Creator.cs keeps c_date and c_time from PUBTOOLINFO.
    let info = sfo.display("PUBTOOLINFO");
    let item = |key: &str| {
        info.split(',')
            .find_map(|i| i.strip_prefix(key))
            .unwrap_or_default()
            .to_string()
    };
    let (mut c_date, mut c_time) = (item("c_date="), item("c_time="));
    if !digits(&c_date, 8) {
        c_date.clear();
        c_time.clear();
    }
    if !c_time.is_empty() && !digits(&c_time, 6) {
        c_time.clear();
    }
    let sfo_dated = !c_date.is_empty();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    if !sfo_dated {
        let (y, m, d) = civil_from_days(options.time.unwrap_or(now).div_euclid(86_400));
        c_date = format!("{y:04}{m:02}{d:02}");
    }
    let num = |s: &str, at: usize, n: usize| -> i64 { s[at..at + n].parse().unwrap_or(0) };
    let dated = sfo_dated.then(|| {
        let mut t = days_from_civil(
            num(&c_date, 0, 4),
            num(&c_date, 4, 2) as u32,
            num(&c_date, 6, 2) as u32,
        ) * 86_400;
        if !c_time.is_empty() {
            t += num(&c_time, 0, 2) * 3600 + num(&c_time, 2, 2) * 60 + num(&c_time, 4, 2);
        }
        t
    });
    let time = options.time.or(dated).unwrap_or(now);

    // The game's folders, the top sce_sys spelt as the console spells it.
    let mut root = Node::default();
    let left_out_trophy = extra_trophy(tree)?;
    let listed: Vec<(String, u64)> = tree
        .files()
        .iter()
        .filter(|f| left_out_trophy.as_ref() != Some(&f.path))
        .map(|f| (f.path.clone(), f.size))
        .collect();
    let canonical = |path: &str| -> Vec<String> {
        let mut parts: Vec<String> = path
            .split('/')
            .filter(|p| !p.is_empty())
            .map(str::to_string)
            .collect();
        if parts.len() > 1 && parts[0].eq_ignore_ascii_case("sce_sys") {
            parts[0] = "sce_sys".into();
        }
        parts
    };
    for (path, size) in &listed {
        let parts = canonical(path);
        let Some((name, dirs)) = parts.split_last() else {
            continue;
        };
        let mut node = &mut root;
        for d in dirs {
            node = node.dirs.entry(d.clone()).or_default();
        }
        if path == &sfo_path {
            node.files.insert("param.sfo".into(), (path.clone(), *size));
        } else {
            node.files.insert(name.clone(), (path.clone(), *size));
        }
    }
    let empty: Vec<String> = tree.empty_dirs().to_vec();
    for d in &empty {
        let mut node = &mut root;
        for p in canonical(d) {
            node = node.dirs.entry(p).or_default();
        }
    }

    // The project's order (pkg_makegp4's): sce_sys first at the top; in each folder,
    // sub-folders holding entry files first (by their lowest entry ID), then the others by
    // name; entry files first (by ID), then the others by name.
    fn lowest(node: &Node, rel: &str) -> u64 {
        let mut best = u64::MAX;
        for (name, child) in &node.dirs {
            best = best.min(lowest(child, &format!("{rel}{name}/")));
        }
        for name in node.files.keys() {
            if let Some(id) = entry_of(Some(&format!("{rel}{name}"))) {
                best = best.min(u64::from(id));
            }
        }
        best
    }
    struct Walk {
        fs: FsTree,
        sce_sys: Option<usize>,
        licence: Option<(String, String)>,
        licence_info: Option<(String, String)>,
        /// sce_sys files that become entries: (ID, name, source path).
        entries: Vec<(u32, String, String)>,
        empty_dirs: Vec<String>,
        /// An add-on reads as its image alone, so its trophy sets stay there.
        addon: bool,
        update: bool,
        late: BTreeMap<String, u64>,
    }
    fn add(w: &mut Walk, node: &Node, dir: usize, rel: Option<&str>, path: &str) {
        let top = dir == 0;
        let mut dirs: Vec<(&String, &Node)> = node.dirs.iter().collect();
        dirs.sort_by(|a, b| {
            let (sa, sb) = (top && a.0 == "sce_sys", top && b.0 == "sce_sys");
            sb.cmp(&sa)
                .then_with(|| {
                    let l = |n: &(&String, &Node)| match rel {
                        Some(r) => lowest(n.1, &format!("{r}{}/", n.0)),
                        None => u64::MAX,
                    };
                    l(a).cmp(&l(b))
                })
                .then_with(|| a.0.as_bytes().cmp(b.0.as_bytes()))
        });
        let mut files: Vec<(&String, &(String, u64))> = node.files.iter().collect();
        let id_of = |name: &str| -> u64 {
            rel.and_then(|r| entry_of(Some(&format!("{r}{name}"))))
                .map_or(u64::MAX, u64::from)
        };
        files.sort_by(|a, b| {
            id_of(a.0)
                .cmp(&id_of(b.0))
                .then_with(|| a.0.as_bytes().cmp(b.0.as_bytes()))
        });
        for (name, child) in dirs {
            let index = w.fs.add_dir(dir, name);
            let is_sce_sys = top && name == "sce_sys";
            if is_sce_sys {
                w.sce_sys = Some(index);
            }
            let child_rel = if is_sce_sys {
                Some(String::new())
            } else {
                rel.map(|r| format!("{r}{name}/"))
            };
            let child_path = format!("{path}{name}/");
            if child.dirs.is_empty() && child.files.is_empty() {
                w.empty_dirs
                    .push(child_path.trim_end_matches('/').to_string());
            }
            add(w, child, index, child_rel.as_deref(), &child_path);
        }
        for (name, (src, size)) in files {
            if rel == Some("") {
                if name == "license.dat" {
                    w.licence = Some((src.clone(), format!("{path}{name}")));
                    continue;
                }
                if name == "license.info" {
                    w.licence_info = Some((src.clone(), format!("{path}{name}")));
                    continue;
                }
                // An update has the game's title, licence and chunk table.
                if generated(name) || (w.update && name == "nptitle.dat") {
                    continue;
                }
                if let Some(id) = entry_id_for_name(name) {
                    w.entries.push((id, name.clone(), src.clone()));
                    continue;
                }
            }
            if let Some(rel) = rel.filter(|_| !w.addon) {
                let name = format!("{rel}{name}");
                // Made anew: the chunk table of the package this update belongs to.
                if w.update && entry_id_for_path(&name) == Some(0x1008) {
                    continue;
                }
                let changes = |id: &u32| w.update && (0x1260..0x1280).contains(id);
                if let Some(id) =
                    trophy_entry(&name).or_else(|| entry_id_for_path(&name).filter(changes))
                {
                    w.entries.push((id, name, src.clone()));
                    continue;
                }
            }
            let late = w.late.contains_key(src);
            w.fs.add_file(FsFile {
                name: name.clone(),
                parent: dir,
                size: *size,
                csize: *size,
                compress: false,
                payload: Payload::Source(src.clone()),
                late,
            });
        }
    }
    let mut w = Walk {
        fs: FsTree::new(),
        sce_sys: None,
        licence: None,
        licence_info: None,
        entries: Vec::new(),
        empty_dirs: Vec::new(),
        addon,
        update: update.is_some(),
        late: match &phase {
            Phase::Whole => BTreeMap::new(),
            Phase::Begin(late) => (*late).clone(),
            Phase::Finish(stash, _) => stash.late.clone(),
        },
    };
    add(&mut w, &root, 0, None, "");
    // Trophy entries after the other sce_sys ones.
    w.entries.sort_by_key(|(id, _, _)| *id >= 0x1400);
    let Some(sce_sys) = w.sce_sys else {
        return format_err("the game has no sce_sys folder");
    };
    let mut files: Vec<Expected> = Vec::new();
    let mut fs = w.fs;
    for f in fs.files.iter_mut().filter(|f| f.late) {
        let Payload::Source(path) = &f.payload else {
            continue;
        };
        let most = w.late[path];
        if f.size > most {
            return format_err(format!(
                "{path} takes {} bytes, more than the {most} left for it",
                f.size
            ));
        }
        if matches!(phase, Phase::Begin(_)) {
            (f.size, f.csize) = (most, most);
        }
    }
    // A game needs a keystone; the one for the passcode when it has none.
    let made_keystone = !addon
        && update.is_none()
        && !fs.dirs[sce_sys]
            .files
            .iter()
            .any(|f| fs.files[*f].name == "keystone");
    // Its entries aren't in the image, and an add-on reads as its image alone.
    let bare_sce_sys =
        addon && fs.dirs[sce_sys].files.is_empty() && fs.dirs[sce_sys].dirs.is_empty();
    if made_keystone {
        let keystone = keys::PS4_KEYSTONE.to_vec();
        fs.add_file(FsFile {
            name: "keystone".into(),
            parent: sce_sys,
            size: keystone.len() as u64,
            csize: keystone.len() as u64,
            compress: false,
            payload: Payload::Memory(keystone),
            late: false,
        });
    }
    // The game's licence when it has a whole one, else a debug one.
    let mut read_small = |src: &str, max: u64| -> Result<Vec<u8>> {
        let size = listed.iter().find(|(p, _)| p == src).map_or(0, |(_, s)| *s);
        if size > max {
            return format_err(format!(
                "{src} is too large for a package's sce_sys ({size} bytes)"
            ));
        }
        let bytes = tree.read(src)?;
        if bytes.len() as u64 != size {
            return format_err(format!("{src} changed while it was being packaged"));
        }
        Ok(bytes)
    };
    let kept = match (&w.licence, &w.licence_info) {
        (Some((dat, _)), Some((info, _))) => {
            let (d, i) = (read_small(dat, 0x10000)?, read_small(info, 0x10000)?);
            (d.len() == 0x400 && i.len() == 0x200).then_some((d, i))
        }
        _ => None,
    };
    // An add-on's own licence may be a retail one: a debug one with its entitlement key.
    let ac_key = kept
        .as_ref()
        .map(|(_, info)| info)
        .filter(|i| i[..36] == *content_id.as_bytes() && i[0x44..0x48] == [0, 0, 0, 0x1B])
        .map_or([0u8; 16], |i| i[0x30..0x40].try_into().expect("16 bytes"));
    let ac_key = options.entitlement_key.unwrap_or(ac_key);
    let kept = kept.filter(|_| !addon);
    let made_licence = kept.is_none();
    let (licence, licence_info) = kept.unwrap_or_else(|| {
        if addon {
            return license::ps4_license_ac(&content_id, ac_key);
        }
        (
            license::license_dat_for(&content_id, DRM_PS4 as u16, CONTENT_TYPE_GD as u16).to_vec(),
            license::license_info_for(&content_id, CONTENT_TYPE_GD as u16).to_vec(),
        )
    });
    // The entries are held in memory and their offsets are 32-bit.
    let total = (w.entries.iter())
        .filter_map(|(_, _, src)| listed.iter().find(|(p, _)| p == src))
        .fold(0u64, |sum, (_, size)| sum.saturating_add(*size));
    if total > 512 << 20 {
        return format_err(format!(
            "the game's sce_sys files are too large for a package's container ({total} bytes)"
        ));
    }
    let mut file_entries = Vec::new();
    for (id, name, src) in &w.entries {
        if name == "param.sfo" {
            continue;
        }
        file_entries.push((*id, name.clone(), read_small(src, 256 << 20)?));
    }

    // The game's own PlayGo table: the one with more chunks, as a package made with one chunk
    // keeps the game's in sce_sys/app. A game waits for chunks the package doesn't have.
    let mut playgo: Option<PlayGo> = None;
    for wanted in ["sce_sys/playgo-chunk.dat", "sce_sys/app/playgo-chunk.dat"] {
        let found = listed
            .iter()
            .find(|(p, size)| canonical(p).join("/") == wanted && *size <= MAX_PLAYGO_BYTES);
        if let Some((path, _)) = found {
            if let Some(t) = PlayGo::parse(&read_small(path, MAX_PLAYGO_BYTES)?) {
                if playgo
                    .as_ref()
                    .is_none_or(|p| t.chunks.len() > p.chunks.len())
                {
                    playgo = Some(t);
                }
            }
        }
    }
    let playgo = playgo
        .filter(|p| p.chunks.len() > 1)
        .unwrap_or_else(PlayGo::generated);

    // The inner PFS, and the signed, encrypted outer one holding it.
    let ekpfs = package_key(&content_id, passcode, 1);
    let inner = Pfs::plan(
        fs,
        PfsProps {
            sign: false,
            encrypt: false,
            min_blocks: if addon { 0 } else { 0x55 },
            time,
            ekpfs: [0; 32],
            seed: [0; 16],
            room: 0,
        },
    )?;
    let inner_size = inner.size();
    let sealed = match &phase {
        Phase::Finish(s, _) => Some(s.room),
        _ => None,
    };
    let mut pfsc = pfsc_header(inner_size, sealed.map_or(0, |r| r.header));
    let mut image = InnerImage {
        pfs: &inner,
        meta: inner.metadata(),
        extents: inner.extents(),
        tree,
        hashes: Hashes {
            done: HashMap::new(),
            open: None,
        },
        stash: None,
        sealed: None,
    };

    // The entries, in body order.
    // A game's only: an add-on has no PlayGo entries.
    const K_CHUNK_DAT: usize = 6;
    const K_CHUNK_SHA: usize = 7;
    let k_sfo = if addon {
        8
    } else if update.is_some() {
        9
    } else {
        11
    };
    let mut entries = vec![
        Entry::new(0x10, None, entry_keys(&content_id, passcode)),
        Entry::new(0x20, None, mt_wrap(&keys::PS4_FAKE_MODULUS, &ekpfs)),
        Entry::new(0x80, None, vec![0u8; 0x180]),
        Entry::new(0x100, None, Vec::new()),
        Entry::new(0x1, None, Vec::new()),
        Entry::new(0x200, None, Vec::new()),
    ];
    if !addon {
        entries.extend([
            Entry::new(
                0x1001,
                Some("playgo-chunk.dat"),
                playgo.chunk_dat(&content_id, 0, 0),
            ),
            Entry::new(0x1002, Some("playgo-chunk.sha"), Vec::new()),
            Entry::new(0x1003, Some("playgo-manifest.xml"), playgo.manifest()),
        ]);
    }
    if update.is_none() {
        entries.extend([
            Entry::new(0x400, None, licence),
            Entry::new(0x401, None, licence_info),
        ]);
    }
    entries.extend([
        Entry::new(0x1000, Some("param.sfo"), Vec::new()),
        Entry::new(0x409, None, vec![0u8; 0x2000]),
    ]);
    if let Some(base) = update {
        entries[K_GENERAL].data = vec![0u8; 0x1C0];
        let table = base.chunk_dat.clone();
        entries.push(Entry::new(0x1008, Some("app/playgo-chunk.dat"), table));
    }
    for (id, name, data) in file_entries {
        entries.push(Entry::new(id, Some(&name), data));
    }
    let count = entries.len();
    entries[K_DIGESTS].data = vec![0u8; count * 32];

    // Names: "" first, then each named entry in .NET's order.
    let mut names = vec![0u8];
    {
        let mut order: Vec<usize> = (0..count).collect();
        order.sort_by(|a, b| match (&entries[*a].name, &entries[*b].name) {
            (Some(x), Some(y)) => dotnet_cmp(x, y),
            (None, Some(_)) => Ordering::Less,
            (Some(_), None) => Ordering::Greater,
            (None, None) => Ordering::Equal,
        });
        let mut table: Vec<(String, u32)> = Vec::new();
        for i in order {
            let Some(name) = entries[i].name.clone().filter(|n| !n.is_empty()) else {
                continue;
            };
            if let Some((_, at)) = table.iter().find(|(n, _)| *n == name) {
                entries[i].name_offset = *at;
                continue;
            }
            entries[i].name_offset = names.len() as u32;
            table.push((name.clone(), names.len() as u32));
            names.extend_from_slice(name.as_bytes());
            names.push(0);
        }
    }
    entries[K_NAMES].data = names;

    // Stored: one pass. zlib: laid out first for every block stored (the most it takes), the
    // blocks compressed into where stored data would start; then for their real size, which only
    // moves the data down, and `write_outer` reads ahead of what it writes.
    let mut pfsc_size = pfsc.len() as u64 + inner_size;
    let mut header = Header {
        content_id: content_id.clone(),
        content_type,
        update: update.is_some(),
        ..Header::default()
    };
    let mut sfo_out;
    let mut blanked;
    let outer = loop {
        let mut outer_tree = FsTree::new();
        outer_tree.add_file(FsFile {
            name: "pfs_image.dat".into(),
            parent: 0,
            size: pfsc_size,
            csize: inner_size,
            compress: true,
            payload: Payload::Inner,
            late: false,
        });
        let outer = Pfs::plan(
            outer_tree,
            PfsProps {
                sign: true,
                encrypt: true,
                min_blocks: 0,
                time,
                ekpfs,
                seed: [0; 16],
                room: sealed.map_or(0, |r| r.file),
            },
        )?;
        let pfs_size = outer.size();

        // param.sfo as the package stores it.
        let first_package_size = 0x80000 + pfs_size; // what BuildPkg has at this point
        let tool_info = format!(
            "c_date={c_date}{},img0_l0_size={},img0_l1_size=0,img0_sc_ksize=512,img0_pc_ksize=832",
            if c_time.is_empty() {
                String::new()
            } else {
                format!(",c_time={c_time}")
            },
            first_package_size.div_ceil(1 << 20)
        );
        sfo.set(SfoEntry {
            key: "PUBTOOLINFO".into(),
            format: SFO_UTF8,
            text: tool_info.into_bytes(),
            number: 0,
            max_length: 0x200,
        });
        sfo.set(SfoEntry {
            key: "PUBTOOLVER".into(),
            format: SFO_INTEGER,
            text: Vec::new(),
            number: 0x0289_0000,
            max_length: 4,
        });
        sfo_out = sfo.write();
        blanked = crate::ps4_merge::blank_addcont(&mut sfo_out);
        entries[k_sfo].data = sfo_out.clone();

        // Offsets and sizes (BuildPkg's second pass). LibOrbisPkg reserves the PlayGo chunk
        // digests' room from an estimate made before the entries are laid out and gives up when the
        // package outgrows it; there, and only there, the room needed is reserved (Alembic's fix).
        let mut chunk_room = 0u64;
        loop {
            let mut offset = BODY_OFFSET;
            for i in 0..count {
                let (f1, f2) = entry_flags(entries[i].id);
                entries[i].flags1 = f1;
                entries[i].flags2 = f2;
                entries[i].offset = offset as u32;
                let size = if i == K_METAS {
                    (count * 32) as u64
                } else if !addon && i == K_CHUNK_SHA {
                    // Estimated from the entries so far (metas: one per entry up to this one).
                    let sum: u64 = (0..count)
                        .map(|j| {
                            let length = if j == K_METAS {
                                (i as u64 + 1) * 32
                            } else if j == K_CHUNK_SHA {
                                0
                            } else {
                                entries[j].data.len() as u64
                            };
                            align(length, 16)
                        })
                        .sum();
                    let mut estimate = align(BODY_OFFSET + sum, 0x80000) + pfs_size;
                    estimate += (estimate + 16) / BS * 4;
                    if chunk_room != 0 {
                        chunk_room
                    } else {
                        estimate / BS * 4
                    }
                } else {
                    entries[i].data.len() as u64
                };
                entries[i].size = size as u32;
                offset = align(offset + size, 16);
            }
            let body = offset - BODY_OFFSET;
            header.entry_count = count as u32;
            header.body_size = align(BODY_OFFSET + body, 0x80000) - BODY_OFFSET;
            header.main_ent_data_size =
                (2048 + 256 + entries[K_GENERAL].data.len() + count * 32 + count * 32) as u32;
            if let Some(room) = sealed {
                if BODY_OFFSET + header.body_size > room.body {
                    return format_err("the package's tables outgrew the room kept for them");
                }
                header.body_size = room.body - BODY_OFFSET;
            }
            header.pfs_offset = BODY_OFFSET + header.body_size;
            header.pfs_size = pfs_size;
            header.package_size = header.body_size + BODY_OFFSET + pfs_size;
            if addon {
                break;
            }
            let chunk_sha = 4 * (header.package_size / BS);
            if chunk_sha > u64::from(entries[K_CHUNK_SHA].size) {
                if chunk_room >= chunk_sha {
                    return format_err("the PlayGo chunk digests do not fit");
                }
                chunk_room = chunk_sha;
                continue;
            }
            entries[K_CHUNK_SHA].size = chunk_sha as u32;
            entries[K_CHUNK_SHA].data = vec![0u8; chunk_sha as usize];
            entries[K_CHUNK_DAT].data =
                playgo.chunk_dat(&content_id, header.package_size, inner_size);
            header.promote_size = (header.body_size + BODY_OFFSET) as u32;
            break;
        }

        let data_at = header.pfs_offset + outer.file_start[0] * BS + pfsc.len() as u64;
        match image.stash {
            _ if options.zlib_level == 0 => {}
            // No `set_len`: the drive would hold room for every block stored until the end.
            None => {
                let (at, mut offsets) = (data_at, vec![0]);
                let (mut blocks, mut of) = (0..inner_size / BS, 2 * inner_size);
                let mut room = Room {
                    body: 0,
                    header: pfsc.len() as u64,
                    file: pfsc_size,
                };
                let mut sealer = None;
                let (xts, sign) = outer_keys(&ekpfs, &[0; 16]);
                let mut started = Sealer {
                    xts,
                    sign,
                    at,
                    block: outer.file_start[0] + pfsc.len() as u64 / BS,
                    sigs: Vec::new(),
                    rest: Vec::new(),
                };
                // Only the header and the inodes say how long the late files are.
                let head = 1 + inner.dinode_block_count;
                let mut stored = 0;
                match &phase {
                    Phase::Whole => {}
                    Phase::Begin(_) => {
                        room.body = header.pfs_offset + BODY_ROOM;
                        started.at += BODY_ROOM;
                        sealer = Some(started);
                        blocks.end = inner.first_late;
                        of = blocks.end * BS;
                        stored = head;
                    }
                    Phase::Finish(s, _) => {
                        let known: HashMap<&str, (u64, [u8; 32])> = (s.files.iter())
                            .map(|(p, n, h)| (p.as_str(), (*n, *h)))
                            .collect();
                        let mut early = 0;
                        for (f, file) in inner.tree.files.iter().enumerate() {
                            if file.late {
                                continue;
                            }
                            let path = inner.tree.file_path(f);
                            match known.get(path.as_str()) {
                                Some((size, hash)) if *size == file.size => {
                                    image.hashes.done.insert(f, *hash);
                                }
                                _ => {
                                    return format_err(format!(
                                        "{path} isn't what the package was begun with"
                                    ))
                                }
                            }
                            early += 1;
                        }
                        if early != known.len()
                            || s.first_late != inner.first_late
                            || s.offsets.len() as u64 != s.first_late + 1
                        {
                            return format_err("the game isn't the one the package was begun with");
                        }
                        if at != s.at {
                            return format_err("the package's data is not where it belongs");
                        }
                        offsets = s.offsets.clone();
                        blocks.start = s.first_late;
                        of = (blocks.end - blocks.start) * BS;
                        let len = offsets[offsets.len() - 1];
                        let mut kept = vec![0u8; (len / BS * 32 + len % BS) as usize];
                        read_at(out, 0, &mut kept)?;
                        let (sigs, rest) = kept.split_at((len / BS * 32) as usize);
                        started.sigs = (sigs.chunks(32))
                            .map(|s| s.try_into().expect("32 bytes"))
                            .collect();
                        started.rest = rest.to_vec();
                        sealer = Some(started);
                    }
                }
                let before = match sealer {
                    Some(_) => blocks.start * BS,
                    None => 0,
                };
                compress(
                    &mut image,
                    &mut |at_data, data| match &mut sealer {
                        Some(s) => s.push(out, data),
                        None => write_at(out, at + at_data, data),
                    },
                    blocks,
                    stored,
                    &mut offsets,
                    options.zlib_level,
                    &mut |done| progress(Step::Write, done - before, of),
                    cancel,
                )?;
                match &mut phase {
                    Phase::Whole => {}
                    Phase::Begin(late) => {
                        let Some(sealer) = sealer else {
                            return format_err("nothing was packed");
                        };
                        debug_assert_eq!(sealer.len(), offsets[offsets.len() - 1]);
                        let mut kept: Vec<u8> = sealer.sigs.concat();
                        kept.extend_from_slice(&sealer.rest);
                        if kept.len() as u64 > sealer.at {
                            return format_err("no room for the signatures before the data");
                        }
                        write_at(out, 0, &kept)?;
                        out.sync_all()?;
                        let files = (inner.tree.files.iter().enumerate())
                            .filter(|(_, file)| !file.late)
                            .map(|(f, file)| {
                                let path = inner.tree.file_path(f);
                                let hash = match image.hashes.done.get(&f) {
                                    Some(h) => *h,
                                    None if file.size == 0 => sha256(&[]),
                                    None => {
                                        return format_err(format!(
                                            "{path} was not read in order while it was packaged"
                                        ))
                                    }
                                };
                                Ok((path, file.size, hash))
                            })
                            .collect::<Result<_>>()?;
                        return Ok(Made::Stash(Stash {
                            time,
                            zlib_level: options.zlib_level,
                            room,
                            at: sealer.at,
                            first_late: inner.first_late,
                            offsets,
                            files,
                            late: (*late).clone(),
                        }));
                    }
                    // Behind what `begin` wrote: that is as it was until `commit`.
                    Phase::Finish(..) => {
                        if let Some(mut s) = sealer {
                            s.end(out)?;
                            // Those of the image's own tables are written with the header.
                            image.sealed = Some((head, s.sigs));
                        }
                    }
                }
                let header = pfsc.len() as u64;
                for (i, o) in offsets.iter().enumerate() {
                    put64(&mut pfsc, 0x400 + i * 8, header + o);
                }
                let len = offsets[offsets.len() - 1];
                pfsc_size = header + len;
                image.stash = Some((at, len));
                continue;
            }
            Some((at, _)) if image.sealed.is_some() && data_at != at => {
                return format_err("the package's data is not where it belongs")
            }
            // ponytail: a stash that grew past where it was written fails here; re-run with `stored`.
            Some((at, _)) if data_at > at => {
                return format_err("the compressed image would start after where it was written")
            }
            Some(_) => {}
        }
        break outer;
    };
    let pfs_size = outer.size();

    if let Phase::Finish(_, commit) = &mut phase {
        commit()?;
    }
    // The outer PFS, straight into the package; then the stash past its end cut off.
    if image.stash.is_none() {
        out.set_len(header.package_size)?;
    }
    let signed = write_outer(
        &outer,
        out,
        header.pfs_offset,
        &pfsc,
        &mut image,
        // One scale across both passes: the compress pass is the first half.
        &mut |done| match options.zlib_level {
            0 => progress(Step::Write, done, pfsc_size),
            _ if matches!(phase, Phase::Finish(..)) => {}
            _ => {
                let part =
                    (u128::from(done) * u128::from(inner_size)) / u128::from(pfsc_size.max(1));
                progress(Step::Write, inner_size + part as u64, 2 * inner_size)
            }
        },
        cancel,
    )?;
    out.set_len(header.package_size)?;
    let hashes = image.hashes.done;

    // Read back: the image's digests and the PlayGo chunk digests.
    {
        let mut whole = Sha256::new();
        // None in an add-on.
        let mut chunks = (!addon).then(|| &mut entries[K_CHUNK_SHA].data);
        let mut buf = vec![0u8; BATCH * BS as usize];
        let mut done = 0u64;
        // What was not just written is looked at too: every block of the image as it was signed.
        let (xts, sign) = outer_keys(&ekpfs, &[0; 16]);
        let start = outer.file_start[0];
        let damaged = AtomicBool::new(false);
        progress(Step::Hash, 0, pfs_size);
        while done < pfs_size {
            if workshop::checkpoint(cancel) {
                return Err(Error::Cancelled);
            }
            let n = (buf.len() as u64).min(pfs_size - done) as usize;
            read_at(out, header.pfs_offset + done, &mut buf[..n])?;
            if done == 0 {
                header.pfs_signed_digest = sha256(&buf[..BS as usize]);
            }
            let first = (header.pfs_offset + done) / BS;
            let blocks = n / BS as usize;
            whole.update(&buf[..n]);
            let number = done / BS;
            let mut digests = vec![[0u8; 4]; blocks];
            {
                let slots: Vec<std::sync::Mutex<[u8; 4]>> =
                    (0..blocks).map(|_| std::sync::Mutex::new([0; 4])).collect();
                each_block(&mut buf[..n], &|k, block| {
                    let d = sha256(block);
                    if let Ok(mut s) = slots[k].lock() {
                        s.copy_from_slice(&d[..4]);
                    }
                    let b = number + k as u64;
                    let Some(sig) = b.checked_sub(start).and_then(|i| signed.get(i as usize))
                    else {
                        return;
                    };
                    for (s, sector) in block.chunks_mut(SECTOR as usize).enumerate() {
                        xts.decrypt(b * (BS / SECTOR) + s as u64, sector);
                    }
                    if hmac_sha256(&sign, &[block]) != *sig {
                        damaged.store(true, std::sync::atomic::Ordering::Relaxed);
                    }
                });
                for (k, s) in slots.into_iter().enumerate() {
                    digests[k] = s.into_inner().unwrap_or_default();
                }
            }
            for (k, d) in digests.iter().enumerate() {
                let Some(chunks) = chunks.as_mut() else {
                    break;
                };
                let at = ((first + k as u64) * 4) as usize;
                chunks[at..at + 4].copy_from_slice(d);
            }
            if damaged.load(std::sync::atomic::Ordering::Relaxed) {
                return format_err(
                    "the drive gave back other data than was written: the package is damaged",
                );
            }
            done += n as u64;
            progress(Step::Hash, done, pfs_size);
        }
        header.pfs_image_digest = whole.finalize().into();
    }

    // FinishPkg: general digests, body, body digests, header, its digest and signature.
    {
        let mut major = format!("ATTRIBUTE{}", sfo.display("ATTRIBUTE"));
        if sfo.find("ATTRIBUTE2").is_some() {
            major += &format!("ATTRIBUTE2{}", sfo.display("ATTRIBUTE2"));
        }
        major += &format!(
            "CATEGORY{}FORMAT{}PUBTOOLVER{}",
            sfo.display("CATEGORY"),
            sfo.display("FORMAT"),
            sfo.display("PUBTOOLVER")
        );
        let major_digest = sha256(major.as_bytes());
        let mut content = vec![0u8; 56];
        content[..36].copy_from_slice(content_id.as_bytes());
        put_be32(&mut content, 48, DRM_PS4);
        put_be32(&mut content, 52, content_type);
        content.extend_from_slice(&header.pfs_image_digest);
        content.extend_from_slice(&major_digest);
        let content_digest = sha256(&content);
        let param_digest = sha256(&sfo_out);
        let head = header.digest();
        let g = &mut entries[K_GENERAL].data;
        put_be16(g, 0, 0xD256);
        put_be16(g, 2, 0x100);
        put_be32(g, 0x1C, 0x2 | 0x4 | 0x8 | 0x20 | 0x40);
        g[0x20..0x40].copy_from_slice(&content_digest);
        g[0x40..0x60].copy_from_slice(&header.pfs_image_digest);
        g[0x60..0x80].copy_from_slice(&head);
        g[0xA0..0xC0].copy_from_slice(&major_digest);
        g[0xC0..0xE0].copy_from_slice(&param_digest);
        if let Some(base) = update {
            put_be16(g, 2, 0x101);
            put_be32(g, 0x1C, 0x2 | 0x4 | 0x8 | 0x20 | 0x40 | 0x400 | 0x1000);
            g[0x140..0x160].copy_from_slice(&base.content);
            g[0x180..0x1A0].copy_from_slice(&base.game);
        }
    }
    let body = seal(&mut entries, &mut header, &content_id, passcode)?;
    write_at(out, 0, &body)?;
    // On the drive before the package is read back and named: `File::flush` does nothing, and
    // a write the system only reports late (a full or failing drive, a network share) then
    // went unseen, leaving a package under its name that was not all there.
    out.sync_all()?;

    // What the package reads back as: the image's files, then the container's.
    for (f, file) in inner.tree.files.iter().enumerate() {
        let path = inner.tree.file_path(f).trim_start_matches('/').to_string();
        let sha = match hashes.get(&f) {
            Some(h) => *h,
            None if file.size == 0 => sha256(&[]),
            None => {
                return format_err(format!(
                    "{path} was not read in order while it was packaged"
                ))
            }
        };
        files.push(Expected {
            path,
            size: file.size,
            sha256: sha,
        });
    }
    for e in entries.iter().filter(|_| !addon) {
        let name = match (e.id, &e.name) {
            (0x400, _) => "license.dat".to_string(),
            (0x401, _) => "license.info".to_string(),
            (0x409, _) => "psreserved.dat".to_string(),
            (_, Some(n)) if e.id >= 0x400 => n.clone(),
            _ => continue,
        };
        let path = format!("sce_sys/{name}");
        // A trophy entry is also a file of the image: it reads back once, as that one.
        if files.iter().any(|f| f.path.eq_ignore_ascii_case(&path)) {
            continue;
        }
        let mut data = e.data.clone();
        data.resize(e.size as usize, 0);
        files.push(Expected {
            path,
            size: data.len() as u64,
            sha256: sha256(&data),
        });
    }
    files.sort_by(|a, b| a.path.cmp(&b.path));
    let mut empty_dirs = w.empty_dirs;
    if bare_sce_sys && !empty_dirs.iter().any(|d| d == "sce_sys") {
        empty_dirs.push("sce_sys".into());
    }
    empty_dirs.sort();
    Ok(Made::Package(Written {
        kind: match (addon, update) {
            (true, _) => Ps4Kind::Addon,
            (_, Some(_)) => Ps4Kind::Patch,
            _ => Ps4Kind::Game,
        },
        content_id,
        title,
        title_id,
        size: header.package_size,
        files,
        empty_dirs,
        made_licence,
        made_keystone,
        blanked,
        chunks: if addon { 0 } else { playgo.chunks.len() },
        left_out_trophy,
    }))
}

/// The outer image (signed and encrypted) at `offset` of `out`: its one file is `pfsc` then
/// the inner image's blocks, or its `stash`; what is `sealed` is there. Returns each of the
/// file's blocks' signatures when some were.
fn write_outer(
    m: &Pfs,
    out: &mut File,
    offset: u64,
    pfsc: &[u8],
    inner: &mut InnerImage,
    progress: &mut dyn FnMut(u64),
    cancel: &AtomicBool,
) -> Result<Vec<[u8; 32]>> {
    let bs = BS;
    let mut meta = m.metadata();
    // Indirect blocks are metadata too (they get the data blocks' signatures).
    for s in &m.final_sigs {
        meta.entry(s.block)
            .or_insert_with(|| vec![0u8; bs as usize]);
    }
    let (xts, sign_key) = outer_keys(&m.p.ekpfs, &m.p.seed);
    let encrypt = |block: u64, data: &mut [u8]| {
        if m.p.encrypt && block != 0 && block != m.empty_block {
            encrypt_block(&xts, block, data);
        }
    };
    fn put_sig(meta: &mut BTreeMap<u64, Vec<u8>>, s: &Sig, d: &[u8; 32]) {
        let (b, within) = (s.offset / BS, (s.offset % BS) as usize);
        if let Some(block) = meta.get_mut(&b) {
            block[within..within + 32].copy_from_slice(d);
            block[within + 32..within + 36].copy_from_slice(&(s.block as u32).to_le_bytes());
        }
    }

    // Data blocks: folders from memory; the file read, signed and encrypted on every core.
    for s in &m.data_sigs {
        if let Some(block) = meta.get(&s.block) {
            let d = hmac_sha256(&sign_key, &[block]);
            put_sig(&mut meta, s, &d);
        }
    }
    let header_blocks = pfsc.len() as u64 / bs;
    let sealed = inner.sealed.take();
    let fixed = sealed.as_ref().map(|(tables, _)| header_blocks + tables);
    let mut signed = Vec::new();
    let mut buf = vec![0u8; BATCH * bs as usize];
    for (f, file) in m.tree.files.iter().enumerate() {
        let blocks = file.size.div_ceil(bs);
        let mut first = 0;
        while first < blocks {
            if workshop::checkpoint(cancel) {
                return Err(Error::Cancelled);
            }
            let mut count = (BATCH as u64).min(blocks - first);
            if let (Some(fixed), Some((_, sigs))) = (fixed, &sealed) {
                if first >= fixed {
                    let sig = m.data_sigs[m.file_first_sig[f] + first as usize];
                    let d = sigs.get((first - header_blocks) as usize);
                    let (true, Some(d)) = (sig.block == m.file_start[f] + first, d) else {
                        return format_err("a PFS data block has no signature");
                    };
                    put_sig(&mut meta, &sig, d);
                    signed.push(*d);
                    first += 1;
                    continue;
                }
                count = count.min(fixed - first);
            }
            let span = &mut buf[..(count * bs) as usize];
            // pfs_image.dat: the PFSC header's blocks, then the inner image's.
            let mut k = 0;
            while k < count {
                let b = first + k;
                let at = (k * bs) as usize;
                if b < header_blocks {
                    span[at..at + bs as usize]
                        .copy_from_slice(&pfsc[(b * bs) as usize..((b + 1) * bs) as usize]);
                    k += 1;
                } else {
                    let rest = &mut span[at..];
                    match inner.stash.filter(|_| fixed.is_none()) {
                        Some((from, len)) => {
                            let skip = (b - header_blocks) * bs;
                            let got = (rest.len() as u64).min(len - skip) as usize;
                            read_at(out, from + skip, &mut rest[..got])?;
                            rest[got..].fill(0);
                        }
                        None => inner.fill(b - header_blocks, rest)?,
                    }
                    k = count;
                }
            }
            let start = m.file_start[f] + first;
            let digests: Vec<std::sync::Mutex<[u8; 32]>> = (0..count)
                .map(|_| std::sync::Mutex::new([0u8; 32]))
                .collect();
            each_block(span, &|k, block| {
                let d = hmac_sha256(&sign_key, &[block]);
                encrypt(start + k as u64, block);
                if let Ok(mut slot) = digests[k].lock() {
                    *slot = d;
                }
            });
            for (k, d) in digests.into_iter().enumerate() {
                let sig = m.data_sigs[m.file_first_sig[f] + first as usize + k];
                if sig.block != start + k as u64 {
                    return format_err("a PFS data block has the wrong signature slot");
                }
                let d = d.into_inner().unwrap_or_default();
                put_sig(&mut meta, &sig, &d);
                if fixed.is_some() {
                    signed.push(d);
                }
            }
            write_at(out, offset + start * bs, span)?;
            first += count;
            progress((first * bs).min(file.size));
        }
    }

    // The rest of the signatures, last pushed first (indirect blocks, then the folders' and
    // inodes' blocks, the superblock last).
    for s in m.final_sigs.iter().rev() {
        let d = {
            let block = &meta[&s.block];
            hmac_sha256(&sign_key, &[&block[..s.size as usize]])
        };
        put_sig(&mut meta, s, &d);
    }

    // Metadata blocks, and zero blocks nothing covers (encrypted like the rest).
    let mut written = vec![false; m.ndblock as usize];
    for (f, file) in m.tree.files.iter().enumerate() {
        for b in 0..file.size.div_ceil(bs) {
            written[(m.file_start[f] + b) as usize] = true;
        }
    }
    for (block, data) in meta.iter_mut() {
        if *block >= m.ndblock {
            return format_err("PFS metadata lies past the image");
        }
        encrypt(*block, data);
        write_at(out, offset + block * bs, data)?;
        written[*block as usize] = true;
    }
    if m.p.encrypt {
        let mut zero = vec![0u8; bs as usize];
        for b in 1..m.ndblock {
            if written[b as usize] || b == m.empty_block {
                continue;
            }
            zero.fill(0);
            encrypt(b, &mut zero);
            write_at(out, offset + b * bs, &zero)?;
        }
    }
    Ok(signed)
}

/// `pfs_image.dat`'s data at zlib `level`, given to `write` in order with where it goes in the data: each inner block zlib
/// where that saves 5% (the `.ffpfsc` rule) and the PS5's inflater reads it (`console_safe`),
/// else stored as it is; a block shorter than 64 KiB is what the reader inflates. Of the image's
/// `blocks`, those below `stored` as they are. `offsets` ends with where the first goes in the data;
/// each one's end is added.
#[allow(clippy::too_many_arguments)]
fn compress(
    inner: &mut InnerImage,
    write: &mut dyn FnMut(u64, &[u8]) -> Result<()>,
    blocks: std::ops::Range<u64>,
    stored: u64,
    offsets: &mut Vec<u64>,
    level: u32,
    progress: &mut dyn FnMut(u64),
    cancel: &AtomicBool,
) -> Result<()> {
    let limit = BS as usize * 95 / 100;
    let mut buf = vec![0u8; BATCH * BS as usize];
    let mut len = offsets[offsets.len() - 1];
    let mut first = blocks.start;
    while first < blocks.end {
        if workshop::checkpoint(cancel) {
            return Err(Error::Cancelled);
        }
        let count = (BATCH as u64).min(blocks.end - first);
        let span = &mut buf[..(count * BS) as usize];
        inner.fill(first, span)?;
        let packed: Vec<std::sync::Mutex<Option<Vec<u8>>>> =
            (0..count).map(|_| Default::default()).collect();
        each_block(span, &|k, block| {
            // The `.ffpfsc` precheck: a block it rules out is stored, as zlib would not save 5%.
            if first + (k as u64) < stored || crate::ffpfsc_block::incompressible(block, limit) {
                return;
            }
            let mut e =
                flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::new(level));
            let z = e.write_all(block).ok().and_then(|()| e.finish().ok());
            let z = z.filter(|z| z.len() <= limit && crate::ffpfsc_compat::console_safe(z));
            if let Ok(mut slot) = packed[k].lock() {
                *slot = z;
            }
        });
        let mut data = Vec::with_capacity(span.len());
        for (k, slot) in packed.into_iter().enumerate() {
            match slot.into_inner().ok().flatten() {
                Some(z) => data.extend_from_slice(&z),
                None => data.extend_from_slice(&span[k * BS as usize..(k + 1) * BS as usize]),
            }
            offsets.push(len + data.len() as u64);
        }
        write(len, &data)?;
        len += data.len() as u64;
        first += count;
        progress(first * BS);
    }
    Ok(())
}

// ── reading the package back ─────────────────────────────────────────────────────────────────

/// Opens the package at `path` with our PS4 reader and compares every file with what was
/// written: the same files at the same sizes, the same empty folders, and the same SHA-256 of
/// every byte. `progress` hears bytes compared and the total.
pub fn read_back(
    path: &std::path::Path,
    written: &Written,
    progress: &mut dyn FnMut(u64, u64),
    cancel: &AtomicBool,
) -> Result<()> {
    read_back_some(path, written, &|_| true, progress, cancel)
}

/// [`read_back`] of the files `pick` takes, for a package [`finish`] made: that read every block
/// and found it as it was signed. The list of files is compared whole.
pub fn read_back_some(
    path: &std::path::Path,
    written: &Written,
    pick: &dyn Fn(&Expected) -> bool,
    progress: &mut dyn FnMut(u64, u64),
    cancel: &AtomicBool,
) -> Result<()> {
    let file = File::open(path)?;
    let len = file.metadata()?.len();
    let mut p = crate::ps4_pkg::Ps4Package::open(
        Box::new(file),
        len,
        DEFAULT_PASSCODE,
        path.display().to_string(),
    )
    .map_err(|e| Error::Format(format!("the package could not be read back: {e}")))?;
    let info = p.info();
    if info.content_id != written.content_id || info.kind != written.kind {
        return format_err("the package read back as something other than what was written");
    }
    let got: Vec<(String, u64)> = p.files().iter().map(|f| (f.path.clone(), f.size)).collect();
    let want: Vec<(String, u64)> = written
        .files
        .iter()
        .map(|f| (f.path.clone(), f.size))
        .collect();
    if got != want {
        let missing = want.iter().find(|w| !got.contains(w));
        let extra = got.iter().find(|g| !want.contains(g));
        let twice = want.windows(2).find(|w| w[0].0 == w[1].0);
        return format_err(match (missing, extra) {
            (Some((p, s)), _) => format!("the package read back without {p} ({s} bytes)"),
            (_, Some((p, s))) => format!("the package read back with {p} ({s} bytes), not written"),
            _ => match twice {
                Some(w) => format!("the package has {} twice", w[0].0),
                None => "the package read back with other files than were written".to_string(),
            },
        });
    }
    let mut empty: Vec<String> = SourceTree::empty_dirs(&p)
        .iter()
        .map(|d| d.trim_matches('/').to_string())
        .collect();
    empty.sort();
    if empty != written.empty_dirs {
        return format_err(format!(
            "the package read back with empty folders {empty:?} where the game has {:?}",
            written.empty_dirs
        ));
    }
    let picked: Vec<&Expected> = written.files.iter().filter(|f| pick(f)).collect();
    let total: u64 = picked.iter().map(|f| f.size).sum();
    let mut done = 0u64;
    progress(0, total);
    const CHUNK: u64 = 8 << 20;
    for f in picked {
        let mut h = Sha256::new();
        let mut at = 0;
        while at < f.size {
            if workshop::checkpoint(cancel) {
                return Err(Error::Cancelled);
            }
            let n = CHUNK.min(f.size - at) as usize;
            let bytes = p.read_range(&f.path, at, n)?;
            if bytes.is_empty() {
                return format_err(format!("{} ended early when read back", f.path));
            }
            h.update(&bytes);
            at += bytes.len() as u64;
            done += bytes.len() as u64;
            progress(done, total);
        }
        if <[u8; 32]>::from(h.finalize()) != f.sha256 {
            return format_err(format!(
                "{} differs between the package and the game",
                f.path
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};

    /// A small PS4 game: compressible files and one of noise.
    fn game(root: &Path) {
        let sfo = param_sfo(&[
            ("APP_VER", SfoField::Text("01.00", 8)),
            ("CATEGORY", SfoField::Text("gd", 4)),
            (
                "CONTENT_ID",
                SfoField::Text("UP0000-CUSA01234_00-TESTGAME00000000", 48),
            ),
            ("TITLE", SfoField::Text("Test Game", 128)),
            ("TITLE_ID", SfoField::Text("CUSA01234", 12)),
        ])
        .unwrap();
        let mut x = 0x2545_F491_4F6C_DD1Du64;
        let noise: Vec<u8> = (0..200_000)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect();
        let text: Vec<u8> = (0..300_000u32).map(|i| b"forge "[i as usize % 6]).collect();
        for (rel, bytes) in [
            ("sce_sys/param.sfo", sfo),
            ("eboot.bin", text.clone()),
            ("data/a.bin", text),
            ("data/noise.bin", noise),
        ] {
            let path = root.join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, bytes).unwrap();
        }
    }

    fn build(dir: &Path, zlib_level: u32) -> (PathBuf, Written) {
        let src = dir.join("src");
        if !src.exists() {
            game(&src);
        }
        let mut tree = crate::source::open(&src).unwrap();
        let path = dir.join(format!("game-{zlib_level}.pkg"));
        let _ = std::fs::remove_file(&path);
        let mut out = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        let options = Options {
            entitlement_key: None,
            time: Some(1_700_000_000),
            zlib_level,
            base: None,
        };
        let cancel = AtomicBool::new(false);
        let written = write(
            tree.as_mut(),
            &mut out,
            &options,
            &mut |_, _, _| {},
            &cancel,
        )
        .unwrap();
        drop(out);
        read_back(&path, &written, &mut |_, _| {}, &cancel).unwrap();
        (path, written)
    }

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ps4-write-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn ps4_zlib_package_reads_back_smaller() {
        let d = dir("zlib");
        let (stored, _) = build(&d, 0);
        // read_back inside build compares every file's bytes; the data moves down a block here
        // (the outer file needs no indirect block once compressed).
        let (zlib, written) = build(&d, 6);
        let len = |p: &Path| std::fs::metadata(p).unwrap().len();
        assert_eq!(written.size, len(&zlib));
        assert!(
            len(&zlib) < len(&stored),
            "{} >= {}",
            len(&zlib),
            len(&stored)
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Pinned from the writer whose add-on package matched LibOrbisPkg's `pkg_build` byte for byte.
    #[test]
    fn ps4_addon_package_bytes_are_pinned() {
        let d = dir("addon");
        let src = d.join("src");
        game(&src);
        std::fs::remove_file(src.join("eboot.bin")).unwrap();
        let cid = "UP0000-CUSA01234_00-TESTDLC000000001";
        let sfo = param_sfo(&[
            ("CATEGORY", SfoField::Text("ac", 4)),
            ("CONTENT_ID", SfoField::Text(cid, 48)),
            ("TITLE", SfoField::Text("Test DLC", 128)),
            ("TITLE_ID", SfoField::Text("CUSA01234", 12)),
        ])
        .unwrap();
        std::fs::write(src.join("sce_sys/param.sfo"), sfo).unwrap();
        let (dat, info) = license::ps4_license_ac(cid, [7; 16]);
        std::fs::write(src.join("sce_sys/license.dat"), dat).unwrap();
        std::fs::write(src.join("sce_sys/license.info"), &info).unwrap();
        let (path, written) = build(&d, 0);
        assert_eq!(written.kind, Ps4Kind::Addon);
        assert!(written.files.iter().all(|f| !f.path.starts_with("sce_sys")));
        let hex: String = sha256(&std::fs::read(&path).unwrap())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(
            hex,
            "d95d51a6dcd42b839184bebe4ac219ea2087c0eb707dd62096f17f07b37bacc2"
        );
        build(&d, 6);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A game whose executables are locked, then not: what [`begin`] and [`finish`] each read.
    struct Locked {
        inner: Box<dyn SourceTree>,
        files: Vec<crate::source::SourceFile>,
        /// Only these can be read (`finish`), or everything but these (`begin`).
        exes: BTreeMap<String, u64>,
        open: bool,
    }
    impl SourceTree for Locked {
        fn files(&self) -> &[crate::source::SourceFile] {
            &self.files
        }
        fn read(&mut self, path: &str) -> Result<Vec<u8>> {
            let ours = self.exes.contains_key(path) == self.open;
            if !ours && !path.starts_with("sce_sys/") {
                return format_err(format!("{path} can't be read now"));
            }
            self.inner.read(path)
        }
        fn empty_dirs(&self) -> &[String] {
            self.inner.empty_dirs()
        }
        fn describe(&self) -> String {
            "locked".into()
        }
    }

    /// A game's own chunk table, as Sony's packages have it.
    fn five_chunks() -> Vec<u8> {
        PlayGo {
            chunks: (0..5).map(|i| (1 << i, b"part".to_vec())).collect(),
            scenarios: vec![(1, b"all".to_vec(), vec![0, 1, 2, 3, 4])],
            default: 0,
        }
        .chunk_dat("UP0000-CUSA01234_00-TESTGAME00000000", 1, 1)
    }

    fn chunks_of(pkg: &Path) -> usize {
        let table = PlayGo::parse(&packaged(pkg, "sce_sys/playgo-chunk.dat"));
        table.unwrap().chunks.len()
    }

    #[test]
    fn ps4_package_in_two_parts() {
        let d = dir("parts");
        let src = d.join("src");
        game(&src);
        let noise = std::fs::read(src.join("data/noise.bin")).unwrap();
        for (rel, bytes) in [
            ("sce_module/libc.prx", noise.as_slice()),
            ("sce_module/empty.prx", b""),
            ("sce_sys/trophy/trophy00.trp", b"trophies"),
            ("sce_sys/about/right.sprx", b"right"),
            ("zz/last.bin", &noise[..70_000]),
            ("zz/none.bin", b""),
        ] {
            let path = src.join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, bytes).unwrap();
        }
        std::fs::create_dir_all(src.join("data/hollow")).unwrap();
        std::fs::write(src.join("sce_sys/playgo-chunk.dat"), five_chunks()).unwrap();
        let exes = [
            "eboot.bin",
            "sce_module/libc.prx",
            "sce_module/empty.prx",
            "sce_sys/about/right.sprx",
        ];
        let locked = |open: bool| {
            let inner = crate::source::open(&src).unwrap();
            let mut files = inner.files().to_vec();
            // Locked, they have another size.
            for f in files.iter_mut().filter(|f| exes.contains(&f.path.as_str())) {
                f.size = if open { f.size } else { f.size / 2 + 7 };
            }
            Locked {
                inner,
                files,
                exes: exes.iter().map(|e| (e.to_string(), 3 << 20)).collect(),
                open,
            }
        };
        let cancel = AtomicBool::new(false);
        let options = Options {
            entitlement_key: None,
            time: Some(1_700_000_000),
            zlib_level: 6,
            base: None,
        };
        let path = d.join("game.pkg");
        let file = |new: bool| {
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(new)
                .open(&path)
                .unwrap()
        };
        let mut quiet = |_: Step, _: u64, _: u64| {};
        let mut tree = locked(false);
        let late = tree.exes.clone();
        let stash = begin(
            &mut tree,
            &mut file(true),
            &options,
            &late,
            &mut quiet,
            &cancel,
        )
        .unwrap();
        let stash: Stash = serde_json::from_slice(&serde_json::to_vec(&stash).unwrap()).unwrap();

        // Given up on right before the stash would go: it can be done again.
        let mut stop = || format_err("power cut");
        let failed = finish(
            &mut locked(true),
            &mut file(false),
            &stash,
            None,
            &mut stop,
            &mut quiet,
            &cancel,
        );
        assert!(failed.unwrap_err().to_string().contains("power cut"));
        // Not with another game's files.
        let mut other = locked(true);
        other
            .files
            .iter_mut()
            .find(|f| f.path == "data/a.bin")
            .unwrap()
            .size += 1;
        let mut go = || Ok(());
        assert!(finish(
            &mut other,
            &mut file(false),
            &stash,
            None,
            &mut go,
            &mut quiet,
            &cancel
        )
        .is_err());
        // Nor an executable larger than was planned for.
        let mut large = locked(true);
        large
            .files
            .iter_mut()
            .find(|f| f.path == "eboot.bin")
            .unwrap()
            .size = 4 << 20;
        assert!(finish(
            &mut large,
            &mut file(false),
            &stash,
            None,
            &mut go,
            &mut quiet,
            &cancel
        )
        .is_err());

        let mut commits = 0;
        let mut commit = || {
            commits += 1;
            Ok(())
        };
        let written = finish(
            &mut locked(true),
            &mut file(false),
            &stash,
            None,
            &mut commit,
            &mut quiet,
            &cancel,
        )
        .unwrap();
        assert_eq!(commits, 1);
        assert_eq!(std::fs::metadata(&path).unwrap().len(), written.size);
        read_back(&path, &written, &mut |_, _| {}, &cancel).unwrap();
        assert_eq!(trophy_entries(&std::fs::read(&path).unwrap()).len(), 1);
        assert_eq!((written.chunks, chunks_of(&path)), (5, 5));
        // The same files as in a package made in one go, by content.
        let (_, whole) = build(&d, 6);
        let list = |w: &Written| -> Vec<_> {
            (w.files.iter())
                .filter(|f| !f.path.contains("playgo") && !f.path.ends_with("param.sfo"))
                .map(|f| (f.path.clone(), f.size, f.sha256))
                .collect()
        };
        assert_eq!(list(&written), list(&whole));
        assert_eq!(written.empty_dirs, whole.empty_dirs);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The file on the drive while it is written, at its longest.
    #[test]
    fn ps4_zlib_package_grows_as_it_is_written() {
        let d = dir("grow");
        let src = d.join("src");
        game(&src);
        // Several batches of blocks that compress well.
        std::fs::write(src.join("data/big.bin"), vec![7u8; 64 << 20]).unwrap();
        let mut tree = crate::source::open(&src).unwrap();
        let path = d.join("game.pkg");
        let mut out = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        let options = Options {
            entitlement_key: None,
            time: Some(1_700_000_000),
            zlib_level: 6,
            base: None,
        };
        let longest = std::cell::Cell::new(0);
        let cancel = AtomicBool::new(false);
        let written = write(
            tree.as_mut(),
            &mut out,
            &options,
            &mut |_, _, _| longest.set(longest.get().max(std::fs::metadata(&path).unwrap().len())),
            &cancel,
        )
        .unwrap();
        drop(out);
        assert!(written.size < 8 << 20, "{}", written.size);
        assert!(
            longest.get() <= written.size + (2 << 20),
            "{} for {}",
            longest.get(),
            written.size
        );
        read_back(&path, &written, &mut |_, _| {}, &cancel).unwrap();
        let _ = std::fs::remove_dir_all(&d);
    }

    /// An update made for the package beside it: what it says of that one, and what it lacks.
    #[test]
    fn ps4_update_package_names_its_game() {
        let d = dir("update");
        game(&d.join("src"));
        std::fs::write(d.join("src/sce_sys/playgo-chunk.dat"), five_chunks()).unwrap();
        let (game_pkg, _) = build(&d, 6);
        let up = d.join("up");
        let sfo = |category: &str, id: &str| {
            param_sfo(&[
                ("APP_VER", SfoField::Text("01.02", 8)),
                ("CATEGORY", SfoField::Text(category, 4)),
                ("CONTENT_ID", SfoField::Text(id, 48)),
                ("TITLE", SfoField::Text("Test Game", 128)),
                ("TITLE_ID", SfoField::Text("CUSA01234", 12)),
            ])
            .unwrap()
        };
        let id = "UP0000-CUSA01234_00-TESTGAME00000000";
        for (rel, bytes) in [
            ("sce_sys/param.sfo", sfo("gp", id)),
            ("sce_sys/npbind.dat", vec![1; 532]),
            ("sce_sys/nptitle.dat", vec![2; 160]),
            (
                "sce_sys/changeinfo/changeinfo.xml",
                b"<changeinfo/>".to_vec(),
            ),
            // The game's chunk table as Sony's update has it: ours names our package's.
            ("sce_sys/app/playgo-chunk.dat", vec![4; 416]),
            ("sce_sys/playgo-chunk.dat", five_chunks()),
            ("sce_sys/trophy/trophy00.trp", b"more trophies".to_vec()),
            ("eboot.bin", vec![3; 100_000]),
        ] {
            let path = up.join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, bytes).unwrap();
        }
        let base = Base::read(&game_pkg).unwrap();
        assert_eq!(base.content_id, id);
        let path = d.join("update.pkg");
        let make = |base: Option<Base>| {
            let mut out = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(&path)
                .unwrap();
            let options = Options {
                entitlement_key: None,
                time: Some(1_700_000_000),
                zlib_level: 6,
                base,
            };
            let mut tree = crate::source::open(&up).unwrap();
            write(
                tree.as_mut(),
                &mut out,
                &options,
                &mut |_, _, _| {},
                &AtomicBool::new(false),
            )
        };
        assert!(make(None).is_err());
        let written = make(Some(base)).unwrap();
        assert_eq!(written.kind, Ps4Kind::Patch);
        read_back(&path, &written, &mut |_, _| {}, &AtomicBool::new(false)).unwrap();
        assert!(!written
            .files
            .iter()
            .any(|f| f.path.contains("licen") || f.path.contains("nptitle")));

        let (game, update) = (
            std::fs::read(&game_pkg).unwrap(),
            std::fs::read(&path).unwrap(),
        );
        let be = |p: &[u8], at: usize| u32::from_be_bytes(p[at..at + 4].try_into().unwrap());
        let entry = |p: &[u8], id: u32| -> Option<Vec<u8>> {
            let (n, t) = (be(p, 0x10) as usize, be(p, 0x18) as usize);
            let r = (0..n).map(|i| t + i * 32).find(|r| be(p, *r) == id)?;
            let at = be(p, r + 16) as usize;
            Some(p[at..at + be(p, r + 20) as usize].to_vec())
        };
        assert_eq!((be(&update, 0x74), be(&update, 0x78)), (0x1A, 0x6A00_0000));
        let (of, its) = (entry(&game, 0x80).unwrap(), entry(&update, 0x80).unwrap());
        assert_eq!((of.len(), its.len()), (0x180, 0x1C0));
        assert_eq!(&its[..4], &[0xD2, 0x56, 1, 1]);
        assert_eq!(be(&its, 0x1C) & 0x1400, 0x1400);
        assert_eq!(
            (&its[0x140..0x160], &its[0x180..0x1A0]),
            (&of[0x20..0x40], &of[0x40..0x60])
        );
        assert_eq!(entry(&update, 0x1008), entry(&game, 0x1001));
        for id in [0x1001, 0x1008] {
            let table = PlayGo::parse(&entry(&update, id).unwrap()).unwrap();
            assert_eq!(table.chunks.len(), 5, "{id:#x}");
        }
        for (id, there) in [
            (0x400, false),
            (0x402, false),
            (0x403, true),
            (0x1260, true),
            (0x1400, true),
        ] {
            assert_eq!(entry(&update, id).is_some(), there, "{id:#x}");
        }
        // Not for a game, nor for another game's package.
        std::fs::write(up.join("sce_sys/param.sfo"), sfo("gd", id)).unwrap();
        assert!(make(Some(Base::later(id))).is_err());
        std::fs::write(up.join("sce_sys/param.sfo"), sfo("gp", id)).unwrap();
        assert!(make(Some(Base::later("UP0000-CUSA09999_00-TESTGAME00000000"))).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The container's trophy entries, `(id, name, bytes)`, read without our reader.
    fn trophy_entries(pkg: &[u8]) -> Vec<(u32, String, Vec<u8>)> {
        let be = |at: usize| u32::from_be_bytes(pkg[at..at + 4].try_into().unwrap()) as usize;
        let rows: Vec<usize> = (0..be(0x10)).map(|i| be(0x18) + i * 32).collect();
        let names = be(*rows.iter().find(|r| be(**r) == 0x200).unwrap() + 16);
        rows.into_iter()
            .filter(|r| (0x1400..0x1464).contains(&be(*r)))
            .map(|r| {
                assert_eq!((be(r + 8), be(r + 12)), (0, 0), "stored in the clear");
                let name = &pkg[names + be(r + 4)..];
                let end = name.iter().position(|b| *b == 0).unwrap();
                (
                    be(r) as u32,
                    String::from_utf8(name[..end].to_vec()).unwrap(),
                    pkg[be(r + 16)..be(r + 16) + be(r + 20)].to_vec(),
                )
            })
            .collect()
    }

    /// The console registers trophies from the container, never from the image.
    #[test]
    fn ps4_trophy_sets_are_container_entries() {
        let d = dir("trophy");
        let src = d.join("src");
        game(&src);
        std::fs::create_dir_all(src.join("sce_sys/trophy")).unwrap();
        std::fs::create_dir_all(src.join("data/trophy")).unwrap();
        // Larger than the 512 KiB the container's body is aligned to.
        let first: Vec<u8> = (0..700_001u32).map(|i| (i % 251) as u8).collect();
        for (rel, bytes) in [
            ("sce_sys/trophy/trophy00.trp", first.as_slice()),
            ("sce_sys/trophy/trophy01.trp", b"second"),
            ("sce_sys/trophy/notes.txt", b"kept in the image"),
            ("data/trophy/trophy00.trp", b"the game's own"),
        ] {
            std::fs::write(src.join(rel), bytes).unwrap();
        }
        let want = vec![
            (0x1400, "trophy/trophy00.trp".to_string(), first),
            (
                0x1401,
                "trophy/trophy01.trp".to_string(),
                b"second".to_vec(),
            ),
        ];
        for level in [0, 6] {
            // `build` reads every file back too.
            let (path, written) = build(&d, level);
            assert_eq!(trophy_entries(&std::fs::read(&path).unwrap()), want);
            assert_eq!(
                (written.files.iter())
                    .filter(|f| f.path.contains("trophy/"))
                    .count(),
                4
            );
        }

        // And from a package as the source.
        let pkg = d.join("game-0.pkg");
        let mut tree = crate::source::open(&pkg).unwrap();
        let again = d.join("again.pkg");
        let mut out = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&again)
            .unwrap();
        let cancel = AtomicBool::new(false);
        let options = Options {
            entitlement_key: None,
            time: Some(1_700_000_000),
            zlib_level: 0,
            base: None,
        };
        write(
            tree.as_mut(),
            &mut out,
            &options,
            &mut |_, _, _| {},
            &cancel,
        )
        .unwrap();
        drop(out);
        assert_eq!(trophy_entries(&std::fs::read(&again).unwrap()), want);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// What LibOrbisPkg 6434772's `pkg_build` makes of the same param.sfo, byte for byte.
    #[test]
    fn ps4_licence_package_bytes_are_pinned() {
        let d = dir("licence");
        std::fs::create_dir_all(&d).unwrap();
        let path = d.join("dlc.pkg");
        let mut out = std::fs::File::create(&path).unwrap();
        let id = "UP0177-CUSA07023_00-SONICMANIA000001";
        let size = write_licence(id, "Encore DLC", [0; 16], "20230403", &mut out).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!((size, bytes.len()), (0x80000, 0x80000));
        let hex: String = sha256(&bytes).iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "760158c6af6866ad164c2202692ffc97c16d13179d4cf3f55d4b6020c68854f3"
        );
        let info = crate::ps4_pkg::peek_path(&path).unwrap().unwrap();
        assert_eq!((info.kind, info.has_image), (Ps4Kind::Addon, false));
        assert_eq!(info.content_id, id);
        for bad in [
            "",
            "UP0177-CUSA07023_00-short",
            "up0177-CUSA07023_00-SONICMANIA000001",
        ] {
            assert!(write_licence(bad, "x", [0; 16], "20230403", &mut out).is_err());
        }
        // Whole names up to 127 bytes, and only whole characters of a longer one.
        let car = "Persona 5 Phantom Thieves Logo Morgana Car Sticker";
        let long = "\u{3042}".repeat(50);
        for (title, kept) in [(car, car), (&long, &long[..126])] {
            let mut out = std::fs::File::create(&path).unwrap();
            write_licence(id, title, [0; 16], "20230403", &mut out).unwrap();
            let bytes = std::fs::read(&path).unwrap();
            let kept = [kept.as_bytes(), b"\0"].concat();
            assert!(bytes.windows(kept.len()).any(|w| w == kept), "{title}");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn ps4_stored_package_bytes_are_pinned() {
        let d = dir("pin");
        let (path, _) = build(&d, 0);
        let hex: String = sha256(&std::fs::read(&path).unwrap())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(
            hex,
            "71846afd190784a7380c215d09beff28bb170477b5d3c66c875348449f90f1d2"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    fn packaged(pkg: &Path, name: &str) -> Vec<u8> {
        let file = File::open(pkg).unwrap();
        let len = file.metadata().unwrap().len();
        let mut p =
            crate::ps4_pkg::Ps4Package::open(Box::new(file), len, DEFAULT_PASSCODE, String::new())
                .unwrap();
        let size = p.files().iter().find(|f| f.path == name).unwrap().size;
        p.read_range(name, 0, size as usize).unwrap()
    }

    /// (offset, size) of each mchunk of section `slot`.
    fn slices(table: &[u8], slot: usize) -> Vec<(u64, u64)> {
        let le32 = |at: usize| u32::from_le_bytes(table[at..at + 4].try_into().unwrap()) as usize;
        let (at, size) = (le32(0xC0 + 8 * slot), le32(0xC4 + 8 * slot));
        table[at..at + size]
            .chunks(16)
            .map(|c| {
                let v = |at: usize| u64::from_le_bytes(c[at..at + 8].try_into().unwrap());
                (v(0), v(8))
            })
            .collect()
    }

    fn assert_covers(slices: &[(u64, u64)], size: u64) {
        let mut end = 0;
        for &(at, len) in slices {
            assert!(len > 0 && at <= end, "{slices:?}");
            end = end.max(at + len);
        }
        assert_eq!(end, size, "{slices:?}");
    }

    #[test]
    fn ps4_package_keeps_the_games_playgo_chunks() {
        let d = dir("playgo");
        let src = d.join("src");
        game(&src);
        let table = PlayGo {
            chunks: (0..5)
                .map(|i| (1 << i, format!("c<{i}>").into_bytes()))
                .collect(),
            scenarios: vec![
                (1, b"one".to_vec(), vec![0, 2, 1, 3, 4]),
                (2, b"two".to_vec(), vec![4, 0, 1, 2, 3]),
            ],
            default: 1,
        };
        let own = table.chunk_dat("UP0000-CUSA01234_00-TESTGAME00000000", 1, 1);
        assert_eq!(PlayGo::parse(&own), Some(table));
        let table = PlayGo::parse(&own).unwrap();
        // The one-chunk table of an earlier package, with the game's own beside it.
        let one = PlayGo::generated().chunk_dat("", 1, 1);
        std::fs::create_dir_all(src.join("sce_sys/app")).unwrap();
        std::fs::write(src.join("sce_sys/playgo-chunk.dat"), one).unwrap();
        std::fs::write(src.join("sce_sys/app/playgo-chunk.dat"), &own).unwrap();
        let (path, written) = build(&d, 0);
        assert_eq!(written.chunks, 5);
        let got = packaged(&path, "sce_sys/playgo-chunk.dat");
        assert_eq!(PlayGo::parse(&got).as_ref(), Some(&table));
        assert_covers(&slices(&got, 3), written.size);
        let manifest = String::from_utf8(packaged(&path, "sce_sys/playgo-manifest.xml")).unwrap();
        for part in [
            "chunk_count=\"5\" scenario_count=\"2\"",
            "default_id=\"1\"",
            "initial_chunk_count=\"5\" label=\"one\">0 2 1 3-4<",
            "type=\"mp\"",
        ] {
            assert!(manifest.contains(part), "{manifest}");
        }
        // More chunks than 64 KiB units: none is empty.
        let tiny = table.chunk_dat("", 3 * BS, 2 * BS);
        assert_covers(&slices(&tiny, 3), 3 * BS);
        assert_covers(&slices(&tiny, 7), 2 * BS);
        // Damage gives no table or a sound one, never a panic.
        for cut in 0..own.len() {
            PlayGo::parse(&own[..cut]);
        }
        for at in 0..own.len() {
            for flip in [0x01, 0x80, 0xFF] {
                let mut bad = own.clone();
                bad[at] ^= flip;
                if let Some(t) = PlayGo::parse(&bad) {
                    t.chunk_dat("", BS, BS);
                    t.manifest();
                }
            }
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn ps4_trophy_files_become_entries_but_for_a_dumps_extra_one() {
        let d = dir("extra-trophy");
        let src = d.join("src");
        game(&src);
        std::fs::create_dir_all(src.join("sce_sys/trophy")).unwrap();
        let trp = [0xDC, 0xA2, 0x4D, 0x00, 1, 2, 3, 4];
        std::fs::write(src.join("sce_sys/trophy/trophy00.trp"), trp).unwrap();
        std::fs::write(src.join("sce_sys/trophy/trophy01.trp"), trp).unwrap();
        std::fs::write(src.join("sce_sys/npbind.dat"), b"..NPWR01234_00..").unwrap();
        let (path, written) = build(&d, 0);
        assert_eq!(
            written.left_out_trophy.as_deref(),
            Some("sce_sys/trophy/trophy00.trp")
        );
        let trophies: Vec<&str> = written
            .files
            .iter()
            .filter(|f| f.path.contains("trophy"))
            .map(|f| f.path.as_str())
            .collect();
        assert_eq!(trophies, ["sce_sys/trophy/trophy01.trp"]);
        let pkg = std::fs::read(&path).unwrap();
        let be = |at: usize| u32::from_be_bytes(pkg[at..at + 4].try_into().unwrap()) as usize;
        let ids: Vec<usize> = (0..be(0x10)).map(|i| be(be(0x18) + 32 * i)).collect();
        assert!(ids.contains(&0x1401) && !ids.contains(&0x1400), "{ids:x?}");
        // Same size, other bytes: a set of its own, kept.
        let other = [0xDC, 0xA2, 0x4D, 0x00, 1, 2, 3, 5];
        std::fs::write(src.join("sce_sys/trophy/trophy00.trp"), other).unwrap();
        assert_eq!(build(&d, 0).1.left_out_trophy, None);
        // `trophy1.trp` gets no entry: dropping its twin would leave the game without trophies.
        std::fs::write(src.join("sce_sys/trophy/trophy00.trp"), trp).unwrap();
        std::fs::rename(
            src.join("sce_sys/trophy/trophy01.trp"),
            src.join("sce_sys/trophy/trophy1.trp"),
        )
        .unwrap();
        assert_eq!(build(&d, 0).1.left_out_trophy, None);
        let _ = std::fs::remove_dir_all(&d);
    }
}
