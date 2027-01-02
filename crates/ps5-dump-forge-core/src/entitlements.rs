//! What a console's account owns of a game that has no files: its `entitlement4.db`
//! (`/system_data/priv/license`), an SQLite database read here without SQLite. Reads the tables
//! `entitlement_<account>`, whose rows are small enough to need no overflow pages.

use std::path::Path;

use anyhow::{Context, bail};

/// A DLC of type `PS4AL` or `PSAL` (PS5), active on the console's account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Licence {
    pub content_id: String,
    pub name: String,
    /// Sony's has an entitlement key: the game may not take a package without it.
    pub keyed: bool,
    /// Sony's package, 0 when the list does not tell.
    pub size: u64,
}

/// Sony's package of a PS5 DLC with files is larger than this. One with none is 1.0 to 1.5 MB, most
/// of it the icon (Saints Row, FINAL FANTASY VII REBIRTH and REMAKE). The dumper's `dlc_owned.c` has
/// the same number.
const EMPTY_MAX: u64 = 0x17_0000;

impl Licence {
    /// Too small to hold files, as far as the size tells.
    pub fn looks_empty(&self) -> bool {
        (1..=EMPTY_MAX).contains(&self.size)
    }
}

/// The entitlement keys a console gave, `<label> <32 hex digits>` a line, as `entitlements.txt`.
#[derive(Debug, Default)]
pub struct Keys(Vec<(String, [u8; 16])>);

impl Keys {
    pub fn read(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path).with_context(|| path.display().to_string())?;
        let keys = text.lines().filter(|l| !l.trim().is_empty()).map(|l| {
            let words: Vec<&str> = l.split_whitespace().collect();
            match words[..] {
                [label, key] if label.len() == 16 => {
                    crate::package::entitlement_key(key).map(|k| (label.to_string(), k))
                }
                _ => None,
            }
            .with_context(|| format!("{}: not `<label> <32 hex digits>`", path.display()))
        });
        Ok(Self(keys.collect::<anyhow::Result<_>>()?))
    }

    /// The key of the DLC `content_id`. Zeros are what the console told, `None` is not known.
    pub fn of(&self, content_id: &str) -> Option<[u8; 16]> {
        let label = content_id.get(20..)?;
        (self.0.iter().find(|(l, _)| l == label)).map(|(_, k)| *k)
    }
}

/// 32 hex digits as a key.
pub fn key(hex: &str) -> Option<[u8; 16]> {
    crate::package::entitlement_key(hex)
}

#[derive(Debug, PartialEq)]
enum Value {
    Int(i64),
    Text(String),
    Other,
}

struct Db<'a> {
    bytes: &'a [u8],
    page: usize,
}

fn be(b: &[u8]) -> Option<u64> {
    (!b.is_empty()).then(|| b.iter().fold(0, |a, x| a << 8 | u64::from(*x)))
}

/// A varint at `at` and where the next byte is.
fn varint(b: &[u8], at: usize) -> Option<(u64, usize)> {
    let mut v = 0u64;
    for i in 0..9 {
        let x = *b.get(at + i)?;
        if i == 8 {
            return Some((v << 8 | u64::from(x), at + 9));
        }
        v = v << 7 | u64::from(x & 0x7F);
        if x & 0x80 == 0 {
            return Some((v, at + i + 1));
        }
    }
    None
}

impl Db<'_> {
    /// Every row of the table whose root is page `root`; a row on overflow pages is left out.
    fn rows(&self, root: usize) -> anyhow::Result<Vec<Vec<Value>>> {
        let (mut todo, mut out, mut seen) = (vec![root], Vec::new(), 0);
        while let Some(n) = todo.pop() {
            seen += 1;
            if n == 0 || seen > self.bytes.len() / self.page {
                bail!("a damaged table");
            }
            let start = (n - 1) * self.page;
            let page = (self.bytes.get(start..start + self.page)).context("a page is missing")?;
            let head = if n == 1 { 100 } else { 0 };
            let cells = be(&page[head + 3..head + 5]).unwrap_or_default() as usize;
            let (kind, list) = match page[head] {
                0x05 => (0x05, head + 12),
                0x0D => (0x0D, head + 8),
                _ => bail!("a page is no table's"),
            };
            if kind == 0x05 {
                todo.push(be(&page[head + 8..head + 12]).unwrap_or_default() as usize);
            }
            for i in 0..cells {
                let at = page.get(list + i * 2..list + i * 2 + 2).and_then(be);
                let at = at.context("a cell is outside its page")? as usize;
                if kind == 0x05 {
                    let child = page.get(at..at + 4).and_then(be);
                    todo.push(child.context("a cell is outside its page")? as usize);
                } else if let Some(row) = self.row(page, at) {
                    out.push(row);
                }
            }
        }
        Ok(out)
    }

    fn row(&self, page: &[u8], at: usize) -> Option<Vec<Value>> {
        let (size, at) = varint(page, at)?;
        let (_, at) = varint(page, at)?;
        // More than fits a leaf goes on elsewhere.
        if size as usize > self.page - 35 {
            return None;
        }
        let row = page.get(at..at + size as usize)?;
        let (head, mut t) = varint(row, 0)?;
        let (mut at, mut out) = (head as usize, Vec::new());
        while t < head as usize {
            let (kind, next) = varint(row, t)?;
            t = next;
            let len = match kind {
                0 | 8 | 9 => 0,
                1..=4 => kind as usize,
                5 => 6,
                6 | 7 => 8,
                10 | 11 => return None,
                k => (k as usize - 12) / 2,
            };
            let b = row.get(at..at + len)?;
            at += len;
            out.push(match kind {
                8 => Value::Int(0),
                9 => Value::Int(1),
                1..=6 => Value::Int(be(b)? as i64),
                k if k >= 13 && k % 2 == 1 => Value::Text(String::from_utf8_lossy(b).into_owned()),
                _ => Value::Other,
            });
        }
        Some(out)
    }
}

/// The columns of a `CREATE TABLE`, by name.
fn columns(sql: &str) -> Vec<String> {
    let inner = sql.split_once('(').map_or("", |(_, r)| r);
    (inner.split(','))
        .filter_map(|c| c.split_whitespace().next())
        .map(|c| c.trim_matches(['`', '"', '[', ']']).to_string())
        .collect()
}

/// The licence-only DLC of the title `title_id` that are active in the database at `path`.
pub fn licences(path: &Path, title_id: &str) -> anyhow::Result<Vec<Licence>> {
    let ps5 = title_id.starts_with("PPSA");
    // A PS4 DLC may carry another edition's title id. On the PS5 other games of the same
    // publisher are related too, whose DLC are not this one's.
    owned(path, title_id, if ps5 { "PSAL" } else { "PS4AL" }, !ps5)
}

/// Its active DLC that have files of their own, installed or not.
pub fn with_files(path: &Path, title_id: &str) -> anyhow::Result<Vec<Licence>> {
    let ps5 = title_id.starts_with("PPSA");
    owned(path, title_id, if ps5 { "PSAC" } else { "PS4AC" }, false)
}

fn owned(path: &Path, title_id: &str, kind_of: &str, others: bool) -> anyhow::Result<Vec<Licence>> {
    let bytes = std::fs::read(path).with_context(|| path.display().to_string())?;
    if !bytes.starts_with(b"SQLite format 3\0") || bytes.len() < 512 {
        bail!("{}: not an SQLite database", path.display());
    }
    let page = match be(&bytes[16..18]).unwrap_or_default() {
        1 => 65536,
        n if n >= 512 && n.is_power_of_two() => n as usize,
        _ => bail!("{}: a bad page size", path.display()),
    };
    let db = Db {
        bytes: &bytes,
        page,
    };
    let mut found: Vec<Licence> = Vec::new();
    for entry in db.rows(1)? {
        let [
            Value::Text(kind),
            Value::Text(name),
            _,
            Value::Int(root),
            Value::Text(sql),
        ] = &entry[..]
        else {
            continue;
        };
        if kind != "table" || !name.starts_with("entitlement_") {
            continue;
        }
        let columns = columns(sql);
        let at = |n: &str| columns.iter().position(|c| c == n);
        let (Some(id), Some(json), Some(active), Some(package)) = (
            at("Entitlement_id"),
            at("JSON"),
            at("Active_flag"),
            at("Package_type"),
        ) else {
            continue;
        };
        for row in db.rows(*root as usize)? {
            let (Some(Value::Text(id)), Some(Value::Text(json))) = (row.get(id), row.get(json))
            else {
                continue;
            };
            if row.get(active) != Some(&Value::Int(1))
                || row.get(package) != Some(&Value::Text(kind_of.into()))
            {
                continue;
            }
            let json: serde_json::Value = serde_json::from_str(json).unwrap_or_default();
            let related = others
                && (json["relatedTitles"].as_array().into_iter().flatten())
                    .filter_map(|t| t.as_str())
                    .any(|t| t.split('_').next() == Some(title_id));
            if !related && id.get(7..16) != Some(title_id) {
                continue;
            }
            let name = (json["gameMeta"]["name"].as_str())
                .or_else(|| json["productMeta"]["name"].as_str())
                .unwrap_or("DLC");
            let keyed = (json["entitlementAttributes"]
                .as_array()
                .into_iter()
                .flatten())
            .any(|a| a["entitlementKeyFlag"] == true);
            let size = (json["entitlementAttributes"]
                .as_array()
                .into_iter()
                .flatten())
            .filter_map(|a| a["packageFileSize"].as_u64())
            .max();
            if !found.iter().any(|l| l.content_id == *id) {
                found.push(Licence {
                    size: size.unwrap_or(0),
                    keyed,
                    content_id: id.clone(),
                    name: name.to_string(),
                });
            }
        }
    }
    found.sort_by(|a, b| a.content_id.cmp(&b.content_id));
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put_varint(out: &mut Vec<u8>, v: usize) {
        if v > 0x7F {
            out.push((v >> 7) as u8 | 0x80);
        }
        out.push((v & 0x7F) as u8);
    }

    enum V<'a> {
        T(&'a str),
        I(u8),
        N,
    }

    fn cell(id: usize, values: &[V]) -> Vec<u8> {
        let (mut kinds, mut data) = (Vec::new(), Vec::new());
        for v in values {
            match v {
                V::T(s) => {
                    put_varint(&mut kinds, 13 + 2 * s.len());
                    data.extend(s.as_bytes());
                }
                V::I(1) => kinds.push(9),
                V::I(n) => {
                    kinds.push(1);
                    data.push(*n);
                }
                V::N => kinds.push(0),
            }
        }
        let mut out = Vec::new();
        put_varint(&mut out, 1 + kinds.len() + data.len());
        put_varint(&mut out, id);
        out.push(1 + kinds.len() as u8);
        out.extend(kinds);
        out.extend(data);
        out
    }

    fn leaf(first: bool, cells: &[Vec<u8>]) -> Vec<u8> {
        let mut p = vec![0u8; 4096];
        let head = if first { 100 } else { 0 };
        p[head] = 0x0D;
        p[head + 4] = cells.len() as u8;
        let mut end = 4096;
        for (i, c) in cells.iter().enumerate() {
            end -= c.len();
            p[end..end + c.len()].copy_from_slice(c);
            p[head + 8 + i * 2..head + 10 + i * 2].copy_from_slice(&(end as u16).to_be_bytes());
        }
        p
    }

    #[test]
    fn active_licences_of_a_title_are_found() {
        let row = |n, id: &str, kind: &str, active, related: &str, name: &str| {
            let json = format!(
                r#"{{"relatedTitles":["{related}_00"],"gameMeta":{{"name":"{name}"}},"entitlementAttributes":[{{"entitlementKeyFlag":{},"packageFileSize":1179648}}]}}"#,
                name == "Costume"
            );
            cell(
                n,
                &[
                    V::T(id),
                    V::T(&json),
                    V::I(5),
                    V::I(active),
                    V::N,
                    V::T(kind),
                ],
            )
        };
        let ours = "UP0177-CUSA07023_00-SONICMANIA000001";
        let sql = "CREATE TABLE entitlement_1 (`Entitlement_id`\tTEXT NOT NULL,`JSON` TEXT,\
                   `Entitlement_type` INTEGER,`Active_flag` BOOLEAN,`Inactive_date` DATETIME,`Package_type` TEXT)";
        let mut file = leaf(
            true,
            &[cell(
                1,
                &[
                    V::T("table"),
                    V::T("entitlement_1"),
                    V::T("entitlement_1"),
                    V::I(2),
                    V::T(sql),
                ],
            )],
        );
        file[..16].copy_from_slice(b"SQLite format 3\0");
        file[16..18].copy_from_slice(&4096u16.to_be_bytes());
        // An inner page over two leaves.
        let mut inner = vec![0u8; 4096];
        inner[0] = 0x05;
        inner[4] = 1;
        inner[8..12].copy_from_slice(&4u32.to_be_bytes());
        inner[12..14].copy_from_slice(&4000u16.to_be_bytes());
        inner[4000..4005].copy_from_slice(&[0, 0, 0, 3, 9]);
        file.extend(inner);
        file.extend(leaf(
            false,
            &[
                row(1, ours, "PS4AL", 1, "CUSA07023", "Encore DLC"),
                row(
                    2,
                    "UP0177-CUSA07023_00-SONICMANIA000000",
                    "PS4GD",
                    1,
                    "CUSA07023",
                    "Sonic Mania",
                ),
                row(
                    3,
                    "UP0177-CUSA07023_00-RETURNED00000000",
                    "PS4AL",
                    0,
                    "CUSA07023",
                    "Refunded",
                ),
            ],
        ));
        file.extend(leaf(
            false,
            &[
                row(
                    10,
                    "EP0177-CUSA07010_00-SONICMANIA000009",
                    "PS4AL",
                    1,
                    "CUSA07023",
                    "Other edition",
                ),
                row(
                    11,
                    "UP0001-CUSA00001_00-ELSE000000000000",
                    "PS4AL",
                    1,
                    "CUSA00001",
                    "Another game",
                ),
                row(
                    12,
                    "UP0001-PPSA00001_00-COSTUME000000001",
                    "PSAL",
                    1,
                    "PPSA00001",
                    "Costume",
                ),
                row(
                    13,
                    "UP0001-PPSA00002_00-ELSE000000000001",
                    "PSAL",
                    1,
                    "PPSA00001",
                    "Another game's, related",
                ),
                row(
                    14,
                    "UP0001-PPSA00001_00-WITHFILES0000001",
                    "PSAC",
                    1,
                    "PPSA00001",
                    "With files",
                ),
            ],
        ));
        let dir = crate::test_dir("entitlements");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("entitlement4.db");
        std::fs::write(&path, &file).unwrap();
        let got = licences(&path, "CUSA07023").unwrap();
        let ids: Vec<_> = got
            .iter()
            .map(|l| (&l.content_id[..], &l.name[..]))
            .collect();
        assert_eq!(
            ids,
            [
                ("EP0177-CUSA07010_00-SONICMANIA000009", "Other edition"),
                (ours, "Encore DLC")
            ]
        );
        assert!(licences(&path, "CUSA99999").unwrap().is_empty());
        let ps5 = licences(&path, "PPSA00001").unwrap();
        assert_eq!(ps5.len(), 1);
        assert_eq!(ps5[0].name, "Costume");
        assert!(ps5[0].keyed && !got[0].keyed);
        let list = dir.join("keys.txt");
        let one = "0123456789abcdef0123456789ABCDEF";
        std::fs::write(
            &list,
            format!(
                "COSTUME000000001 {one}\n\nNOTHING000000000 {}\n",
                "0".repeat(32)
            ),
        )
        .unwrap();
        let keys = Keys::read(&list).unwrap();
        assert_eq!(keys.of(&ps5[0].content_id), key(one));
        assert_eq!(
            keys.of("UP0001-PPSA00001_00-NOTHING000000000"),
            Some([0; 16])
        );
        assert_eq!(keys.of("UP0001-PPSA00001_00-UNKNOWN000000000"), None);
        std::fs::write(&list, "COSTUME000000001 12\n").unwrap();
        assert!(Keys::read(&list).is_err());
        let files = with_files(&path, "PPSA00001").unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].name, "With files");
        assert!(files[0].looks_empty());
        for (size, empty) in [
            (0, false),
            (1, true),
            (EMPTY_MAX, true),
            (EMPTY_MAX + 1, false),
        ] {
            let one = Licence {
                size,
                ..files[0].clone()
            };
            assert_eq!(one.looks_empty(), empty);
        }
        assert!(with_files(&path, "CUSA07023").unwrap().is_empty());
        // Cut short or scrambled: an error or less, never a panic.
        for n in 0..file.len() / 97 {
            let mut bad = file.clone();
            bad[n * 97] ^= 0xFF;
            std::fs::write(&path, &bad).unwrap();
            let _ = licences(&path, "CUSA07023");
        }
        std::fs::write(&path, &file[..9000]).unwrap();
        assert!(licences(&path, "CUSA07023").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
