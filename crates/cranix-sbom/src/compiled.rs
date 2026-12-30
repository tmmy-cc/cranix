//! Statements about the source files that were compiled: an in-toto
//! Statement v1 around what cranix recorded during a build, or around the
//! source files that the debug information of ELF files names. The format
//! is described in `docs/compiled-sources.md`.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use cranix_core::StorePath;
use cranix_core::hash::Hash;
use cranix_store::sources::VERSION;
use gimli::{EndianSlice, Reader as _, RunTimeEndian};
use object::read::RelocationMap;
use object::{Object, ObjectSection};
use serde_json::{Value, json};

use crate::Result;
use crate::provenance::STATEMENT_TYPE;

pub const PREDICATE_TYPE: &str = "https://cranix.cc/compiled-sources/v1";

/// The name of the file in a binary cache with the statement about the
/// build of `drv`, compressed with zstd.
pub fn cache_file(drv: &StorePath) -> String {
    format!("{}.sources.json.zst", drv.hash_part())
}

fn statement(subject: Vec<Value>, predicate: Value) -> Value {
    json!({
        "_type": STATEMENT_TYPE,
        "subject": subject,
        "predicateType": PREDICATE_TYPE,
        "predicate": predicate,
    })
}

/// The statement around `record`, as [`cranix_store::sources::load`] reads
/// it. Its subjects are the outputs of the derivation.
pub fn of_record(record: Value) -> Result<Value> {
    if record["version"] != VERSION {
        return Err(format!(
            "the record has version {}, and this cranix reads version {VERSION}",
            record["version"]
        ));
    }
    let outputs = record["outputs"].as_object();
    let outputs = outputs.ok_or("the record names no outputs")?;
    let subject = outputs
        .values()
        .map(|o| json!({ "name": o["path"], "digest": { "sha256": o["narSha256"] } }))
        .collect();
    Ok(statement(subject, record))
}

/// The statement about the source files that the debug information of the
/// ELF files at or below `paths` names. Its subjects are those files.
pub fn of_debug_info(paths: &[PathBuf]) -> Result<Value> {
    let mut sources = BTreeSet::new();
    let mut subject = Vec::new();
    let mut todo: Vec<PathBuf> = paths.iter().rev().cloned().collect();
    while let Some(p) = todo.pop() {
        let err = |e: std::io::Error| format!("reading '{}': {e}", p.display());
        let given = paths.contains(&p);
        // Links below a path lead to files that are looked at anyway, or
        // belong to other packages.
        let kind = match given {
            true => fs::metadata(&p),
            false => fs::symlink_metadata(&p),
        }
        .map_err(err)?;
        if kind.is_dir() {
            let mut below = Vec::new();
            for e in fs::read_dir(&p).map_err(err)? {
                below.push(e.map_err(err)?.path());
            }
            below.sort();
            todo.extend(below.into_iter().rev());
            continue;
        }
        if !kind.is_file() || !is_elf(&p).map_err(err)? {
            continue;
        }
        let data = fs::read(&p).map_err(err)?;
        let found = source_files(&data).map_err(|e| format!("'{}': {e}", p.display()))?;
        if !found.is_empty() {
            let digest = json!({ "sha256": Hash::sha256(&data).to_base16() });
            subject.push(json!({ "name": p.to_string_lossy(), "digest": digest }));
            sources.extend(found);
        }
    }
    if subject.is_empty() {
        return Err("no ELF file there has debug information; nixpkgs puts it in the output 'debug' with separateDebugInfo = true".into());
    }
    let compiled: Vec<Value> = sources.iter().map(|p| json!({ "path": p })).collect();
    let predicate = json!({
        "version": VERSION,
        "evidence": "debug-information",
        "compiled": compiled,
    });
    Ok(statement(subject, predicate))
}

fn is_elf(p: &Path) -> std::io::Result<bool> {
    use std::io::Read;
    let mut magic = Vec::new();
    fs::File::open(p)?.take(4).read_to_end(&mut magic)?;
    Ok(magic == b"\x7fELF")
}

/// The relocations of one section. Kernel modules are relocatable files,
/// whose debug information has the offsets of its strings in relocations.
#[derive(Clone, Copy, Debug)]
struct Relocations<'a>(&'a RelocationMap);

impl gimli::Relocate for Relocations<'_> {
    fn relocate_address(&self, offset: usize, value: u64) -> gimli::Result<u64> {
        Ok(self.0.relocate(offset as u64, value))
    }

    fn relocate_offset(&self, offset: usize, value: usize) -> gimli::Result<usize> {
        <usize as gimli::ReaderOffset>::from_u64(self.0.relocate(offset as u64, value as u64))
    }
}

type Reader<'a> = gimli::RelocateReader<EndianSlice<'a, RunTimeEndian>, Relocations<'a>>;

/// The source files that the debug information in an ELF file names, by
/// the names that a record of a build has for them.
pub fn source_files(data: &[u8]) -> Result<BTreeSet<String>> {
    fn text(e: impl std::fmt::Display) -> String {
        format!("reading the debug information: {e}")
    }
    let string =
        |r: &Reader| -> Result<String> { r.to_string_lossy().map(Cow::into_owned).map_err(text) };
    let file = object::File::parse(data).map_err(text)?;
    let endian = match file.is_little_endian() {
        true => RunTimeEndian::Little,
        false => RunTimeEndian::Big,
    };
    type Section<'a> = (Cow<'a, [u8]>, RelocationMap);
    let load = |id: gimli::SectionId| -> object::Result<Section> {
        match file.section_by_name(id.name()) {
            Some(s) => Ok((s.uncompressed_data()?, s.relocation_map()?)),
            None => Ok(Default::default()),
        }
    };
    let sections = gimli::DwarfSections::load(load).map_err(text)?;
    let dwarf = sections.borrow(|s| Reader::new(EndianSlice::new(&s.0, endian), Relocations(&s.1)));
    let mut out = BTreeSet::new();
    let mut units = dwarf.units();
    while let Some(header) = units.next().map_err(text)? {
        let unit = dwarf.unit(header).map_err(text)?;
        let dir = unit.comp_dir.as_ref().map(string).transpose()?;
        let dir = dir.unwrap_or_default();
        // Go names a unit after its package.
        if let Some(n) = &unit.name
            && let n = string(n)?
            && n.contains('.')
        {
            out.extend(source_name(&[&dir, &n]));
        }
        let Some(lines) = &unit.line_program else {
            continue;
        };
        let header = lines.header();
        for f in header.file_names() {
            let below = match f.directory(header) {
                Some(d) => string(&dwarf.attr_string(&unit, d).map_err(text)?)?,
                None => String::new(),
            };
            let name = string(&dwarf.attr_string(&unit, f.path_name()).map_err(text)?)?;
            out.extend(source_name(&[&dir, &below, &name]));
        }
    }
    Ok(out)
}

/// The name of a source file from the parts of its path, each of which may
/// be absolute, or none for what a compiler made up.
fn source_name(parts: &[&str]) -> Option<String> {
    let mut path = String::new();
    for p in parts {
        // rustc names a unit `src/main.rs/@/main.1234-cgu.0`.
        let p = p.split("/@/").next().unwrap_or(p);
        if p.starts_with('/') {
            path.clear();
        }
        path.push_str(p);
        path.push('/');
    }
    let mut out: Vec<&str> = Vec::new();
    for c in path.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            c => out.push(c),
        }
    }
    let name = out.last()?;
    if name.starts_with('<') || name.ends_with('>') || *name == "?" {
        return None;
    }
    let path = format!("/{}", out.join("/"));
    // The build directory of the Linux sandbox, in Nix as well.
    Some(match path.strip_prefix("/build/") {
        Some(p) => p.to_string(),
        None => path,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_those_of_a_record() {
        for (parts, want) in [
            (&["/build/x-1", "src", "a.c"][..], Some("x-1/src/a.c")),
            (&["/build/x-1/src", "../lib", "./a.c"], Some("x-1/lib/a.c")),
            (
                &["/build/x", "/nix/store/y/include", "s.h"],
                Some("/nix/store/y/include/s.h"),
            ),
            (
                &["/build/p", "src/main.rs/@/p.1-cgu.0"],
                Some("p/src/main.rs"),
            ),
            (&["/build/x", "<built-in>"], None),
            (&["/build/x", "?"], None),
            (&["", "", ""], None),
        ] {
            assert_eq!(source_name(parts).as_deref(), want, "{parts:?}");
        }
    }

    /// `tests/fixtures/debug-info.o` is a relocatable file with compressed
    /// debug information, from `clang --target=aarch64-linux-gnu -g -gz=zlib
    /// -ffile-prefix-map=$PWD=/build/x -c a.c`, where `a.c` includes `h.h`.
    #[test]
    fn debug_information_names_source_files() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let st = of_debug_info(std::slice::from_ref(&dir)).unwrap();
        assert_eq!(
            st["predicate"]["compiled"],
            json!([{ "path": "x/a.c" }, { "path": "x/h.h" }])
        );
        let file = dir.join("debug-info.o");
        assert_eq!(st["subject"][0]["name"], file.to_str().unwrap());
        let err = of_debug_info(&[dir.join("../../src")]).unwrap_err();
        assert!(err.contains("separateDebugInfo"), "{err}");
    }

    #[test]
    fn a_record_becomes_a_statement() {
        let record = json!({
            "version": VERSION,
            "outputs": { "out": { "path": "/nix/store/x", "narSha256": "00" } },
            "compiled": [],
        });
        let st = of_record(record.clone()).unwrap();
        assert_eq!(st["predicate"], record);
        assert_eq!(
            st["subject"],
            json!([{ "name": "/nix/store/x", "digest": { "sha256": "00" } }])
        );
        assert!(of_record(json!({ "version": 99 })).is_err());
    }
}
