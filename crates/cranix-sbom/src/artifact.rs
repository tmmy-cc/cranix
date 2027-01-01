//! The files that are shipped, such as the images of a NixOS system: their
//! digests, and what the build graph of an image tells of its parts.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};

use cranix_core::hash::{HashAlgo, HashSink};
use cranix_core::{Derivation, StorePath};
use serde_json::{Value, json};

use crate::{Result, is_generated, name_version};

/// The size and the digests of a file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Digest {
    pub size: u64,
    pub sha256: String,
    pub sha512: String,
}

impl Digest {
    pub fn of(path: &Path) -> Result<Digest> {
        let err = |e: std::io::Error| format!("reading '{}': {e}", path.display());
        let mut file = std::fs::File::open(path).map_err(err)?;
        if !file.metadata().map_err(err)?.is_file() {
            return Err(format!("'{}' is no regular file", path.display()));
        }
        /// Writes to both.
        struct Both(HashSink, HashSink);
        impl std::io::Write for Both {
            fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
                self.0.write_all(data)?;
                self.1.write_all(data)?;
                Ok(data.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut both = Both(
            HashSink::new(HashAlgo::Sha256),
            HashSink::new(HashAlgo::Sha512),
        );
        let size = std::io::copy(&mut file, &mut both).map_err(err)?;
        Ok(Digest {
            size,
            sha256: both.0.finish().0.to_base16(),
            sha512: both.1.finish().0.to_base16(),
        })
    }
}

/// A shipped file, as the statement about a release has it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Artifact {
    pub name: String,
    pub digest: Digest,
    /// The derivation that made it, whose build graph has the released
    /// system. `None` for a file that was only named.
    pub derivation: Option<String>,
}

impl Artifact {
    pub fn json(&self) -> Value {
        json!({
            "name": self.name,
            "size": self.digest.size,
            "sha256": self.digest.sha256,
            "sha512": self.digest.sha512,
            "derivation": self.derivation,
            "builtFromRelease": self.derivation.as_ref().map(|_| true),
        })
    }

    pub fn read(v: &Value) -> Result<Artifact> {
        let text = |k: &str| {
            let t = v[k].as_str().map(str::to_string);
            t.ok_or_else(|| format!("a shipped file has no '{k}'"))
        };
        Ok(Artifact {
            name: text("name")?,
            digest: Digest {
                size: v["size"].as_u64().ok_or("a shipped file has no 'size'")?,
                sha256: text("sha256")?,
                sha512: text("sha512")?,
            },
            derivation: v["derivation"].as_str().map(str::to_string),
        })
    }
}

/// Where `path` below `from` leads, with its links followed. They lead to
/// paths of the store `dir`, whose files are in `real`, or else in `dir`
/// itself, as those of the store of the host.
fn follow(dir: &Path, real: &Path, from: &Path, path: &Path) -> Result<PathBuf> {
    let err = |e: String| Err(format!("'{}': {e}", from.join(path).display()));
    let (mut at, mut links) = (from.to_path_buf(), 0);
    let parts = |p: &Path| -> Vec<OsString> {
        let all = p.components().filter(|c| *c != Component::CurDir);
        all.rev().map(|c| c.as_os_str().to_owned()).collect()
    };
    let mut rest = parts(path);
    while let Some(next) = rest.pop() {
        if next == ".." {
            at.pop();
            continue;
        }
        if at == *dir {
            at = real.to_path_buf();
        }
        let mut file = at.join(&next);
        if at == *real && file.symlink_metadata().is_err() {
            file = dir.join(&next);
        }
        let Ok(meta) = file.symlink_metadata() else {
            return err("the link leads to nothing".into());
        };
        if !meta.is_symlink() {
            at = file;
            continue;
        }
        links += 1;
        if links > 64 {
            return err("the links lead in a circle".into());
        }
        let to = std::fs::read_link(&file).map_err(|e| format!("'{}': {e}", file.display()))?;
        let to = match to.is_absolute() {
            true => {
                at = real.to_path_buf();
                match to.strip_prefix(dir) {
                    Ok(t) => t.to_path_buf(),
                    Err(_) => {
                        return err(format!(
                            "the link leads out of the store to '{}'",
                            to.display()
                        ));
                    }
                }
            }
            false => to,
        };
        rest.extend(parts(&to));
    }
    match at.starts_with(real) || at.starts_with(dir) {
        true => Ok(at),
        false => err("the link leads out of the store".into()),
    }
}

/// The files of `output` in the store `dir` by their path in it: the output
/// itself, or what is below it. Links count as what they lead to, in other
/// outputs too. `nix-support`, which Nix reads, is left out. The files of the
/// store are in `real`, or else in `dir`.
pub fn files(dir: &Path, real: &Path, output: &str) -> Result<Vec<(String, PathBuf)>> {
    let err = |p: &Path, e: std::io::Error| format!("reading '{}': {e}", p.display());
    let real = &real.canonicalize().map_err(|e| err(real, e))?;
    let top = Path::new(output).strip_prefix(dir);
    let top = top.map_err(|_| format!("'{output}' is not in the store"))?;
    let top = follow(dir, real, real, top)?;
    if top.is_file() {
        return Ok(vec![(String::new(), top)]);
    }
    let mut out = Vec::new();
    // Each directory with those that led to it.
    let mut todo = vec![(String::new(), vec![top])];
    while let Some((sub, chain)) = todo.pop() {
        let Some(at) = chain.last() else { continue };
        for e in std::fs::read_dir(at).map_err(|e| err(at, e))? {
            let name = e.map_err(|e| err(at, e))?.file_name();
            if name == "nix-support" {
                continue;
            }
            let file = follow(dir, real, at, Path::new(&name))?;
            let name = name.to_string_lossy();
            let name = match sub.is_empty() {
                true => name.into_owned(),
                false => format!("{sub}/{name}"),
            };
            if !file.is_dir() {
                out.push((name, file));
            } else if !chain.contains(&file) {
                // One that leads up again has nothing more.
                todo.push((name, [&chain[..], &[file]].concat()));
            }
        }
    }
    out.sort();
    Ok(out)
}

/// Words in the names of boot loaders and firmware.
const BOOT: &[&str] = &[
    "uboot",
    "u-boot",
    "barebox",
    "grub",
    "limine",
    "syslinux",
    "refind",
    "coreboot",
    "edk2",
    "ovmf",
    "opensbi",
    "optee",
    "arm-trusted-firmware",
    "firmware",
    "raspberrypifw",
    "microcode",
];

/// The boot loaders and the firmware that the image derivations `images`
/// take in without the SBOM, whose components are `listed`. It looks at the
/// inputs of derivations that only arrange files, as those of an image and
/// its partitions do, up to those of the released system. Tools have inputs
/// of their own, such as the firmware in QEMU, which is not looked at.
pub fn unlisted_boot_parts(
    graph: &BTreeMap<StorePath, Derivation>,
    images: &[StorePath],
    listed: &dyn Fn(&StorePath) -> bool,
) -> BTreeSet<StorePath> {
    let (mut out, mut seen) = (BTreeSet::new(), BTreeSet::new());
    let mut todo = images.to_vec();
    while let Some(d) = todo.pop() {
        let inputs = graph.get(&d).into_iter().flat_map(|d| d.input_drvs.keys());
        for i in inputs {
            let Some(drv) = graph.get(i) else { continue };
            if listed(i) || !seen.insert(i.clone()) {
                continue;
            }
            let (name, version) = name_version(drv);
            let name = name.to_lowercase();
            // A source is the input of what is built from it.
            if drv.is_fixed_output() && version.is_none() {
                continue;
            }
            if BOOT.iter().any(|w| name.contains(w)) {
                out.insert(i.clone());
            } else if is_generated(drv) {
                todo.push(i.clone());
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn drv(name: &str, src: bool, inputs: &[&StorePath]) -> Derivation {
        let mut d = Derivation {
            name: name.into(),
            ..Default::default()
        };
        if src {
            d.env.insert("src".into(), "/x".into());
        }
        for i in inputs {
            d.input_drvs.insert((*i).clone(), Default::default());
        }
        d
    }

    #[test]
    fn boot_parts_of_an_image() {
        let p = |i: usize, name: &str| {
            let hash = format!("{i:032}");
            StorePath::from_base_name(&format!("{hash}-{name}.drv")).unwrap()
        };
        let [uboot, ovmf, qemu, system, blobs, esp, image] = [
            p(1, "uboot-board-2026.10"),
            p(2, "OVMF-202611"),
            p(3, "qemu-11.0"),
            p(4, "nixos-system-example-26.11"),
            p(5, "wifi-firmware-7"),
            p(6, "esp"),
            p(7, "image.raw"),
        ];
        let graph = BTreeMap::from([
            (uboot.clone(), drv("uboot-board-2026.10", true, &[])),
            (ovmf.clone(), drv("OVMF-202611", true, &[])),
            (qemu.clone(), drv("qemu-11.0", true, &[&ovmf])),
            (blobs.clone(), drv("wifi-firmware-7", true, &[])),
            (
                system.clone(),
                drv("nixos-system-example-26.11", false, &[&blobs]),
            ),
            (esp.clone(), drv("esp", false, &[&uboot])),
            (
                image.clone(),
                drv("image.raw", false, &[&esp, &qemu, &system]),
            ),
        ]);
        let found = |listed: &[&StorePath]| {
            unlisted_boot_parts(&graph, std::slice::from_ref(&image), &|d| {
                listed.contains(&d)
            })
        };
        assert_eq!(found(&[&system]), BTreeSet::from([uboot.clone()]));
        assert_eq!(found(&[&system, &uboot]), BTreeSet::new());
    }

    #[test]
    fn files_and_digests() {
        let dir = std::env::temp_dir().join(format!("cranix-artifact-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::create_dir_all(dir.join("nix-support")).unwrap();
        for (name, text) in [("a.raw", "abc"), ("sub/b", ""), ("nix-support/x", "")] {
            std::fs::write(dir.join(name), text).unwrap();
        }
        std::os::unix::fs::symlink("a.raw", dir.join("c")).unwrap();
        std::os::unix::fs::symlink("sub", dir.join("d")).unwrap();
        // A link into the store, whose files are elsewhere, and one to where
        // it is itself.
        let link = |to: &str, name: &str| std::os::unix::fs::symlink(to, dir.join(name)).unwrap();
        link("/store/out/sub", "e");
        link("..", "sub/up");
        let store = dir
            .parent()
            .unwrap()
            .join(format!("cranix-store-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&store);
        std::fs::create_dir_all(&store).unwrap();
        std::fs::rename(&dir, store.join("out")).unwrap();
        let dir = store.join("out");
        let files = || files(Path::new("/store"), &store, "/store/out");
        let names: Vec<String> = files().unwrap().into_iter().map(|f| f.0).collect();
        assert_eq!(names, ["a.raw", "c", "d/b", "e/b", "sub/b"]);
        for (to, why) in [
            ("nowhere", "leads to nothing"),
            ("/etc/hosts", "out of the store"),
            ("bad", "in a circle"),
        ] {
            std::os::unix::fs::symlink(to, dir.join("bad")).unwrap();
            let e = files().unwrap_err();
            assert!(e.contains(why), "{to}: {e}");
            std::fs::remove_file(dir.join("bad")).unwrap();
        }
        let d = Digest::of(&dir.join("a.raw")).unwrap();
        assert_eq!(d.size, 3);
        assert!(d.sha256.starts_with("ba7816bf"));
        assert!(d.sha512.starts_with("ddaf35a1"));
        assert!(Digest::of(&dir).is_err());
        let a = Artifact {
            name: "a.raw".into(),
            digest: d,
            derivation: None,
        };
        assert_eq!(Artifact::read(&a.json()).unwrap(), a);
        // The store of the host has what this one lacks.
        let own = store.join("own");
        std::fs::create_dir(&own).unwrap();
        let output = store.join("out").to_string_lossy().into_owned();
        std::fs::remove_file(dir.join("e")).unwrap();
        std::os::unix::fs::symlink(&dir, store.join("link")).unwrap();
        for of in [output, store.join("link").to_string_lossy().into_owned()] {
            let names = super::files(&store, &own, &of).unwrap().into_iter();
            let names: Vec<String> = names.map(|f| f.0).collect();
            assert_eq!(names, ["a.raw", "c", "d/b", "sub/b"]);
        }
        std::fs::remove_dir_all(&store).unwrap();
    }
}
