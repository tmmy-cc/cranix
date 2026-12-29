//! `builtin:unpack-channel`: the builder of the packages in the profile of
//! `nix-channel`.

use std::fs;
use std::path::Path;
use std::sync::OnceLock;

use cranix_core::Derivation;

/// Unpacks the archive at the first path into the directory at the second.
pub type Unpack = fn(&Path, &Path) -> Result<(), String>;

static UNPACK: OnceLock<Unpack> = OnceLock::new();

/// Sets what unpacks archives, which this crate does not do itself.
pub fn unpack_with(f: Unpack) {
    let _ = UNPACK.set(f);
}

impl crate::Store {
    /// Runs the `builtin:unpack-channel` derivation `drv` into `out`.
    pub(crate) fn unpack_channel(&self, drv: &Derivation, out: &Path) -> Result<(), String> {
        let src = drv.env.get("src").ok_or("attribute 'src' missing")?;
        run(drv, &self.real_path(&self.dir.parse(src)?), out)
    }
}

/// Unpacks `src` into `out`, which gets the one directory of the archive as
/// `channelName`.
fn run(drv: &Derivation, src: &Path, out: &Path) -> Result<(), String> {
    let name = drv.env.get("channelName");
    let name = name.ok_or("attribute 'channelName' missing")?;
    if Path::new(name).file_name() != Some(name.as_ref()) {
        return Err(format!(
            "channelName is not allowed to contain filesystem separators, got {name}"
        ));
    }
    let unpack = UNPACK.get().ok_or("no archive can be unpacked here")?;
    let io = |e: std::io::Error| format!("unpacking channel '{name}': {e}");
    fs::create_dir_all(out).map_err(io)?;
    unpack(src, out)?;
    let shown = drv.env.get("src").map_or("", String::as_str);
    let mut entries = fs::read_dir(out).map_err(io)?;
    let Some(first) = entries.next() else {
        return Err(format!("channel tarball '{shown}' is empty"));
    };
    if entries.next().is_some() {
        return Err(format!(
            "channel tarball '{shown}' contains more than one file"
        ));
    }
    fs::rename(first.map_err(io)?.path(), out.join(name)).map_err(io)
}
