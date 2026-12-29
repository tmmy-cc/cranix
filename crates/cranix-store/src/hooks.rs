//! The programs of `pre-build-hook` and `diff-hook`.

use std::path::Path;
use std::process::{Command, Stdio};

use cranix_core::StorePath;

use crate::build::{BuildOptions, close_inherited};
use crate::sandbox::{ChrootPath, Spec};
use crate::{Result, Store};

impl Store {
    /// Runs `pre-build-hook` before a sandboxed build, which may add paths
    /// to the sandbox. Its arguments are the derivation and, on Linux, the
    /// root of the sandbox.
    pub(crate) fn run_pre_build_hook(
        &self,
        drv_path: &StorePath,
        spec: &mut Spec,
        opts: &BuildOptions,
    ) -> Result<()> {
        let hook = opts.text("pre-build-hook");
        if hook.is_empty() {
            return Ok(());
        }
        let mut cmd = Command::new(hook);
        close_inherited(&mut cmd);
        cmd.arg(self.dir.print(drv_path)).stdin(Stdio::null());
        if cfg!(target_os = "linux") {
            cmd.arg(format!("{}.chroot", self.real_path(drv_path).display()));
        }
        let out = cmd
            .stderr(Stdio::inherit())
            .output()
            .map_err(|e| format!("executing \"{hook}\": {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "program \"{hook}\" {}",
                crate::build::how_it_ended(out.status)
            ));
        }
        let mut in_paths = false;
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            match (in_paths, line) {
                (false, "extra-sandbox-paths" | "extra-chroot-dirs") => in_paths = true,
                (false, _) => return Err(format!("unknown pre-build hook command '{line}'")),
                (true, "") => in_paths = false,
                (true, _) => {
                    let (inside, source) = line.split_once('=').unwrap_or((line, line));
                    let source = source.to_string();
                    let path = ChrootPath {
                        source,
                        optional: false,
                    };
                    spec.paths.insert(inside.to_string(), path);
                }
            }
        }
        Ok(())
    }

    /// Runs `diff-hook` on an output and a rebuild that differs from it, if
    /// `run-diff-hook` is set. The hook of a root process runs without its
    /// rights, as `nobody`.
    pub(crate) fn run_diff_hook(
        &self,
        output: &Path,
        rebuilt: &Path,
        drv_path: &StorePath,
        opts: &BuildOptions,
    ) {
        use std::os::unix::process::CommandExt;
        let hook = opts.text("diff-hook");
        // A directory for the files of the hook, as that of the build.
        let tmp = std::env::temp_dir().join(format!(
            "nix-diff-{}-{}",
            std::process::id(),
            drv_path.hash_part()
        ));
        let run = || -> Result<()> {
            let shown = |e: std::io::Error| format!("executing \"{hook}\": {e}");
            std::fs::create_dir_all(&tmp).map_err(shown)?;
            let mut cmd = Command::new(hook);
            close_inherited(&mut cmd);
            cmd.args([output, rebuilt])
                .arg(self.dir.print(drv_path))
                .arg(&tmp)
                .current_dir("/")
                .stdin(Stdio::null())
                .stderr(Stdio::inherit());
            // SAFETY: geteuid has no preconditions.
            if unsafe { libc::geteuid() } == 0 {
                const NOBODY: u32 = 65534;
                std::os::unix::fs::chown(&tmp, Some(NOBODY), Some(NOBODY)).map_err(shown)?;
                cmd.uid(NOBODY).gid(NOBODY);
            }
            let out = cmd.output().map_err(shown)?;
            if !out.status.success() {
                let how = crate::build::how_it_ended(out.status);
                return Err(format!("diff-hook program \"{hook}\" {how}"));
            }
            let text = String::from_utf8_lossy(&out.stdout);
            if !text.is_empty() {
                opts.message(text.trim_end());
            }
            Ok(())
        };
        if let Err(e) = run() {
            opts.message(&format!("error: diff hook execution failed: {e}"));
        }
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
