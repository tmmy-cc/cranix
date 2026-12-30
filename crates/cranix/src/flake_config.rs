//! The `nixConfig` of flakes. A setting that is harmless or trusted holds
//! for the whole command, which opened its stores with the settings from
//! before. The command therefore starts again with it.

use std::collections::BTreeMap;
use std::io::{BufRead, IsTerminal};
use std::path::PathBuf;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

use cranix_eval::flake::ConfigValue;
use cranix_store::settings::Settings;

/// Carries the settings to the program that takes the place of this one.
const VAR: &str = "_CRANIX_FLAKE_CONFIG";

/// Settings that every flake may set.
const HARMLESS: &[&str] = &[
    "bash-prompt",
    "bash-prompt-prefix",
    "bash-prompt-suffix",
    "flake-registry",
    "commit-lock-file-summary",
    "commit-lockfile-summary",
];

/// The settings of flakes, and whether each holds.
type Given = Vec<(String, String, bool)>;

static APPLIED: OnceLock<Given> = OnceLock::new();
static ACCEPT: AtomicBool = AtomicBool::new(false);

/// Reads the settings of flakes that this program was started with.
///
/// # Safety
///
/// No other thread may run.
pub unsafe fn take() {
    let Ok(text) = std::env::var(VAR) else {
        return;
    };
    // SAFETY: the caller sees to it that no other thread runs.
    unsafe { std::env::remove_var(VAR) };
    let _ = APPLIED.set(serde_json::from_str(&text).unwrap_or_default());
}

fn decided() -> &'static [(String, String, bool)] {
    APPLIED.get().map_or(&[], Vec::as_slice)
}

/// Adds the settings of flakes to those of the command line.
pub fn apply(settings: &mut Settings) -> Result<(), String> {
    for (name, value, _) in decided().iter().filter(|s| s.2) {
        settings.set(name, value)?;
    }
    ACCEPT.store(settings.build.on("accept-flake-config"), Ordering::Relaxed);
    Ok(())
}

/// Takes over the settings of a flake that is about to be locked.
pub fn use_config(config: &BTreeMap<String, ConfigValue>) -> Result<(), String> {
    let mut new: Given = Vec::new();
    for (name, value) in config {
        let value = match value {
            ConfigValue::Str(s) => s.clone(),
            ConfigValue::Int(n) => n.to_string(),
            ConfigValue::Bool(b) => b.to_string(),
            ConfigValue::List(l) => l.join(" "),
        };
        let known = |s: &(String, String, bool)| s.0 == *name && s.1 == value;
        // `develop` takes the prompt from the flake itself.
        if name.starts_with("bash-prompt") || decided().iter().any(known) {
            continue;
        }
        let base = name.strip_prefix("extra-").unwrap_or(name);
        let holds =
            HARMLESS.contains(&base) || ACCEPT.load(Ordering::Relaxed) || trusted(name, &value)?;
        new.push((name.clone(), value, holds));
        if !holds {
            cranix_fetchers::warn(format!(
                "ignoring untrusted flake configuration setting '{name}'.\nPass '--accept-flake-config' to trust it"
            ));
        }
    }
    match new.iter().any(|s| s.2) {
        false => Ok(()),
        true => start_again(decided().iter().cloned().chain(new).collect()),
    }
}

/// Whether the user trusts a setting, which they are asked on a terminal.
fn trusted(name: &str, value: &str) -> Result<bool, String> {
    let file = trusted_file();
    let mut list: BTreeMap<String, BTreeMap<String, bool>> =
        match file.as_ref().map(std::fs::read_to_string) {
            Some(Ok(text)) => serde_json::from_str(&text)
                .map_err(|e| format!("reading the trusted settings of flakes: {e}"))?,
            _ => BTreeMap::new(),
        };
    if let Some(saved) = list.get(name).and_then(|m| m.get(value)) {
        crate::progress::info(&format!(
            "Using saved setting for '{name} = {value}' from ~/.local/share/nix/trusted-settings.json."
        ));
        return Ok(*saved);
    }
    if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
        return Ok(false);
    }
    let shown: String = value.chars().flat_map(char::escape_default).collect();
    let trust = asked(&format!(
        "do you want to allow configuration setting '{name}' to be set to '{shown}' (y/N)?"
    ));
    let word = if trust { "trusted" } else { "untrusted" };
    if let Some(file) = file
        && asked(&format!(
            "do you want to permanently mark this value as {word} (y/N)?"
        ))
    {
        list.entry(name.to_string())
            .or_default()
            .insert(value.to_string(), trust);
        let write = || {
            std::fs::create_dir_all(file.parent().unwrap())?;
            std::fs::write(&file, serde_json::to_string(&list)?)
        };
        write().map_err(|e| format!("writing '{}': {e}", file.display()))?;
    }
    Ok(trust)
}

fn asked(question: &str) -> bool {
    let _pause = cranix_store::activity::pause();
    eprint!("{question} ");
    let mut line = String::new();
    let _ = std::io::stdin().lock().read_line(&mut line);
    line.starts_with(['y', 'Y'])
}

fn trusted_file() -> Option<PathBuf> {
    let var = |n| std::env::var_os(n).filter(|v| !v.is_empty());
    let dir = match (var("NIX_DATA_HOME"), var("XDG_DATA_HOME")) {
        (Some(d), _) => PathBuf::from(d),
        (None, Some(d)) => PathBuf::from(d).join("nix"),
        (None, None) => PathBuf::from(var("HOME")?).join(".local/share/nix"),
    };
    Some(dir.join("trusted-settings.json"))
}

/// Replaces this program with one that has the settings `all`.
fn start_again(all: Given) -> Result<(), String> {
    use std::os::unix::process::CommandExt;
    let exe = std::env::current_exe().map_err(|e| format!("finding this program: {e}"))?;
    let mut args = std::env::args_os();
    let mut cmd = std::process::Command::new(exe);
    if let Some(name) = args.next() {
        cmd.arg0(name);
    }
    let all = serde_json::to_string(&all).map_err(|e| e.to_string())?;
    crate::progress::finish(None);
    let e = cmd.args(args).env(VAR, all).exec();
    Err(format!("starting again with the settings of a flake: {e}"))
}
