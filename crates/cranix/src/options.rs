//! The options of the command line of `nix`: which command takes which, and
//! what Nix says of the others.
//!
//! [`tidy`] looks at a whole command line before any of it is carried out,
//! so that a mistyped option stops a command that would write files. The
//! options are those of Nix in `nix_options.txt` together with those in the
//! table of [`completion`].

use std::collections::VecDeque;

use crate::completion::{self, Cmd};

/// One command to a line, with its options.
const NIX: &str = include_str!("nix_options.txt");

/// The number of values of an option that takes the rest of the line.
const REST: usize = usize::MAX;

/// The old names of commands, and the names they have now.
const OLD_NAMES: &[(&str, &[&str])] = &[
    ("add-to-store", &["store", "add-path"]),
    ("cat-nar", &["nar", "cat"]),
    ("cat-store", &["store", "cat"]),
    ("copy-sigs", &["store", "copy-sigs"]),
    ("dev-shell", &["develop"]),
    ("diff-closures", &["store", "diff-closures"]),
    ("doctor", &["config", "check"]),
    ("dump-path", &["store", "dump-path"]),
    ("hash-file", &["hash", "file"]),
    ("hash-path", &["hash", "path"]),
    ("ls-nar", &["nar", "ls"]),
    ("ls-store", &["store", "ls"]),
    (
        "make-content-addressable",
        &["store", "make-content-addressed"],
    ),
    ("optimise-store", &["store", "optimise"]),
    ("ping-store", &["store", "info"]),
    ("realisation", &["store", "build-trace"]),
    ("show-config", &["config", "show"]),
    ("show-derivation", &["derivation", "show"]),
    ("sign-paths", &["store", "sign"]),
    ("to-base16", &["hash", "to-base16"]),
    ("to-base32", &["hash", "to-base32"]),
    ("to-base64", &["hash", "to-base64"]),
    ("verify", &["store", "verify"]),
];

/// The names that subcommands have besides those in the table of Nix.
const SUB_ALIASES: &[(&str, &str)] = &[
    ("profile/install", "profile/add"),
    ("store/ping", "store/info"),
];

/// The options of the command `path`, whose words have slashes in between.
fn options_of(path: &str) -> Option<&'static str> {
    let path = SUB_ALIASES
        .iter()
        .find(|(alias, _)| *alias == path)
        .map_or(path, |(_, name)| name);
    NIX.lines().find_map(|l| {
        let (name, options) = l.split_once(' ').unwrap_or((l, ""));
        (name == path).then_some(options)
    })
}

/// The number of values that the option `a` takes among `options`.
fn arity(options: &str, a: &str) -> Option<usize> {
    options.split(' ').find_map(|o| {
        let (names, n) = o.split_once(':').unwrap_or((o, "0"));
        let is = names.split('|').any(|n| n == a);
        is.then(|| n.parse().unwrap_or(REST))
    })
}

/// A command line up to the option that is looked at.
#[derive(Default)]
struct Command {
    /// The words of the command with slashes in between.
    path: String,
    /// What Nix lets the command take.
    nix: Option<&'static str>,
    /// The same command in cranix's own table.
    own: Vec<&'static Cmd>,
    /// The first word is in cranix's own table.
    in_own: bool,
}

impl Command {
    /// Takes `word` as the next word of the command. False if there is no
    /// such command.
    fn enter(&mut self, word: &str) -> bool {
        let path = match self.path.as_str() {
            "" => word.to_string(),
            p => format!("{p}/{word}"),
        };
        // `shell` is short for `env shell`.
        let nix = options_of(if path == "shell" { "env/shell" } else { &path });
        let own = match self.path.is_empty() || self.in_own {
            true => completion::command(&self.own, word),
            false => None,
        };
        if nix.is_none() && own.is_none() {
            return false;
        }
        self.path = path;
        self.nix = nix;
        self.in_own = own.is_some();
        self.own.extend(own);
        true
    }

    /// Whether the next word has to name a subcommand.
    fn is_group(&self) -> bool {
        let below = format!("{}/", self.path);
        let own = self.own.last().filter(|_| self.in_own);
        self.path.is_empty()
            || own.is_some_and(|c| !c.subs.is_empty() && c.args.is_none())
            || own.is_none() && NIX.lines().any(|l| l.starts_with(&below))
    }

    /// The names of the subcommands in Nix.
    fn subcommands(&self) -> impl Iterator<Item = &'static str> {
        let above = match self.path.as_str() {
            "" => String::new(),
            p => format!("{p}/"),
        };
        let mut last = "";
        NIX.lines()
            .filter(|l| !l.starts_with(['#', '*']))
            .filter_map(move |l| {
                let below = l.split(' ').next()?.strip_prefix(&above)?;
                let name = below.split('/').next()?;
                (std::mem::replace(&mut last, name) != name).then_some(name)
            })
    }

    /// The number of values of the option `a`, if the command takes it.
    fn arity(&self, a: &str, as_nix: bool) -> Option<usize> {
        let nix = self.nix.and_then(|o| arity(o, a));
        nix.or_else(|| global_arity(a))
            .or_else(|| {
                // What is one command's stands behind it in Nix.
                let taken = !as_nix || !self.path.is_empty();
                let own = completion::find_opt(&self.own, a).filter(|_| taken);
                own.map(|o| o.args.len())
            })
            .or_else(|| {
                let takes = !as_nix && matches!(self.path.as_str(), "eval" | "build");
                (takes && OLD_OPTIONS.contains(&a)).then_some(0)
            })
    }
}

/// Options of `nix-build` and `nix-instantiate` that `cranix eval` and
/// `cranix build` take too.
const OLD_OPTIONS: &[&str] = &[
    "--eval",
    "--eval-only",
    "--fallback",
    "--find-file",
    "--indirect",
    "--instantiate",
    "--keep-failed",
    "--keep-going",
    "--legacy-file",
    "--no-build-output",
    "--no-location",
    "--read-write-mode",
    "--readonly-mode",
    "--strict",
    "-K",
    "-Q",
    "-k",
];

/// What is said of a wrong command line.
fn wrong(as_nix: bool, message: impl std::fmt::Display) -> String {
    crate::usage_error(if as_nix { "nix" } else { "cranix" }, message)
}

/// The number of values of the option `a` of every command.
pub fn global_arity(a: &str) -> Option<usize> {
    arity(options_of("*")?, a).or_else(|| completion::setting_flag_arity(a))
}

/// The line of the command `name` that reads all of `rest` itself.
fn untouched(
    mut out: Vec<String>,
    name: String,
    early: Vec<String>,
    rest: VecDeque<String>,
) -> Vec<String> {
    out.push(name);
    out.extend(early);
    out.extend(rest);
    out
}

/// Checks the options of the command line `args`, writes it the way the
/// commands read it, and leaves out what has no effect. A command line
/// whose command is in no table comes back as it is.
pub fn tidy(args: Vec<String>, as_nix: bool) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    let mut command = Command::default();
    // Whether the next word may name a subcommand.
    let mut open = true;
    // Given before the command, which reads it.
    let mut early = Vec::new();
    // Where the arguments of the command begin.
    let mut start = 0;
    let mut todo: VecDeque<String> = args.iter().cloned().collect();
    while let Some(a) = todo.pop_front() {
        if a == "--" {
            out.push(a);
            out.extend(todo);
            break;
        }
        if !a.starts_with('-') || a == "-" {
            // Alone it is `nix-env` for cranix.
            let env = a == "env" && todo.front().is_none_or(|w| w != "shell");
            if env && command.path.is_empty() && !as_nix {
                return Ok(untouched(out, a, early, todo));
            }
            if open {
                let first = command.path.is_empty();
                let old = OLD_NAMES.iter().find(|(name, _)| first && *name == a);
                if let Some((_, words)) = old
                    && (as_nix || completion::command(&[], &a).is_none())
                {
                    let now = words.join(" ");
                    cranix_fetchers::warn(format!("'{a}' is a deprecated alias for '{now}'"));
                    for w in words.iter().rev() {
                        todo.push_front(w.to_string());
                    }
                    continue;
                }
                if command.enter(&a) {
                    start = out.len() + 1;
                    if command.nix.is_none() && !command.is_group() {
                        // The commands that only cranix has check their
                        // arguments themselves.
                        return Ok(untouched(out, a, early, todo));
                    }
                } else if !command.is_group() {
                    open = false;
                } else if as_nix {
                    let hint = cranix_eval::error::did_you_mean(&a, command.subcommands());
                    let hint = hint.map_or(String::new(), |h| format!("\n{h}"));
                    let message = format!("'{a}' is not a recognised command{hint}");
                    return Err(wrong(true, message));
                } else {
                    return Ok(args);
                }
            }
            out.push(a);
            continue;
        }
        // A command of cranix that looks like an option.
        if a == "--serve" && command.path.is_empty() {
            return Ok(args);
        }
        let known = command.arity(&a, as_nix);
        // `-Lv` is `-L -v`, and `-j4` is `-j 4`.
        if known.is_none() && a.len() > 2 && a[1..].starts_with(|c: char| c.is_ascii_alphabetic()) {
            let letters = &a[1..];
            let end = letters
                .find(|c: char| !c.is_ascii_alphabetic())
                .unwrap_or(letters.len());
            if end < letters.len() {
                todo.push_front(letters[end..].to_string());
            }
            for c in letters[..end].chars().rev() {
                todo.push_front(format!("-{c}"));
            }
            continue;
        }
        let Some(n) = known else {
            return Err(wrong(as_nix, format!("unrecognised flag '{a}'")));
        };
        if n == REST {
            out.push(a);
            out.extend(todo);
            break;
        }
        if todo.len() < n {
            return Err(wrong(
                as_nix,
                format!(
                    "flag '{a}' requires {n} argument(s), but only {} were given",
                    todo.len()
                ),
            ));
        }
        let values = todo.drain(..n);
        match a.as_str() {
            "--debug" => continue,
            "--no-net" => out.push("--offline".into()),
            // Evaluation writes again what is broken in the store.
            "--repair" if completion::find_opt(&command.own, &a).is_none() => {}
            "--pretty" | "--no-pretty" if command.path.is_empty() => early.push(a),
            _ => {
                out.push(a);
                out.extend(values);
            }
        }
    }
    out.splice(start..start, early);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(args: &str, as_nix: bool) -> Result<String, String> {
        let args = args.split_whitespace().map(String::from).collect();
        tidy(args, as_nix).map(|a| a.join(" "))
    }

    /// The first line of what is said of the command line `args`.
    fn refusal(args: &str) -> String {
        let e = line(args, true).unwrap_err();
        assert!(e.ends_with("\nTry 'nix --help' for more information."));
        e.lines().next().unwrap().to_string()
    }

    #[test]
    fn unknown_options_are_refused() {
        let refused = "unrecognised flag '--frob'";
        for l in NIX.lines().filter(|l| !l.starts_with(['#', '*'])) {
            let command = l.split(' ').next().unwrap().replace('/', " ");
            assert_eq!(refusal(&format!("{command} --frob")), refused);
            // `cranix env` is `nix-env`.
            let checked = line(&format!("{command} --frob"), false).is_err();
            assert_eq!(checked, command != "env", "{command}");
        }
        assert_eq!(refusal("--impure eval"), "unrecognised flag '--impure'");
        assert_eq!(refusal("eval --expr=1"), "unrecognised flag '--expr=1'");
        assert_eq!(refusal("eval -Lz"), "unrecognised flag '-z'");
        assert_eq!(refusal("frob"), "'frob' is not a recognised command");
        assert_eq!(refusal("store frob"), "'frob' is not a recognised command");
        assert_eq!(
            refusal("eval --argstr x"),
            "flag '--argstr' requires 2 argument(s), but only 1 were given"
        );
    }

    /// Every option of Nix's table is taken with its values.
    #[test]
    fn options_of_nix_are_taken() {
        for l in NIX.lines().filter(|l| !l.starts_with(['#', '*'])) {
            let (path, options) = l.split_once(' ').unwrap_or((l, ""));
            let command = path.replace('/', " ");
            for o in options.split(' ').filter(|o| !o.is_empty()) {
                let (names, n) = o.split_once(':').unwrap_or((o, "0"));
                for name in names.split('|') {
                    let values = " x".repeat(n.parse().unwrap_or(1));
                    line(&format!("{command} {name}{values}"), true).unwrap();
                }
            }
        }
    }

    #[test]
    fn lines_are_tidied() {
        let nix = |a| line(a, true).unwrap();
        assert_eq!(nix("--debug eval --repair x"), "eval x");
        assert_eq!(
            line("--no-pretty eval x", false).unwrap(),
            "eval --no-pretty x"
        );
        assert_eq!(nix("eval --no-net -Lvv x"), "eval --offline -L -v -v x");
        assert_eq!(nix("-j 2 eval -j4 x"), "-j 2 eval -j 4 x");
        assert_eq!(nix("build --repair -j4 x"), "build --repair -j 4 x");
        assert_eq!(nix("ls-store -lR /x"), "store ls -l -R /x");
        assert_eq!(nix("shell x -c y --frob"), "shell x -c y --frob");
        assert_eq!(nix("run x -- --frob"), "run x -- --frob");
        // Commands that stand in no table are left alone.
        assert_eq!(line("__frob --x", false).unwrap(), "__frob --x");
        assert_eq!(line("--serve --write", false).unwrap(), "--serve --write");
        assert_eq!(line("vuln-scan --x", false).unwrap(), "vuln-scan --x");
        let env = "--pure nix-env -q --system";
        assert_eq!(line(env, false).unwrap(), env);
        assert_eq!(line("env -q", false).unwrap(), "env -q");
        let given = line("--debug -Lv --pretty show-derivation x", false);
        assert_eq!(given.unwrap(), "-L -v show-derivation --pretty x");
        let old = "eval --instantiate --strict x";
        assert_eq!(line(old, false).unwrap(), old);
    }
}
