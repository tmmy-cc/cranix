//! Manual pages.
//!
//! `cranix man [--out DIR]` writes `man1/cranix.1`, one `man1/cranix-CMD.1`
//! per command and subcommand, and `man5/cranix-conf.5`, in man(7) groff.
//! The pages come from the command table that drives completion
//! ([`crate::completion::COMMANDS`]) and from the settings table, so the
//! three cannot list different commands, options or settings. The output
//! depends on nothing but the binary: no store, network or configuration.

use std::path::Path;

use cranix_store::settings::{Kind, Settings};

use crate::completion::{Arg, COMMANDS, Cmd, FLAKE_OPTS, GLOBAL_OPTS, Opt};

/// One line on what each command does, by command path.
const ABOUT: &[(&str, &str)] = &[
    (
        "eval",
        "evaluate an expression, a file or a flake installable and print the value",
    ),
    (
        "instantiate",
        "write the derivations of an expression to the store and print their paths",
    ),
    (
        "build",
        "build the derivations of an expression or a flake installable",
    ),
    ("run", "build and run a flake app or package"),
    ("shell", "start a shell with the given packages on PATH"),
    (
        "develop",
        "start a shell with the build environment of a derivation",
    ),
    ("repl", "read expressions and print their values"),
    (
        "print-dev-env",
        "print the build environment of a derivation as shell code, as direnv's use flake reads it",
    ),
    ("flake", "inspect, lock and create flakes"),
    ("flake metadata", "print the metadata of a flake"),
    (
        "flake info",
        "print the metadata of a flake (an alias of flake metadata)",
    ),
    (
        "flake archive",
        "fetch a flake's inputs into the store; --json prints the paths",
    ),
    ("flake show", "print the outputs of a flake"),
    ("flake lock", "create or complete the lock file of a flake"),
    ("flake update", "update the inputs of a flake's lock file"),
    ("flake check", "evaluate and build the checks of a flake"),
    (
        "flake init",
        "create a flake in the current directory from a template",
    ),
    (
        "flake new",
        "create a flake in a new directory from a template",
    ),
    ("show-derivation", "print a derivation as JSON"),
    (
        "show-config",
        "print the settings in effect (config show, as Nix before 2.20 spells it)",
    ),
    (
        "realisation",
        "work with the realisations of content-addressed outputs",
    ),
    (
        "realisation info",
        "print the realisations of derivation outputs",
    ),
    ("hash", "compute and convert hashes"),
    (
        "hash path",
        "print the hash of the NAR serialisation of a path",
    ),
    ("hash file", "print the hash of a file's contents"),
    ("hash convert", "convert a hash to another encoding"),
    ("nar", "write and unpack NAR archives"),
    (
        "nar dump",
        "write the NAR serialisation of a path to standard output",
    ),
    ("nar restore", "unpack a NAR archive from standard input"),
    ("store", "work with the store"),
    ("store add", "add a file or directory to the store"),
    (
        "store path-info",
        "print information about store paths, locally or in a binary cache",
    ),
    (
        "store sign",
        "add signatures to local store paths with key files, PKCS#11 keys or a remote signer",
    ),
    ("store closure", "print the closure of store paths"),
    ("store ls", "list the paths in the store"),
    (
        "store verify",
        "check the contents of the store against its metadata",
    ),
    ("store gc", "delete unreachable store paths"),
    ("store serve", "serve the store to ssh:// clients"),
    (
        "store load-db",
        "register paths from Nix's registration format on standard input",
    ),
    (
        "store dump-db",
        "write the registrations of store paths in Nix's format",
    ),
    ("copy", "copy closures to or from a binary cache"),
    ("cache", "work with binary caches"),
    (
        "cache serve",
        "serve a binary cache over HTTP, optionally adding signatures",
    ),
    ("signer", "sign store paths for other machines"),
    (
        "signer serve",
        "run a remote signer over SSH or a Unix socket",
    ),
    ("sbom", "write the SBOM of a package or NixOS system"),
    ("sbom lock", "write the SBOM of a lock file"),
    (
        "provenance",
        "write SLSA provenance of the outputs, optionally signed",
    ),
    ("provenance verify", "check signed provenance"),
    (
        "source-archive",
        "bundle every source of a release with an index",
    ),
    ("vuln-db", "maintain the vulnerability database"),
    ("vuln-db update", "download the vulnerability database"),
    (
        "vuln-db import",
        "import OSV or NVD data into the vulnerability database",
    ),
    (
        "vuln-scan",
        "check an SBOM against the vulnerability database",
    ),
    ("key", "create signing keys"),
    (
        "key generate-secret",
        "generate a secret signing key, in a file or on a PKCS#11 token",
    ),
    (
        "key convert-secret-to-public",
        "print the public key of a secret key read from standard input, or of a key on a PKCS#11 token",
    ),
    (
        "key convert-public-to-pem",
        "print a public key as PEM, for cosign verify --key",
    ),
    ("config", "inspect the settings"),
    ("config show", "print the settings in effect"),
    ("daemon", "serve the store to Nix clients"),
    (
        "nix-env",
        "manage a profile with manifest.nix, as nix-env does (also: cranix env)",
    ),
    (
        "profile",
        "manage a profile with manifest.json, as nix profile does",
    ),
    ("profile install", "add packages to a profile"),
    (
        "profile add",
        "add packages to a profile (an alias of profile install)",
    ),
    ("profile remove", "remove packages from a profile"),
    ("profile upgrade", "upgrade the flake packages of a profile"),
    ("profile list", "list the packages of a profile"),
    (
        "profile rollback",
        "switch a profile to an earlier generation",
    ),
    (
        "profile history",
        "list the generations of a profile and what changed",
    ),
    (
        "profile diff-closures",
        "show how the closures of successive generations of a profile differ",
    ),
    (
        "profile wipe-history",
        "delete the old generations of a profile",
    ),
    ("completion", "print a shell completion script"),
    ("man", "write the manual pages"),
];

/// What the global and flake options do.
const OPT_HELP: &[(&str, &str)] = &[
    (
        "--store",
        "use the store rooted at PATH, a daemon (daemon, unix://, ssh-ng://, ssh://), or for store path-info a binary cache URL",
    ),
    (
        "--builders",
        "remote builders in Nix's machines format, or @FILE",
    ),
    ("-I", "add [PREFIX=]PATH to the search path"),
    (
        "--arg",
        "pass the expression VALUE as argument NAME to auto-called functions",
    ),
    (
        "--argstr",
        "pass the string VALUE as argument NAME to auto-called functions",
    ),
    ("--system", "the value of builtins.currentSystem"),
    ("--pure", "restrict impure builtins"),
    ("--show-trace", "show the full trace of evaluation errors"),
    (
        "--log-format",
        "how builds report progress: raw lines, a live tree on a terminal, or Nix's internal-json activity messages",
    ),
    ("--option", "set a setting; see cranix-conf(5)"),
    ("--relaxed-sandbox", "set sandbox to relaxed"),
    ("--quiet", "accepted for Nix; cranix has one log level"),
    ("--verbose", "accepted for Nix; cranix has one log level"),
    ("-h", "print the usage"),
    ("--impure", "evaluate flakes impurely"),
    ("--no-write-lock-file", "do not write the lock file"),
    (
        "--no-update-lock-file",
        "fail if the lock file would change",
    ),
    ("--recreate-lock-file", "lock every input anew"),
    ("--commit-lock-file", "commit the changed lock file"),
    ("--no-registries", "do not use flake registries"),
    (
        "--refresh",
        "fetch flakes again regardless of the tarball TTL",
    ),
    ("--reference-lock-file", "read the lock file from PATH"),
    ("--output-lock-file", "write the lock file to PATH"),
    ("--update-input", "update the input at the given path"),
    (
        "--override-input",
        "use another flake reference for an input",
    ),
    ("--override-flake", "add a registry entry for this command"),
];

const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Escapes text for groff.
fn esc(s: &str) -> String {
    let s = s.replace('\\', "\\e").replace('-', "\\-");
    if s.starts_with(['.', '\'']) {
        format!("\\&{s}")
    } else {
        s
    }
}

fn arg_name(a: &Arg) -> String {
    match a {
        Arg::Any => "VALUE".into(),
        Arg::File => "PATH".into(),
        Arg::StorePath => "STORE-PATH".into(),
        Arg::Installable => "INSTALLABLE".into(),
        Arg::OneOf(v) => v.join("|"),
        Arg::Setting => "NAME".into(),
        Arg::SettingValue => "VALUE".into(),
    }
}

fn opt_items(out: &mut String, opts: &[Opt]) {
    for o in opts {
        let names = o
            .names
            .iter()
            .map(|n| format!("\\fB{}\\fR", esc(n)))
            .collect::<Vec<_>>()
            .join(", ");
        let args = o.args.iter().fold(String::new(), |mut s, a| {
            s.push_str(&format!(" \\fI{}\\fR", esc(&arg_name(a))));
            s
        });
        out.push_str(&format!(".TP\n{names}{args}\n"));
        let help = OPT_HELP
            .iter()
            .find(|(n, _)| o.names.contains(n))
            .map(|(_, h)| *h);
        out.push_str(&format!(
            "{}\n",
            esc(help.unwrap_or("See the description of the command."))
        ));
    }
}

fn about(path: &str) -> &'static str {
    ABOUT
        .iter()
        .find(|(p, _)| *p == path)
        .map(|(_, a)| *a)
        .unwrap_or("")
}

fn page_name(path: &str) -> String {
    format!("cranix-{}", path.replace(' ', "-"))
}

/// The page date: `SOURCE_DATE_EPOCH` when set, as in reproducible
/// builds, else a fixed date, so the output never depends on the clock.
fn date() -> String {
    date_of(std::env::var("SOURCE_DATE_EPOCH").ok().as_deref())
}

fn date_of(epoch: Option<&str>) -> String {
    let secs = epoch
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(1_795_824_000);
    // Days to civil date (Howard Hinnant's algorithm).
    let z = secs.div_euclid(86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

fn header(name: &str, section: u8, about: &str) -> String {
    format!(
        ".TH {} {section} \"{}\" \"cranix {VERSION}\" \"cranix manual\"\n.SH NAME\n{} \\- {}\n",
        esc(&name.to_uppercase()),
        date(),
        esc(name),
        esc(about)
    )
}

/// The page of the command at `path` (its words, space separated).
fn command_page(path: &str, cmd: &Cmd, flake: bool) -> String {
    let mut s = header(&page_name(path), 1, about(path));
    s.push_str(".SH SYNOPSIS\n");
    s.push_str(&format!(
        "\\fBcranix\\fR [\\fIglobal options\\fR] \\fB{}\\fR",
        esc(path)
    ));
    if !cmd.subs.is_empty() {
        s.push_str(if cmd.args.is_some() {
            " [\\fIsubcommand\\fR]"
        } else {
            " \\fIsubcommand\\fR"
        });
    }
    if !cmd.opts.is_empty() || flake {
        s.push_str(" [\\fIoptions\\fR]");
    }
    if let Some(a) = &cmd.args {
        s.push_str(&format!(" [\\fI{}\\fR...]", esc(&arg_name(a))));
    }
    s.push_str(&format!(
        "\n.SH DESCRIPTION\n{}.\n",
        esc(&capitalise(about(path)))
    ));
    if !cmd.subs.is_empty() {
        s.push_str(".SH SUBCOMMANDS\n");
        for sub in cmd.subs {
            let p = format!("{path} {}", sub.name);
            s.push_str(&format!(
                ".TP\n\\fB{}\\fR\n{} See \\fB{}\\fR(1).\n",
                esc(sub.name),
                esc(&capitalise(about(&p))) + ".",
                esc(&page_name(&p))
            ));
        }
    }
    if !cmd.opts.is_empty() {
        s.push_str(".SH OPTIONS\n");
        opt_items(&mut s, cmd.opts);
    }
    if flake {
        s.push_str(".SH FLAKE OPTIONS\n");
        opt_items(&mut s, FLAKE_OPTS);
    }
    s.push_str(".SH GLOBAL OPTIONS\n");
    opt_items(&mut s, GLOBAL_OPTS);
    s.push_str(".SH SEE ALSO\n\\fBcranix\\fR(1), \\fBcranix\\-conf\\fR(5)\n");
    s
}

fn capitalise(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().chain(c).collect(),
        None => String::new(),
    }
}

fn main_page() -> String {
    let mut s = header("cranix", 1, "build and evaluate Nix packages");
    s.push_str(
        ".SH SYNOPSIS\n\\fBcranix\\fR [\\fIglobal options\\fR] \\fIcommand\\fR [\\fIargs\\fR]\n",
    );
    s.push_str(".SH DESCRIPTION\n\\fBcranix\\fR evaluates Nix expressions and flakes, builds derivations, and manages stores and binary caches. Installables are flake references with an optional attribute path, such as \\fB.#hello\\fR or \\fBnixpkgs#hello\\fR.\n");
    s.push_str(".SH COMMANDS\n");
    for c in COMMANDS {
        s.push_str(&format!(
            ".TP\n\\fB{}\\fR(1)\n{}.\n",
            esc(&page_name(c.name)),
            esc(&capitalise(about(c.name)))
        ));
    }
    s.push_str(".SH GLOBAL OPTIONS\n");
    opt_items(&mut s, GLOBAL_OPTS);
    s.push_str(".PP\nEvery setting \\fINAME\\fR also has the flags \\fB\\-\\-\\fR\\fINAME\\fR \\fIVALUE\\fR, \\fB\\-\\-extra\\-\\fR\\fINAME\\fR \\fIVALUE\\fR for lists, and \\fB\\-\\-\\fR\\fINAME\\fR and \\fB\\-\\-no\\-\\fR\\fINAME\\fR for Booleans; see \\fBcranix\\-conf\\fR(5).\n");
    s.push_str(".SH FLAKE OPTIONS\nThe commands that take flakes accept:\n");
    opt_items(&mut s, FLAKE_OPTS);
    s.push_str(".SH ENVIRONMENT\n.TP\n\\fBNIX_PATH\\fR\nThe search path.\n.TP\n\\fBNIX_CONFIG\\fR, \\fBCRANIX_CONFIG\\fR\nSettings in the format of \\fBcranix\\-conf\\fR(5).\n.TP\n\\fBNIX_GET_COMPLETIONS\\fR\nAnswer a completion request for the word at this index; see \\fBcranix\\-completion\\fR(1).\n");
    s.push_str(".SH SEE ALSO\n\\fBcranix\\-conf\\fR(5)\n");
    s
}

fn conf_page() -> String {
    let mut s = header("cranix-conf", 5, "cranix and Nix settings");
    s.push_str(".SH DESCRIPTION\nSettings are read, later ones winning, from \\fI$NIX_CONF_DIR/nix.conf\\fR (\\fI/etc/nix\\fR), \\fI~/.config/nix/nix.conf\\fR, \\fI~/.config/cranix/cranix.conf\\fR, \\fB$CRANIX_CONFIG\\fR, \\fB$NIX_CONFIG\\fR and then the command line (\\fB\\-\\-option\\fR \\fINAME VALUE\\fR or \\fB\\-\\-\\fR\\fINAME\\fR). Each line has the form \\fINAME\\fR = \\fIVALUE\\fR; \\fBextra\\-\\fR\\fINAME\\fR appends to a list. Settings that cranix does not use are accepted so that the system's \\fInix.conf\\fR loads.\n");
    s.push_str(".SH SETTINGS\n");
    let defaults = Settings::default();
    for n in Settings::all_names() {
        let values = match (n, Settings::kind(n)) {
            ("sandbox", _) => "true, false or relaxed".to_string(),
            (_, Some(Kind::Bool)) => "true or false".into(),
            (_, Some(Kind::List)) => "a list separated by white space".into(),
            _ => "a string".into(),
        };
        s.push_str(&format!(
            ".TP\n\\fB{}\\fR\nValues: {}.\n",
            esc(n),
            esc(&values)
        ));
        match defaults.get(n).filter(|_| !HOST_DEFAULTS.contains(&n)) {
            Some(d) if d.is_empty() => s.push_str(".br\nDefault: empty.\n"),
            Some(d) => s.push_str(&format!(".br\nDefault: \\fB{}\\fR.\n", esc(&d))),
            None if HOST_DEFAULTS.contains(&n) => {
                s.push_str(".br\nDefault: depends on the machine.\n")
            }
            None => s.push_str(".br\nAccepted and not used by cranix.\n"),
        }
    }
    s.push_str(".SH SEE ALSO\n\\fBcranix\\fR(1)\n");
    s
}

/// Settings whose default comes from the machine; the pages leave them
/// out so that they are the same everywhere.
const HOST_DEFAULTS: &[&str] = &[
    "system",
    "system-features",
    "sandbox",
    "sandbox-paths",
    "allowed-impure-host-deps",
    "netrc-file",
    "builders",
    "cores",
    "max-jobs",
    "extra-platforms",
    "build-dir",
    "sandbox-build-dir",
    "build-users-group",
    "trusted-users",
    "allowed-users",
];

/// Every page, as (relative path, contents), in a fixed order.
pub fn pages() -> Vec<(String, String)> {
    fn walk(path: &str, c: &Cmd, flake: bool, out: &mut Vec<(String, String)>) {
        let flake = flake || c.flake;
        out.push((
            format!("man1/{}.1", page_name(path)),
            command_page(path, c, flake),
        ));
        for s in c.subs {
            walk(&format!("{path} {}", s.name), s, flake, out);
        }
    }
    let mut out = vec![("man1/cranix.1".to_string(), main_page())];
    for c in COMMANDS {
        walk(c.name, c, false, &mut out);
    }
    out.push(("man5/cranix-conf.5".to_string(), conf_page()));
    out.push(("man1/cranix-installer.1".to_string(), installer_page()));
    out
}

/// The page of `cranix-installer`, a binary of its own beside cranix.
fn installer_page() -> String {
    let mut s = header(
        "cranix-installer",
        1,
        "install, upgrade to or uninstall cranix as the system's Nix",
    );
    s.push_str(
        r#".SH SYNOPSIS
.B cranix-installer
.RB install | upgrade | uninstall
.RI [ options ]
.SH DESCRIPTION
.B install
sets up cranix as the system's Nix on a machine without Nix: the build
group nixbld and its users, /nix (on macOS an APFS volume named Nix Store),
/etc/nix/nix.conf, the nix-daemon service under systemd or launchd and a
shell hook that puts the default profile on PATH.
.PP
.B upgrade
switches a multi-user Nix or Lix install to cranix in place. The store, its
database, the profiles, GC roots, build users and nix.conf stay; the default
profile gets a generation with cranix and the daemon is restarted from it.
.PP
.B uninstall
reverts every change recorded in the receipt,
.IR /nix/var/cranix/receipt.json ,
in reverse order. After an upgrade, that puts the previous Nix back.
.PP
Every step of an install is recorded with what reverting it needs; a step
that fails reverts the ones before it.
.SH OPTIONS
.TP
.B \-\-dry\-run
Print the plan and change nothing.
.TP
.B \-\-yes
Do not ask before changing the system.
.TP
.BI \-\-root " DIR"
Act on a fake root: every path is below DIR, and the commands that change
the host are written to DIR/cranix\-installer\-commands.log instead of run.
.TP
.BI \-\-platform " linux|macos"
The platform of the target; other than the host's only with \-\-root.
.TP
.BI \-\-package " PATH"
The cranix package to install, a store path; by default the package the
installer belongs to.
.TP
.BI \-\-closure " DIR"
Copy the paths in DIR/store into /nix/store and register them from Nix's
registration file DIR/registration or DIR/.reginfo.
.TP
.BI \-\-cranix " PATH"
The cranix binary that registers the closure.
.TP
.BI \-\-build\-users " N"
How many build users to create (default 32).
.TP
.BI \-\-systemd\-unit\-dir " DIR"
Where the daemon's units are linked (default /etc/systemd/system); units in
/run are enabled until the next boot.
.TP
.BI \-\-apfs\-container " DISK"
The APFS container of the store volume (default: the container of /).
.SH FILES
.TP
.I /nix/var/cranix/receipt.json
The changes made, as JSON.
.SH SEE ALSO
.BR cranix (1),
.BR cranix\-conf (5)
"#,
    );
    s
}

/// `cranix man [--out DIR]`.
pub fn cmd_man(args: &[String]) -> Result<(), String> {
    let out = match args {
        [] => "man".to_string(),
        [f, d] if f == "--out" || f == "-o" => d.clone(),
        _ => return Err("usage: cranix man [--out DIR]".into()),
    };
    for (rel, text) in pages() {
        let p = Path::new(&out).join(&rel);
        if let Some(d) = p.parent() {
            std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
        }
        std::fs::write(&p, text).map_err(|e| format!("{}: {e}", p.display()))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_defaults_are_settings() {
        let names: Vec<_> = Settings::all_names().collect();
        for n in HOST_DEFAULTS {
            assert!(names.contains(n), "{n} is not a setting");
        }
    }

    #[test]
    fn conf_page_has_no_host_values() {
        let page = conf_page();
        for v in ["apple-virt", "/System/Library", "nixbld"] {
            assert!(!page.contains(v), "cranix-conf(5) shows {v}");
        }
    }

    #[test]
    fn every_command_has_a_description() {
        fn walk(path: &str, c: &Cmd) {
            assert!(!about(path).is_empty(), "no description for '{path}'");
            for s in c.subs {
                walk(&format!("{path} {}", s.name), s);
            }
        }
        for c in COMMANDS {
            walk(c.name, c);
        }
    }

    #[test]
    fn dates() {
        assert_eq!(date_of(Some("0")), "1970-01-01");
        assert_eq!(date_of(Some("951782400")), "2000-02-29");
        assert_eq!(date_of(None), "2026-11-28");
    }

    #[test]
    fn deterministic() {
        assert_eq!(pages(), pages());
    }

    /// The commands of `run()` and every option the parsers match on are
    /// in the pages.
    #[test]
    fn parser_matches_pages() {
        let all: String = pages().into_iter().map(|(_, t)| t).collect();
        let main = include_str!("main.rs");
        let dispatch = &main[main.find("match cmd.as_str() {").unwrap()..];
        let dispatch = &dispatch[..dispatch.find("c => Err").unwrap()];
        for line in dispatch.lines() {
            let line = line.trim_start();
            if !line.starts_with('"') {
                continue;
            }
            for cmd in line.split("=>").next().unwrap().split('|') {
                let cmd = cmd.trim().trim_matches('"');
                let cmd = cmd.split('"').next().unwrap();
                // `env` is an alias that the nix-env page names.
                if cmd.starts_with('-') || cmd == "env" {
                    continue;
                }
                assert!(
                    all.contains(&format!("\\fB{}\\fR", esc(&page_name(cmd)))),
                    "command '{cmd}' has no page"
                );
            }
        }
        let sources = [
            main,
            include_str!("flake_cmd.rs"),
            include_str!("copy_cmd.rs"),
            include_str!("sbom_cmd.rs"),
            include_str!("provenance_cmd.rs"),
            include_str!("source_archive_cmd.rs"),
            include_str!("vuln_cmd.rs"),
            include_str!("cache_serve.rs"),
            include_str!("remote.rs"),
            include_str!("nix_env_cmd.rs"),
            include_str!("profile_cmd.rs"),
        ];
        // Literals that are not options of cranix: the end of options, the
        // ssh entry point, and flags passed to other programs.
        let not_options = [
            "--",
            "--serve",
            "-C",
            "-q",
            "--intent-to-add",
            "--force",
            "--rcfile",
        ];
        let mut missing = Vec::new();
        for src in sources {
            for (i, _) in src.match_indices("\"-") {
                let lit = &src[i + 1..];
                let Some(end) = lit.find('"') else { continue };
                let lit = &lit[..end];
                let ok = lit.len() > 1
                    && lit
                        .chars()
                        .skip(1)
                        .all(|c| c.is_ascii_alphanumeric() || c == '-');
                if !ok || not_options.contains(&lit) {
                    continue;
                }
                if !all.contains(&format!("\\fB{}\\fR", esc(lit))) && !missing.contains(&lit) {
                    missing.push(lit);
                }
            }
        }
        assert!(
            missing.is_empty(),
            "parsed but not in the pages: {missing:?}"
        );
    }
}
