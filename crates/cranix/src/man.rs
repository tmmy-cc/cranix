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
    (
        "flake prefetch",
        "download the tree of a flake reference into the store",
    ),
    (
        "flake prefetch-inputs",
        "fetch the inputs of a flake into the store",
    ),
    ("flake clone", "clone the repository of a flake"),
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
    ("derivation", "work with store derivations"),
    (
        "derivation show",
        "print derivations as JSON, with the ones they need",
    ),
    (
        "derivation add",
        "add a derivation read as JSON from standard input",
    ),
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
    (
        "nar pack",
        "write the NAR serialisation of a path to standard output",
    ),
    ("nar ls", "list the files in a NAR archive"),
    ("nar cat", "print a file of a NAR archive"),
    ("log", "print the build logs of packages or paths"),
    ("why-depends", "show how one package comes to need another"),
    (
        "search",
        "find packages by their attribute path, name or description",
    ),
    ("edit", "open the file that defines a package in an editor"),
    ("bundle", "make an app run outside of the store"),
    (
        "upgrade-nix",
        "install the latest release of Nix into its profile",
    ),
    ("help", "show the manual page of a command"),
    ("help-stores", "describe the kinds of stores"),
    (
        "store repair",
        "fetch or build store paths again that were changed",
    ),
    (
        "store copy-log",
        "copy build logs from one store to another",
    ),
    ("config check", "look for problems of the installation"),
    (
        "registry pin",
        "keep a registry entry at the current revision of a flake",
    ),
    ("nar restore", "unpack a NAR archive from standard input"),
    ("store", "work with the store"),
    ("store add", "add a file or directory to the store"),
    ("store cat", "print a file of the store"),
    (
        "store make-content-addressed",
        "rewrite the closure of store paths to content-addressed form",
    ),
    (
        "store verify",
        "check that store paths are there and have not been modified",
    ),
    (
        "store optimise",
        "replace identical files of the store by hard links",
    ),
    (
        "store copy-sigs",
        "add the signatures that binary caches have for store paths",
    ),
    (
        "store diff-closures",
        "show what packages and versions differ between two closures",
    ),
    (
        "store prefetch-file",
        "download a file into the store and print its hash",
    ),
    (
        "store dump-path",
        "print the NAR serialisation of a store path",
    ),
    (
        "store path-from-hash-part",
        "print the valid store path with a hash part",
    ),
    (
        "store info",
        "print the URL, version and trust of the store",
    ),
    (
        "store path-info",
        "print information about store paths, in the local store, a daemon or a binary cache",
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
    (
        "store delete",
        "delete paths from the store, or the dead ones among a closure",
    ),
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
    ("sbom check", "name the fields that an SBOM lacks"),
    (
        "provenance",
        "write SLSA provenance of the outputs, optionally signed",
    ),
    ("provenance verify", "check signed provenance"),
    (
        "compiled-sources",
        "write the source files that builds compiled, optionally signed",
    ),
    (
        "compiled-sources verify",
        "check signed lists of compiled source files",
    ),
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
    ("cra", "support the duties of the EU Cyber Resilience Act"),
    (
        "cra release",
        "keep the evidence of a release for the technical documentation",
    ),
    ("cra watch", "scan the kept releases and tell what is new"),
    (
        "cra report",
        "draft the notifications about an exploited vulnerability",
    ),
    ("cra diff", "tell what changed between two kept releases"),
    (
        "cra record",
        "sign what was known and decided about a vulnerability, and when",
    ),
    (
        "cra advisory",
        "write a CSAF 2.0 security advisory for users",
    ),
    ("cra find", "name the kept releases that have a file"),
    (
        "cra verify",
        "check the signature and files of kept releases",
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
    ("registry", "manage the flake registry"),
    ("registry list", "list the entries of the flake registries"),
    (
        "registry add",
        "add or replace a flake in the user flake registry",
    ),
    (
        "registry remove",
        "remove a flake from the user flake registry",
    ),
    (
        "registry resolve",
        "resolve flake references using the registry",
    ),
    ("fmt", "reformat your code in the standard style"),
    ("formatter", "build or run the formatter"),
    ("formatter build", "build the current flake's formatter"),
    ("formatter run", "reformat your code in the standard style"),
    ("completion", "print a shell completion script"),
    ("man", "write the manual pages"),
];

/// Paragraphs that follow the one line of [`ABOUT`] in the DESCRIPTION of
/// the main commands.
const DETAILS: &[(&str, &[&str])] = &[
    (
        "eval",
        &[
            "The argument is a Nix file or a flake installable; --expr takes an expression instead, and -A selects an attribute of the value. Functions are called with the arguments of --arg and --argstr.",
            "The value is forced deeply, unless --lazy is given, and printed in Nix syntax, as JSON with --json, or as a plain string with --raw.",
        ],
    ),
    (
        "instantiate",
        &[
            "The argument is a Nix file, by default default.nix in the current directory; --expr takes an expression instead, and -A selects an attribute. Every derivation found in the value is written to the store, and its path printed.",
        ],
    ),
    (
        "build",
        &[
            "The arguments are flake installables, store paths and derivation paths (DRV^OUT), attributes of the value of --file or --expr, or one Nix file, of which -A selects an attribute. Outputs that the substituters have are fetched, the others built, locally or on the builders.",
            "The store path of each output is printed. Unless --no-link is given, the outputs of the first derivation get the symlink result, those of the next ones result-1, result-2 and so on (from result-2 with a Nix file), with -OUT appended for outputs other than out; the symlinks are garbage collector roots.",
        ],
    ),
    (
        "run",
        &[
            "An app runs its program; a package runs bin/NAME, where NAME is meta.mainProgram, pname or the name without its version. The arguments after -- are passed to the program.",
        ],
    ),
    (
        "shell",
        &[
            "Each installable is built and its bin directory put in front of PATH. Then the command of --command runs, or else $SHELL.",
        ],
    ),
    (
        "develop",
        &[
            "The derivation is not built: its inputs are, and an interactive bash starts with the environment of the derivation, stdenv/setup sourced and its shellHook run. The command of --command runs in that environment in place of the interactive shell.",
        ],
    ),
    (
        "print-dev-env",
        &[
            "With --json, the variables and the functions of the environment are printed as JSON: bashFunctions maps the name of each function to its body, variables maps the name of each variable to its type (exported, var, array or associative) and its value, and structuredAttrs has the files of a derivation with structured attributes. They are those that a build starts with, and come from a build that writes them down, so the builder has to be bash; the shellHook is not run.",
            "With --profile, the shell code is also added to the store and becomes a new generation of the profile, which nix-direnv keeps as a garbage collector root.",
        ],
    ),
    (
        "repl",
        &[
            "The argument, a file or a directory with default.nix, is loaded into the scope, and anything else as a flake. Lines are read and evaluated, and their values printed; :? lists the commands of the repl.",
        ],
    ),
    (
        "flake",
        &[
            "The flake options apply to every subcommand. Flake references take the forms of Nix, such as path:, git+https:, github: and the names of the flake registries.",
        ],
    ),
    (
        "copy",
        &[
            "--profile makes a new generation of a profile point at the first path, and --out-link links it, before the copy can be collected.",
            "With --to, the closures of the paths are uploaded to a binary cache, or written as NAR files with --to-nars; --type and the --exclude options choose the paths. With --from, the paths and their closures are fetched from a binary cache into the store, checked against the trusted public keys unless --no-check-sigs is given.",
        ],
    ),
    (
        "daemon",
        &[
            "The daemon speaks the worker protocol of nix-daemon on its socket, or with --stdio on standard input and output, so that Nix clients build and query through it. Clients are trusted as trusted-users says, unless --force-trusted or --force-untrusted is given.",
        ],
    ),
    (
        "sbom",
        &[
            "The argument is a Nix file or a flake installable, as for build. The SBOM lists the runtime closure of the outputs, in CycloneDX 1.6, SPDX 2.3 or SPDX 3.0.1 format, on standard output or in the file of --output. With --format spdx3, --sources names records of cranix compiled-sources, or a directory with them, and the document lists the source files that the compilers read.",
            "With --profile bsi, the document has the data fields that version 2.1.0 of the guideline BSI TR-03183-2 requires, as far as they are known: the executable files and archives of each package with their SHA-512, the creators, licence expressions, a timestamp, and whether the dependencies are complete. The CVEs that patches fix are left out; --write-vex writes them as OpenVEX.",
        ],
    ),
    (
        "sbom check",
        &[
            "The argument is a CycloneDX or SPDX 3 document of any tool. Each line names a component, or the document, and the required fields of BSI TR-03183-2 that it lacks. The exit status is 2 when there are any. Whether the values are right, and whether components are missing, is not checked.",
        ],
    ),
    (
        "cra release",
        &[
            "The SBOM, the provenance, the lists of compiled source files, the assessments of --vex and the scan go to a directory named after the product and its version in the directory of --output, with a statement that names each file and its hash. Nothing is kept, and the exit status is 2, while a finding that nobody assessed reaches --fail-on, which is any finding by default.",
            "Each --artifact is a file that is shipped, or a package that makes some, such as an image. The statement gives their sizes and digests. A package is refused unless its build needs the released one; of a file, no more than the digests is known. --part adds the runtime closure of a package that is shipped as well and that the other does not refer to, such as a boot loader, to the SBOM and the scan.",
            "The files are evidence. They are no statement of conformity.",
        ],
    ),
    (
        "cra diff",
        &[
            "The arguments are the directories of two kept releases, the older one first. Both are scanned with the same database, each with its own evidence and assessments. The report names the components that were added, removed or changed, and the vulnerabilities that are fixed, new, or no longer open for another reason, such as an assessment. With --fail-on, the exit status is 2 when a new vulnerability reaches it.",
        ],
    ),
    (
        "cra record",
        &[
            "The arguments are a vulnerability, the directory of the releases and an event: aware of its exploitation, decided whether a notification is due, submitted a notification, or fix-available. The record goes to the directory records in that of the releases, signed with the keys of secret-key-files. It has the time, the digests of the affected releases and of the files that were submitted, and the digest of the record before it. cra report takes its times from the records, and cra verify checks them when it is given the directory of the releases. A later record corrects an earlier one.",
        ],
    ),
    (
        "cra advisory",
        &[
            "The arguments are vulnerabilities and the directory of the releases. The advisory is a CSAF 2.0 document with the kept releases as products, and tells from their scans and assessments which are affected, fixed, not affected or under investigation. It is a draft, in which the texts for a person to write are marked, until --final is given, which refuses a document that still has such marks. --revise takes the texts, the identifier and the history from an earlier document.",
        ],
    ),
    (
        "cra find",
        &[
            "The first argument is a file, the second the directory of the releases. The releases that have a file with the same size and digests are named.",
        ],
    ),
    (
        "cra watch",
        &[
            "Each release in the directory is scanned with its own evidence and assessments. A finding is news when a component has it for the first time, when it becomes known to be exploited, and when it becomes more severe or is open again after an assessment; watch.json in the directory notes what was seen. The exit status is 2 when news reaches --fail-on or is known to be exploited. After the end of support only exploited vulnerabilities are news, unless --all is given.",
        ],
    ),
    (
        "cra report",
        &[
            "The first argument is a vulnerability, the second the directory of the releases. The drafts follow Article 14 of Regulation (EU) 2024/2847: early warning within 24 hours and notification within 72 hours of becoming aware that the vulnerability is exploited, final report within 14 days of a fix. A person has to complete, check and submit them.",
        ],
    ),
    (
        "vuln-scan",
        &[
            "The SBOM is checked against the database that vuln-db update downloads. The exit status is 2 when a finding reaches the --fail-on severity, or is known to be exploited with --fail-on exploited, and 3 when the database is older than --max-db-age.",
            "With --sources, findings in code that no compiler read are dismissed. A finding stays when a compiler or another program read one of the affected files, or when the evidence does not know one of them.",
        ],
    ),
    (
        "nix-env",
        &[
            "The operation is one of the options --install, --uninstall, --upgrade, --query, --set, --set-flag, --rollback, --list-generations, --delete-generations and --switch-generation; the other options modify it.",
        ],
    ),
    (
        "eval",
        &[
            "--pretty prints JSON on several indented lines, as JSON going to a terminal does since Nix 2.29; --no-pretty keeps it on one line.",
        ],
    ),
    (
        "store delete",
        &[
            "A path goes only when it is dead: not reachable from a GC root and with no referrers left among the paths kept. With --recursive the closures of the paths are the paths given; --skip-alive deletes the dead ones among them and leaves the others, and --also-referrers adds the dead paths that refer to them. A path that is not in the store is deleted like one that is.",
        ],
    ),
    (
        "registry",
        &[
            "The registries are, from lowest to highest precedence, the global registry that the flake-registry setting names, the system registry /etc/nix/registry.json, the user registry $XDG_CONFIG_HOME/nix/registry.json and the overrides of --override-flake. The system and user registries resolve flake references on the command line; flake inputs use the global registry.",
        ],
    ),
    (
        "registry resolve",
        &[
            "Each argument is looked up in all registries and printed as the direct flake reference it resolves to; nothing is fetched. --registry names another registry file.",
        ],
    ),
    (
        "formatter run",
        &[
            "The formatter is the formatter.<system> output of the flake in the current directory or the nearest parent with a flake.nix; its program gets the arguments after the options, so the flags of the formatter go after --.",
        ],
    ),
    (
        "formatter build",
        &[
            "The output link points at the formatter's program file, as Nix's does, and its path is printed.",
        ],
    ),
    (
        "profile",
        &[
            "The profile is the target of ~/.nix-profile, or of $XDG_STATE_HOME/nix/profile with use-xdg-base-directories, unless --profile names another. Each change adds a generation of the profile.",
        ],
    ),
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
        out.push_str(&format!("{}.\n", esc(&capitalise(o.help))));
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
    for p in DETAILS
        .iter()
        .filter(|(c, _)| *c == path)
        .flat_map(|(_, ps)| ps.iter())
    {
        s.push_str(&format!(".PP\n{}\n", esc(p)));
    }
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
    s.push_str(".SH DESCRIPTION\n\\fBcranix\\fR evaluates Nix expressions and flakes, builds derivations, and manages stores and binary caches. Installables are flake references with an optional attribute path, such as \\fB.#hello\\fR or \\fBnixpkgs#hello\\fR. The packages install \\fBcx\\fR as a short name for \\fBcranix\\fR.\n");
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
            ("eval-profiler", _) => "disabled or flamegraph".to_string(),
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
    "ssl-cert-file",
    "build-dir",
    "sandbox-build-dir",
    "build-users-group",
    "start-id",
    "id-count",
    "trusted-users",
    "allowed-users",
    "use-case-hack",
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
An older cranix that cranix-installer set up is moved to this version in the
same way.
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

/// The page of the command `words`, also by the name Nix gives its pages
/// (`nix3-store-gc`).
fn page_of(words: &[String]) -> Option<String> {
    let mut path = words.join("-");
    for prefix in ["nix3-", "cranix-"] {
        path = path.strip_prefix(prefix).unwrap_or(&path).to_string();
    }
    let name = match path.as_str() {
        "" | "nix" | "cranix" => "cranix".to_string(),
        "conf" | "nix.conf" => "cranix-conf".to_string(),
        p => format!("cranix-{p}"),
    };
    let named = |rel: &str| {
        let file = rel.rsplit('/').next().unwrap_or(rel);
        file.rsplit_once('.').is_some_and(|(n, _)| n == name)
    };
    pages().into_iter().find(|(r, _)| named(r)).map(|(_, t)| t)
}

/// `cranix help [COMMAND...]`: shows the manual page of a command.
pub fn cmd_help(args: &[String]) -> Result<(), String> {
    let page =
        page_of(args).ok_or_else(|| format!("'{}' is not a recognised command", args.join(" ")))?;
    let dir = crate::private_temp_dir("cranix-help")?;
    let file = dir.join("page.1");
    let shown = std::fs::write(&file, page)
        .and_then(|()| std::process::Command::new("man").arg(&file).status());
    let _ = std::fs::remove_dir_all(&dir);
    match shown {
        Ok(s) if s.success() => Ok(()),
        Ok(s) => Err(format!("program 'man' failed: {s}")),
        Err(e) => Err(format!("showing the manual page with 'man': {e}")),
    }
}

/// `cranix help-stores`: the kinds of stores.
pub fn cmd_help_stores() {
    print!("{}", include_str!("stores.txt"));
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

    /// The details belong to commands that have a description.
    #[test]
    fn details_name_commands() {
        for (path, _) in DETAILS {
            assert!(!about(path).is_empty(), "details for unknown '{path}'");
        }
    }

    /// Each option has a description of one line, which the page ends
    /// with a full stop.
    #[test]
    fn every_option_has_a_description() {
        fn check(path: &str, opts: &[Opt]) {
            for o in opts {
                let h = o.help;
                assert!(
                    !h.is_empty() && !h.ends_with('.') && !h.contains('\n'),
                    "bad description for {:?} of '{path}': {h:?}",
                    o.names
                );
            }
        }
        fn walk(path: &str, c: &Cmd) {
            check(path, c.opts);
            for s in c.subs {
                walk(&format!("{path} {}", s.name), s);
            }
        }
        check("global", GLOBAL_OPTS);
        check("flake", FLAKE_OPTS);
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
                // Hidden commands, such as `__dump-language`, have none.
                if cmd.starts_with('-') || cmd.starts_with("__") || cmd == "env" {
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
            // `git clone --branch` and `cp -R`, of `flake clone`.
            "--branch",
            // Set by the `nix-build` wrapper: its paths are files.
            "--legacy-file",
            // Set by the `nix` wrapper: the arguments of `build` are no files.
            "--installables",
            "--realise",
            "-Q",
            "--no-build-output",
            // Other names that Nix has.
            "--ignore-environment",
            "--keep",
            "--unset",
            "-R",
            "--rcfile",
            // Of `nix-shell`.
            "--run",
            // Set for `nix-instantiate --eval`, with its own options.
            "--instantiate",
            "--xml",
            "--no-location",
            "--strict",
            "--indirect",
            "--read-write-mode",
            "--readonly-mode",
            "--debug",
            "--fallback",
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
