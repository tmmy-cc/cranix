//! Shell completion.
//!
//! `cranix completion bash|zsh|fish` prints a script for the shell. The
//! scripts are thin: they run `cranix` again with the words of the command
//! line and `NIX_GET_COMPLETIONS` set to the index of the word being
//! completed, as `nix` does. cranix then prints one line naming the kind
//! of completion and one line per candidate:
//!
//! - `normal`: the candidates are complete words.
//! - `attrs`: the candidates are attribute paths that may go on, so the
//!   shell adds no space after them.
//! - `filenames`: the shell completes file names itself, besides any
//!   candidates.
//!
//! The commands, their subcommands, options and argument kinds come from
//! the table [`COMMANDS`]. A command line that cranix cannot make sense of
//! completes to nothing, and every error is swallowed.

use std::path::{Path, PathBuf};

use cranix_eval::Value;
use cranix_eval::flake::{self, LockFlags, flakeref};
use cranix_eval::value::Sym;
use cranix_store::settings::{Kind as SettingKind, Settings};

/// What an argument of a command or option is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Arg {
    /// Anything; nothing is offered.
    Any,
    /// A file or directory.
    File,
    /// A path in the store.
    StorePath,
    /// A file, or a flake installable (`REF#ATTR`).
    Installable,
    /// One of a fixed set of words.
    OneOf(&'static [&'static str]),
    /// A setting name.
    Setting,
    /// The value of the setting named by the previous word.
    SettingValue,
}

#[derive(Clone, Copy)]
pub struct Opt {
    pub names: &'static [&'static str],
    pub args: &'static [Arg],
    /// One line on what the option does, for the manual pages.
    pub help: &'static str,
}

pub struct Cmd {
    pub name: &'static str,
    pub subs: &'static [Cmd],
    pub opts: &'static [Opt],
    /// The kind of every positional argument.
    pub args: Option<Arg>,
    /// Takes the flake options.
    pub flake: bool,
}

macro_rules! o {
    ($n:expr_2021, $a:expr_2021, $h:expr_2021 $(,)?) => {
        Opt {
            names: $n,
            args: $a,
            help: $h,
        }
    };
}

macro_rules! c {
    ($n:expr_2021, $o:expr_2021, $a:expr_2021 $(,)?) => {
        Cmd {
            name: $n,
            subs: &[],
            opts: $o,
            args: $a,
            flake: false,
        }
    };
}

macro_rules! fc {
    ($n:expr_2021, $o:expr_2021, $a:expr_2021 $(,)?) => {
        Cmd {
            name: $n,
            subs: &[],
            opts: $o,
            args: $a,
            flake: true,
        }
    };
}

macro_rules! group {
    ($n:expr_2021, $s:expr_2021 $(,)?) => {
        Cmd {
            name: $n,
            subs: $s,
            opts: &[],
            args: None,
            flake: false,
        }
    };
}

use Arg::*;

const LOG_FORMATS: &[&str] = &[
    "tree",
    "raw",
    "raw-with-logs",
    "bar",
    "bar-with-logs",
    "internal-json",
];
const SYSTEMS: &[&str] = &[
    "x86_64-linux",
    "aarch64-linux",
    "x86_64-darwin",
    "aarch64-darwin",
];

pub const GLOBAL_OPTS: &[Opt] = &[
    o!(
        &["--store"],
        &[File],
        "use the store rooted at PATH, a daemon (daemon, unix://, ssh-ng://, ssh://), or for store path-info and store info a binary cache URL"
    ),
    o!(
        &["--eval-store"],
        &[File],
        "evaluate in the local store at PATH and build in the one of --store"
    ),
    o!(
        &["--builders"],
        &[Any],
        "remote builders in Nix's machines format, or @FILE"
    ),
    o!(
        &["-I", "--include"],
        &[File],
        "add [PREFIX=]PATH to the search path"
    ),
    o!(
        &["--arg"],
        &[Any, Any],
        "pass the expression VALUE as argument NAME to auto-called functions"
    ),
    o!(
        &["--argstr"],
        &[Any, Any],
        "pass the string VALUE as argument NAME to auto-called functions"
    ),
    o!(
        &["--arg-from-file"],
        &[Any, File],
        "pass the text of the file as argument NAME to auto-called functions"
    ),
    o!(
        &["--arg-from-stdin"],
        &[Any],
        "pass the text of standard input as argument NAME to auto-called functions"
    ),
    o!(
        &["--system"],
        &[OneOf(SYSTEMS)],
        "the value of builtins.currentSystem"
    ),
    o!(
        &["--offline"],
        &[],
        "use no substituters, and fetched flakes however old they are"
    ),
    o!(&["--pure"], &[], "restrict impure builtins"),
    o!(
        &["--show-trace"],
        &[],
        "show the full trace of evaluation errors"
    ),
    o!(
        &["--debugger"],
        &[],
        "stop where the evaluation fails, in a REPL"
    ),
    o!(
        &["--log-format"],
        &[OneOf(LOG_FORMATS)],
        "how builds report progress: a live tree, raw lines, the bar of Nix, or Nix's internal-json activity messages"
    ),
    o!(
        &["--option"],
        &[Setting, SettingValue],
        "set a setting; see cranix-conf(5)"
    ),
    o!(&["--relaxed-sandbox"], &[], "set sandbox to relaxed"),
    o!(&["--quiet"], &[], "leave out what is no warning or error"),
    o!(
        &["-v", "--verbose"],
        &[],
        "accepted for Nix; cranix has one log level"
    ),
    o!(
        &["--pretty"],
        &[],
        "print multi-line, indented JSON, as on a terminal by default"
    ),
    o!(
        &["--no-pretty"],
        &[],
        "print JSON on a single line, even on a terminal"
    ),
    o!(&["-h", "--help"], &[], "print the usage"),
    o!(&["--version"], &[], "print the version"),
];

pub const FLAKE_OPTS: &[Opt] = &[
    o!(
        &["--impure"],
        &[],
        "allow access to mutable paths and repositories"
    ),
    o!(
        &["--no-write-lock-file"],
        &[],
        "do not write the lock file of the flake"
    ),
    o!(
        &["--no-update-lock-file"],
        &[],
        "fail if the lock file of the flake would change"
    ),
    o!(
        &["--recreate-lock-file"],
        &[],
        "lock every input anew, ignoring the lock file"
    ),
    o!(
        &["--commit-lock-file"],
        &[],
        "commit the changed lock file to the flake's Git repository"
    ),
    o!(&["--no-registries"], &[], "do not use flake registries"),
    o!(
        &["--refresh"],
        &[],
        "fetch flakes again regardless of the tarball TTL"
    ),
    o!(
        &["--reference-lock-file"],
        &[File],
        "read the lock file from PATH"
    ),
    o!(
        &["--output-lock-file"],
        &[File],
        "write the lock file to PATH"
    ),
    o!(
        &["--update-input"],
        &[Any],
        "update the input at the path VALUE of the lock file"
    ),
    o!(
        &["--override-input"],
        &[Any, Installable],
        "use the flake INSTALLABLE for the input at the path VALUE, such as nixpkgs or a/b"
    ),
    o!(
        &["--override-flake"],
        &[Any, Installable],
        "resolve the flake reference VALUE to INSTALLABLE for this command"
    ),
    o!(
        &["--inputs-from"],
        &[Installable],
        "resolve the names of flakes to the inputs of the flake INSTALLABLE"
    ),
];

/// The profile of an SBOM.
const SBOM_PROFILE: Opt = o!(
    &["--profile"],
    &[OneOf(&["bsi"])],
    "the guideline whose fields an SBOM has to have: BSI TR-03183-2"
);
const CREATOR: Opt = o!(
    &["--creator"],
    &[Any],
    "the email address or URL of who makes the SBOM, default the setting sbom-creator"
);
const MERGE: Opt = o!(
    &["--merge"],
    &[File],
    "merge the components of another SBOM document"
);
const PART: Opt = o!(
    &["--part"],
    &[Installable],
    "add a package that is shipped and that the other does not refer to, such as a boot loader"
);
const EXPR: Opt = o!(
    &["-E", "--expr"],
    &[Any],
    "interpret the argument as a Nix expression"
);
const ATTR: Opt = o!(
    &["-A", "--attr"],
    &[Any],
    "select the attribute at this path of the value"
);
const STDIN: Opt = o!(
    &["--stdin"],
    &[],
    "read more installables from standard input"
);
const SOURCE_FILE: Opt = o!(
    &["-f", "--file"],
    &[File],
    "take the installables as attributes of the value of the file PATH"
);
const SOURCE_EXPR: Opt = o!(
    &["--expr"],
    &[Any],
    "take the installables as attributes of the value of the expression"
);
const IGNORE_ENV: Opt = o!(
    &["-i", "--ignore-env"],
    &[],
    "start with an empty environment"
);
const KEEP_VAR: Opt = o!(
    &["-k", "--keep-env-var"],
    &[Any],
    "keep the environment variable, with --ignore-env"
);
const SET_VAR: Opt = o!(
    &["-s", "--set-env-var"],
    &[Any, Any],
    "set the environment variable to the value"
);
const UNSET_VAR: Opt = o!(
    &["-u", "--unset-env-var"],
    &[Any],
    "remove the environment variable"
);
const PROFILE: Opt = o!(&["--profile"], &[File], "the profile to act on");
const PRIORITY: Opt = o!(
    &["--priority"],
    &[Any],
    "the priority of the packages; lower numbers win when files clash"
);
const EXPR_ONLY: Opt = o!(
    &["--expr"],
    &[Any],
    "take packages from the expression VALUE; the arguments are attribute paths"
);
const LS_OPTS: &[Opt] = &[
    o!(&["-R", "--recursive"], &[], "list the subdirectories too"),
    o!(&["-l", "--long"], &[], "show the permissions and sizes"),
    o!(
        &["-d", "--directory"],
        &[],
        "show a directory itself, not its entries"
    ),
    o!(&["--json"], &[], "print the listing as JSON"),
];
const INSTALLABLE_FILE: Opt = o!(
    &["-f", "--file"],
    &[File],
    "take installables from the expression in a file; the arguments are attribute paths"
);
const INSTALLABLE_EXPR: Opt = o!(
    &["--expr"],
    &[Any],
    "take installables from the expression VALUE; the arguments are attribute paths"
);
const DERIVATION: Opt = o!(
    &["--derivation"],
    &[],
    "act on the derivations of the installables"
);
const RECURSIVE: Opt = o!(
    &["-r", "--recursive"],
    &[],
    "act on the closures of the paths"
);
const ALL: Opt = o!(&["--all"], &[], "act on every path of the store");
const REDIRECT: Opt = o!(
    &["--redirect"],
    &[Any, File],
    "have the paths of an installable stand for the directory PATH"
);
const EX_HOST: Opt = o!(
    &["--exclude-host"],
    &[Any],
    "leave out the fixed-output downloads from hosts matching the glob VALUE"
);
const EX_NAME: Opt = o!(
    &["--exclude-name"],
    &[Any],
    "leave out the derivations whose name matches the glob VALUE, with their dependents"
);
const EX_CLASS: Opt = o!(
    &["--exclude-class"],
    &[OneOf(&["system", "test"])],
    "leave out the derivations of NixOS systems or tests"
);
const REGISTRY: Opt = o!(
    &["--registry"],
    &[File],
    "the registry file to read or write; flake:NAME=URL overrides NAME for this command"
);
const EX_LOCAL: Opt = o!(
    &["--exclude-local"],
    &[],
    "leave out the derivations meant to be built locally"
);

pub const COMMANDS: &[Cmd] = &[
    fc!(
        "eval",
        &[
            EXPR,
            ATTR,
            o!(
                &["-f", "--file"],
                &[Any],
                "evaluate this file; the argument is an attribute path"
            ),
            o!(&["--json"], &[], "print the value as JSON"),
            o!(
                &["--raw"],
                &[],
                "print a string value as it is, without quotes or escapes"
            ),
            o!(
                &["--apply"],
                &[Any],
                "apply this function to the value first"
            ),
            o!(
                &["--write-to"],
                &[Any],
                "write a string, or a set of strings as a directory, to this path"
            ),
            o!(
                &["--lazy"],
                &[],
                "print the value without forcing it deeply"
            ),
            o!(
                &["--read-only"],
                &[],
                "evaluate without writing derivations and files to the store"
            )
        ],
        Some(Installable)
    ),
    c!(
        "instantiate",
        &[
            EXPR,
            ATTR,
            o!(&["--parse"], &[], "print the parsed expression"),
            o!(
                &["--add-root"],
                &[File],
                "make a link to each derivation that keeps it from being collected"
            )
        ],
        Some(File)
    ),
    fc!(
        "build",
        &[
            SOURCE_FILE,
            EXPR,
            ATTR,
            STDIN,
            PROFILE,
            o!(
                &["--print-out-paths"],
                &[],
                "print the paths of the outputs, as is the default"
            ),
            o!(
                &["-o", "--out-link"],
                &[File],
                "the symlink to the output, default ./result"
            ),
            o!(&["--no-link"], &[], "do not create symlinks to the outputs"),
            o!(
                &["--dry-run"],
                &[],
                "print what would be built or fetched and stop"
            ),
            o!(
                &["--json"],
                &[],
                "print the derivations and their outputs as JSON"
            ),
            o!(
                &["-j", "--max-jobs"],
                &[Any],
                "the number of builds that run at once"
            ),
            o!(
                &["--cores"],
                &[Any],
                "the number of CPU cores each build may use"
            ),
            o!(
                &["-L", "--print-build-logs"],
                &[],
                "print the full build log on standard error"
            ),
            o!(
                &["-K", "--keep-failed"],
                &[],
                "keep the build directory of a failed build"
            ),
            o!(
                &["-k", "--keep-going"],
                &[],
                "after a failed build, go on with those that do not need it"
            ),
            o!(
                &["--check"],
                &[],
                "build the derivations again and fail if an output differs"
            ),
            o!(
                &["--rebuild"],
                &[],
                "build the derivations again and fail if an output differs (an alias of --check)"
            ),
            o!(
                &["--repair"],
                &[],
                "fetch or build changed paths of the results again"
            ),
            o!(
                &["--upload-to"],
                &[Any],
                "upload each output to the binary cache VALUE as soon as it is built"
            ),
            o!(
                &["--upload-jobs"],
                &[Any],
                "the number of uploads that run at once"
            ),
            o!(
                &["--upload-required"],
                &[],
                "fail the build when an upload fails"
            ),
        ],
        Some(Installable),
    ),
    fc!(
        "run",
        &[
            SOURCE_FILE,
            SOURCE_EXPR,
            IGNORE_ENV,
            KEEP_VAR,
            SET_VAR,
            UNSET_VAR
        ],
        Some(Installable)
    ),
    fc!(
        "shell",
        &[
            o!(
                &["-c", "--command"],
                &[Any],
                "run the command and its arguments in the shell"
            ),
            SOURCE_FILE,
            SOURCE_EXPR,
            STDIN,
            IGNORE_ENV,
            KEEP_VAR,
            SET_VAR,
            UNSET_VAR
        ],
        Some(Installable)
    ),
    fc!(
        "develop",
        &[
            o!(
                &["-c", "--command"],
                &[Any],
                "run the command and its arguments in the shell"
            ),
            o!(&["--phase"], &[Any], "run this phase of the build"),
            o!(&["--unpack"], &[], "run the unpack phase"),
            o!(&["--configure"], &[], "run the configure phase"),
            o!(&["--build"], &[], "run the build phase"),
            o!(&["--check"], &[], "run the check phase"),
            o!(&["--install"], &[], "run the install phase"),
            o!(&["--installcheck"], &[], "run the installcheck phase"),
            REDIRECT,
            PROFILE,
            SOURCE_FILE,
            SOURCE_EXPR,
            IGNORE_ENV,
            KEEP_VAR,
            SET_VAR,
            UNSET_VAR
        ],
        Some(Installable)
    ),
    fc!(
        "print-dev-env",
        &[
            PROFILE,
            SOURCE_FILE,
            SOURCE_EXPR,
            o!(&["--json"], &[], "print the environment as JSON"),
            REDIRECT
        ],
        Some(Installable)
    ),
    fc!(
        "repl",
        &[
            o!(&["-f", "--file"], &[Any], "load the file into the scope"),
            o!(
                &["--expr"],
                &[Any],
                "load the attributes of the expression into the scope"
            ),
            STDIN
        ],
        Some(Installable)
    ),
    Cmd {
        name: "flake",
        subs: &[
            fc!(
                "metadata",
                &[o!(&["--json"], &[], "print the metadata as JSON")],
                Some(Installable)
            ),
            fc!(
                "archive",
                &[
                    o!(
                        &["--json"],
                        &[],
                        "print the store paths of the flake and its inputs as JSON"
                    ),
                    o!(&["--to"], &[Any], "the store to copy them to"),
                    o!(&["--dry-run"], &[], "do not fetch or copy anything"),
                    o!(&["--no-check-sigs"], &[], "copy unsigned paths")
                ],
                Some(Installable)
            ),
            fc!(
                "info",
                &[o!(&["--json"], &[], "print the metadata as JSON")],
                Some(Installable)
            ),
            fc!(
                "prefetch",
                &[
                    o!(&["--json"], &[], "print the result as JSON"),
                    o!(
                        &["-o", "--out-link"],
                        &[Any],
                        "link the downloaded tree under this name"
                    ),
                ],
                Some(Installable)
            ),
            fc!("prefetch-inputs", &[], Some(Installable)),
            fc!(
                "clone",
                &[o!(
                    &["-f", "--dest"],
                    &[Any],
                    "clone the repository to this directory"
                )],
                Some(Installable)
            ),
            fc!(
                "show",
                &[
                    o!(&["--json"], &[], "print the outputs as JSON"),
                    o!(&["--all-systems"], &[], "show the outputs of every system"),
                    o!(&["--legacy"], &[], "show the contents of legacyPackages")
                ],
                Some(Installable)
            ),
            fc!("lock", &[], Some(Installable)),
            fc!(
                "update",
                &[o!(
                    &["--flake"],
                    &[Installable],
                    "the flake whose inputs to update"
                )],
                Some(Any)
            ),
            fc!(
                "check",
                &[
                    o!(
                        &["--no-build"],
                        &[],
                        "only evaluate the checks; do not build them"
                    ),
                    o!(&["--all-systems"], &[], "check the outputs of every system"),
                    o!(&["-k", "--keep-going"], &[], "report every error"),
                    o!(
                        &["--print-out-paths"],
                        &[],
                        "print the paths of the check results"
                    ),
                    o!(
                        &["-o", "--out-link"],
                        &[File],
                        "prefix of the links to the check results"
                    )
                ],
                Some(Installable)
            ),
            c!(
                "init",
                &[o!(
                    &["-t", "--template"],
                    &[Installable],
                    "the template to use, by default templates#default"
                )],
                None
            ),
            c!(
                "new",
                &[o!(
                    &["-t", "--template"],
                    &[Installable],
                    "the template to use, by default templates#default"
                )],
                Some(File)
            ),
        ],
        opts: &[],
        args: None,
        flake: true,
    },
    c!(
        "show-derivation",
        &[o!(
            &["-r", "--recursive"],
            &[],
            "also print the derivations the given ones need"
        )],
        Some(StorePath)
    ),
    group!(
        "derivation",
        &[
            fc!(
                "show",
                &[
                    INSTALLABLE_FILE,
                    INSTALLABLE_EXPR,
                    o!(
                        &["-r", "--recursive"],
                        &[],
                        "also print the derivations the given ones need"
                    )
                ],
                Some(Installable)
            ),
            c!(
                "add",
                &[o!(&["--dry-run"], &[], "print the path and write nothing")],
                None
            ),
        ]
    ),
    c!(
        "show-config",
        &[
            o!(&["--json"], &[], "print JSON"),
            o!(
                &["--show-secrets"],
                &[],
                "show the values of secret settings"
            ),
            o!(
                &["--no-net"],
                &[],
                "accepted for Nix; showing the settings never uses the network"
            )
        ],
        Some(Any)
    ),
    group!(
        "realisation",
        &[fc!(
            "info",
            &[
                EXPR,
                ATTR,
                o!(&["--json"], &[], "print the realisations as JSON")
            ],
            Some(Installable)
        )]
    ),
    group!(
        "hash",
        &[
            c!(
                "path",
                &[
                    o!(
                        &["--type", "--algo"],
                        &[OneOf(&["md5", "sha1", "sha256", "sha512"])],
                        "the hash algorithm, default sha256"
                    ),
                    o!(
                        &["--mode"],
                        &[OneOf(&["nar", "flat", "git"])],
                        "how the path is serialised: nar, flat (a file's contents) or git (a Git object)"
                    ),
                    o!(&["--base16"], &[], "print the hash in base16"),
                    o!(
                        &["--base32", "--nix32"],
                        &[],
                        "print the hash in Nix's base32"
                    ),
                    o!(&["--base64"], &[], "print the hash in base64"),
                    o!(&["--sri"], &[], "print the hash in SRI format"),
                    o!(&["--truncate"], &[], "shorten the hash to 160 bits")
                ],
                Some(File),
            ),
            c!(
                "file",
                &[
                    o!(
                        &["--type"],
                        &[OneOf(&["md5", "sha1", "sha256", "sha512"])],
                        "the hash algorithm, default sha256"
                    ),
                    o!(&["--base16"], &[], "print the hash in base16"),
                    o!(
                        &["--base32", "--nix32"],
                        &[],
                        "print the hash in Nix's base32"
                    ),
                    o!(&["--base64"], &[], "print the hash in base64"),
                    o!(&["--sri"], &[], "print the hash in SRI format"),
                    o!(&["--truncate"], &[], "shorten the hash to 160 bits")
                ],
                Some(File),
            ),
            c!(
                "convert",
                &[
                    o!(
                        &["--hash-algo"],
                        &[OneOf(&["md5", "sha1", "sha256", "sha512"])],
                        "the algorithm of a hash that does not name it"
                    ),
                    o!(
                        &["--from"],
                        &[OneOf(&["base16", "nix32", "base64", "sri"])],
                        "the encoding the hash has to have"
                    ),
                    o!(
                        &["--to"],
                        &[OneOf(&["base16", "nix32", "base64", "sri"])],
                        "the encoding to convert to"
                    )
                ],
                Some(Any)
            ),
        ],
    ),
    group!(
        "nar",
        &[
            c!("dump", &[], Some(File)),
            c!("pack", &[], Some(File)),
            c!("restore", &[], Some(File)),
            c!("ls", LS_OPTS, Some(File)),
            c!("cat", &[], Some(File)),
        ]
    ),
    fc!(
        "log",
        &[INSTALLABLE_FILE, INSTALLABLE_EXPR, STDIN],
        Some(Installable)
    ),
    fc!(
        "why-depends",
        &[
            INSTALLABLE_FILE,
            INSTALLABLE_EXPR,
            DERIVATION,
            o!(
                &["-a", "--all"],
                &[],
                "show every way, where the shortest one is shown"
            ),
            o!(
                &["--precise"],
                &[],
                "also show the files that name the other path"
            ),
        ],
        Some(Installable)
    ),
    fc!(
        "search",
        &[
            INSTALLABLE_FILE,
            INSTALLABLE_EXPR,
            o!(&["--json"], &[], "print the packages as JSON"),
            o!(
                &["-e", "--exclude"],
                &[Any],
                "leave out the packages that match REGEX"
            ),
        ],
        Some(Installable)
    ),
    fc!(
        "edit",
        &[INSTALLABLE_FILE, INSTALLABLE_EXPR],
        Some(Installable)
    ),
    c!(
        "upgrade-nix",
        &[
            o!(&["--dry-run"], &[], "print the version and install nothing"),
            o!(
                &["-p", "--profile"],
                &[File],
                "the profile to upgrade, default the one that nix-env is in"
            ),
            o!(
                &["--nix-store-paths-url"],
                &[Any],
                "the file that names the store path of the release for each system"
            )
        ],
        None
    ),
    fc!(
        "bundle",
        &[
            INSTALLABLE_FILE,
            INSTALLABLE_EXPR,
            o!(
                &["-B", "--bundler"],
                &[Installable],
                "the flake with the bundler, default github:NixOS/bundlers"
            ),
            o!(
                &["-o", "--out-link"],
                &[File],
                "the symlink to the result, default the name of the bundle"
            ),
        ],
        Some(Installable)
    ),
    c!("help", &[], Some(Any)),
    c!("help-stores", &[], None),
    c!(
        "fmt",
        &[
            o!(
                &["--json"],
                &[],
                "accepted for Nix; the formatter's output goes to standard output"
            ),
            INSTALLABLE_FILE,
            INSTALLABLE_EXPR
        ],
        Some(Any)
    ),
    group!(
        "formatter",
        &[
            fc!(
                "build",
                &[
                    o!(
                        &["--out-link"],
                        &[File],
                        "the symlink to the formatter, default result"
                    ),
                    o!(
                        &["--no-link"],
                        &[],
                        "do not create a symlink to the formatter"
                    )
                ],
                None
            ),
            fc!(
                "run",
                &[o!(
                    &["--json"],
                    &[],
                    "accepted for Nix; the formatter's output goes to standard output"
                )],
                Some(Any)
            ),
        ]
    ),
    group!(
        "registry",
        &[
            c!("add", &[REGISTRY], Some(Any)),
            c!("list", &[REGISTRY], None),
            c!("remove", &[REGISTRY], Some(Any)),
            c!("pin", &[REGISTRY], Some(Any)),
            c!("resolve", &[], Some(Any)),
        ]
    ),
    group!(
        "store",
        &[
            c!(
                "add",
                &[
                    o!(&["--dry-run"], &[], "print the path and write nothing"),
                    o!(
                        &["--mode"],
                        &[OneOf(&["nar", "flat", "git"])],
                        "how the path is serialised: nar, flat (a file's contents) or git (a Git object)"
                    ),
                    o!(
                        &["--hash-algo"],
                        &[OneOf(&["md5", "sha1", "sha256", "sha512"])],
                        "the hash algorithm of the content address, default sha256"
                    ),
                    o!(
                        &["-n", "--name"],
                        &[Any],
                        "the name of the store path, default the file name"
                    ),
                ],
                Some(File)
            ),
            c!("cat", &[], Some(File)),
            fc!(
                "make-content-addressed",
                &[
                    o!(&["--json"], &[], "print the rewrites as JSON"),
                    o!(&["--from"], &[Any], "the store that has the paths"),
                    o!(&["--to"], &[Any], "the store that the new paths go to"),
                    INSTALLABLE_FILE,
                    INSTALLABLE_EXPR,
                    DERIVATION,
                    RECURSIVE,
                    ALL,
                    STDIN
                ],
                Some(Installable)
            ),
            fc!(
                "verify",
                &[
                    o!(&["--no-contents"], &[], "do not hash the contents"),
                    o!(
                        &["--check-contents"],
                        &[],
                        "hash the contents, as is the default"
                    ),
                    o!(
                        &["-n", "--sigs-needed"],
                        &[Any],
                        "the number of trusted signatures that each path needs"
                    ),
                    o!(
                        &["-s", "--substituter"],
                        &[Any],
                        "another store to take signatures from"
                    ),
                    o!(&["--no-trust"], &[], "do not ask for trusted signatures"),
                    INSTALLABLE_FILE,
                    INSTALLABLE_EXPR,
                    DERIVATION,
                    RECURSIVE,
                    ALL,
                    STDIN
                ],
                Some(Installable)
            ),
            c!("optimise", &[], None),
            fc!(
                "diff-closures",
                &[INSTALLABLE_FILE, INSTALLABLE_EXPR, DERIVATION],
                Some(Installable)
            ),
            fc!(
                "copy-sigs",
                &[
                    o!(
                        &["-s", "--substituter"],
                        &[Any],
                        "a store to take signatures from"
                    ),
                    INSTALLABLE_FILE,
                    INSTALLABLE_EXPR,
                    DERIVATION,
                    RECURSIVE,
                    ALL,
                    STDIN
                ],
                Some(Installable)
            ),
            c!(
                "prefetch-file",
                &[
                    o!(&["--json"], &[], "print the result as JSON"),
                    o!(&["--name"], &[Any], "the name of the store path"),
                    o!(
                        &["--executable"],
                        &[],
                        "make the file executable, which makes the hash a NAR hash"
                    ),
                    o!(&["--expected-hash"], &[Any], "the hash the file must have"),
                    o!(
                        &["--hash-type"],
                        &[Any],
                        "the hash algorithm, default sha256"
                    ),
                    o!(&["--unpack"], &[], "unpack the archive and hash its tree"),
                ],
                None
            ),
            fc!(
                "dump-path",
                &[INSTALLABLE_FILE, INSTALLABLE_EXPR, DERIVATION],
                Some(Installable)
            ),
            c!("path-from-hash-part", &[], None),
            c!(
                "info",
                &[
                    o!(&["--json"], &[], "print the information as JSON"),
                    o!(&["--paths"], &[], "name the directories of a local store"),
                ],
                None
            ),
            fc!(
                "path-info",
                &[
                    INSTALLABLE_FILE,
                    INSTALLABLE_EXPR,
                    o!(
                        &["--derivation"],
                        &[],
                        "act on the derivations of the installables"
                    ),
                    o!(&["--json"], &[], "print the information as JSON"),
                    o!(
                        &["--json-format"],
                        &[Any],
                        "the JSON format version: 1, 2 or 3"
                    ),
                    o!(
                        &["-r", "--recursive"],
                        &[],
                        "act on the closures of the paths"
                    ),
                    o!(
                        &["-S", "--closure-size"],
                        &[],
                        "print the size of the closures of the paths"
                    ),
                    o!(&["-s", "--size"], &[], "print the NAR size of each path"),
                    o!(
                        &["-h", "--human-readable"],
                        &[],
                        "print sizes in KiB, MiB and larger units"
                    ),
                    o!(&["--sigs"], &[], "print the signatures"),
                    o!(&["--all"], &[], "print every valid path of the store"),
                    o!(&["--stdin"], &[], "read the paths from standard input")
                ],
                Some(Installable)
            ),
            fc!(
                "sign",
                &[
                    o!(
                        &["-k", "--key-file", "--key"],
                        &[File],
                        "the secret key file or PKCS#11 URI to sign with"
                    ),
                    o!(
                        &["--signer"],
                        &[Any],
                        "the remote signer to sign with, a URL"
                    ),
                    INSTALLABLE_FILE,
                    INSTALLABLE_EXPR,
                    DERIVATION,
                    RECURSIVE,
                    ALL,
                    STDIN
                ],
                Some(Installable)
            ),
            c!("closure", &[], Some(StorePath)),
            c!("ls", LS_OPTS, Some(StorePath)),
            c!(
                "delete",
                &[
                    INSTALLABLE_FILE,
                    INSTALLABLE_EXPR,
                    DERIVATION,
                    ALL,
                    o!(
                        &["-r", "--recursive"],
                        &[],
                        "delete the closures of the paths; with --skip-alive only the dead ones"
                    ),
                    o!(
                        &["--skip-alive", "--skip-live"],
                        &[],
                        "delete the dead paths among the closures and leave the live ones"
                    ),
                    o!(
                        &["--also-referrers"],
                        &[],
                        "also delete the dead referrers of the paths; needs --skip-alive"
                    ),
                    o!(
                        &["--ignore-liveness"],
                        &[],
                        "accepted for Nix; the deletion refuses to ignore liveness"
                    ),
                    o!(&["--stdin"], &[], "read the paths from the standard input"),
                ],
                Some(StorePath)
            ),
            c!(
                "gc",
                &[
                    o!(
                        &["--dry-run"],
                        &[],
                        "print how many paths would be deleted and delete nothing"
                    ),
                    o!(&["--max"], &[Any], "stop after this many bytes, e.g. 10G"),
                    o!(
                        &["--print-roots"],
                        &[],
                        "print the garbage collector roots and delete nothing"
                    ),
                    o!(
                        &["--print-live"],
                        &[],
                        "print the paths in use and delete nothing"
                    ),
                    o!(
                        &["--print-dead"],
                        &[],
                        "print the paths not in use and delete nothing"
                    ),
                ],
                None
            ),
            fc!(
                "repair",
                &[
                    INSTALLABLE_FILE,
                    INSTALLABLE_EXPR,
                    DERIVATION,
                    RECURSIVE,
                    ALL,
                    STDIN
                ],
                Some(Installable)
            ),
            fc!(
                "copy-log",
                &[
                    INSTALLABLE_FILE,
                    INSTALLABLE_EXPR,
                    STDIN,
                    o!(&["--from"], &[Any], "the store that has the logs"),
                    o!(&["--to"], &[Any], "the store the logs are copied to"),
                ],
                Some(Installable)
            ),
            c!(
                "serve",
                &[o!(&["--write"], &[], "let clients add paths to the store")],
                None
            ),
            c!("load-db", &[], None),
            c!("dump-db", &[], Some(StorePath)),
        ],
    ),
    c!(
        "copy",
        &[
            o!(&["--to"], &[Any], "the store to copy to"),
            o!(&["--from"], &[Any], "the store to copy from"),
            o!(
                &["--to-nars"],
                &[File],
                "write the NAR files and their metadata to the directory PATH"
            ),
            o!(
                &["--dry-run"],
                &[],
                "print what would be copied and copy nothing"
            ),
            o!(
                &["--type"],
                &[Any],
                "take these kinds of paths from the derivation graph of the paths, separated by commas"
            ),
            o!(
                &["--no-check-sigs"],
                &[],
                "copy paths without valid signatures from trusted keys"
            ),
            o!(
                &["--include-outputs"],
                &[],
                "also copy the valid outputs of the derivations in the closures"
            ),
            o!(
                &["--profile"],
                &[File],
                "make a new generation of the profile point at the path"
            ),
            o!(
                &["-o", "--out-link"],
                &[File],
                "also link the paths under the name PATH"
            ),
            o!(
                &["-s", "--substitute-on-destination"],
                &[],
                "have the destination fetch what it can from its substituters"
            ),
            o!(
                &["--no-recursive"],
                &[],
                "copy the paths without their closures"
            ),
            DERIVATION,
            ALL,
            SOURCE_FILE,
            SOURCE_EXPR,
            STDIN,
            EX_HOST,
            EX_NAME,
            EX_CLASS,
            EX_LOCAL,
        ],
        Some(Installable),
    ),
    group!(
        "cache",
        &[c!(
            "serve",
            &[
                o!(&["--listen"], &[Any], "the address and port to listen on"),
                o!(
                    &["--sign"],
                    &[],
                    "add signatures by the keys of secret-key-files and the signer"
                )
            ],
            Some(Any)
        )]
    ),
    group!(
        "signer",
        &[c!(
            "serve",
            &[
                o!(
                    &["--stdio"],
                    &[],
                    "serve one client on standard input and output"
                ),
                o!(&["--socket"], &[File], "serve on the Unix socket at PATH"),
                o!(
                    &["-k", "--key"],
                    &[File],
                    "the secret key file or PKCS#11 URI to sign with"
                )
            ],
            None
        )]
    ),
    Cmd {
        name: "sbom",
        subs: &[
            c!(
                "lock",
                &[o!(&["-o", "--output"], &[File], "write the SBOM to PATH")],
                Some(File)
            ),
            c!(
                "check",
                &[
                    SBOM_PROFILE,
                    o!(&["--json"], &[], "print the missing fields as JSON")
                ],
                Some(File)
            ),
        ],
        opts: &[
            EXPR,
            ATTR,
            o!(
                &["--format"],
                &[OneOf(&["cyclonedx", "spdx", "spdx3"])],
                "the SBOM format, default cyclonedx"
            ),
            o!(&["-o", "--output"], &[File], "write the SBOM to PATH"),
            o!(
                &["--build-time"],
                &[],
                "list the build-time dependencies as well"
            ),
            o!(
                &["--scan-binaries"],
                &[],
                "find dependencies by scanning the output files"
            ),
            o!(
                &["--scan-sources"],
                &[],
                "find vendored dependencies by scanning the sources"
            ),
            o!(
                &["--no-fetch-deps"],
                &[],
                "do not fetch the vendored dependencies of fixed-output derivations"
            ),
            MERGE,
            PART,
            SBOM_PROFILE,
            CREATOR,
            o!(
                &["--sources"],
                &[File],
                "list the source files that the compilers read, with --format spdx3"
            ),
            o!(
                &["--write-vex"],
                &[File],
                "write the vulnerabilities that patches fix, as OpenVEX"
            ),
        ],
        args: Some(Installable),
        flake: true,
    },
    Cmd {
        name: "provenance",
        subs: &[c!(
            "verify",
            &[
                o!(
                    &["--from"],
                    &[Any],
                    "the binary cache to read the provenance of the paths from"
                ),
                o!(
                    &["--public-key"],
                    &[File],
                    "the public key to check signatures against"
                )
            ],
            Some(File)
        )],
        opts: &[
            EXPR,
            ATTR,
            o!(&["-o", "--output"], &[File], "write the provenance to PATH"),
            o!(
                &["--sign"],
                &[],
                "sign the provenance with the keys of secret-key-files"
            ),
            o!(
                &["--to"],
                &[Any],
                "upload the provenance to the binary cache VALUE"
            ),
        ],
        args: Some(Installable),
        flake: true,
    },
    Cmd {
        name: "compiled-sources",
        subs: &[c!(
            "verify",
            &[
                o!(
                    &["--from"],
                    &[Any],
                    "the binary cache to read the lists of the paths from"
                ),
                o!(
                    &["--public-key"],
                    &[File],
                    "the public key to check signatures against"
                )
            ],
            Some(File)
        )],
        opts: &[
            EXPR,
            ATTR,
            o!(&["-o", "--output"], &[File], "write the lists to PATH"),
            o!(
                &["--rebuild"],
                &[],
                "build the derivations again to record what they compile"
            ),
            o!(
                &["--debug-info"],
                &[],
                "read the source files from the debug information of the ELF files at the given paths"
            ),
            o!(
                &["--sign"],
                &[],
                "sign the lists with the keys of secret-key-files"
            ),
            o!(
                &["--to"],
                &[Any],
                "sign the lists and upload them to the binary cache VALUE"
            ),
        ],
        args: Some(Installable),
        flake: true,
    },
    fc!(
        "source-archive",
        &[
            EXPR,
            ATTR,
            o!(
                &["-o", "--output"],
                &[File],
                "write the sources and the index to the directory PATH"
            ),
            o!(
                &["--tarball"],
                &[File],
                "write the sources and the index to the tarball PATH"
            ),
            o!(
                &["--to"],
                &[Any],
                "upload the sources to the binary cache VALUE"
            ),
            o!(&["--drvs"], &[], "include the derivations as well"),
            o!(
                &["--no-fetch"],
                &[],
                "use only sources already in the store"
            ),
            EX_HOST,
            EX_NAME,
            EX_CLASS,
            EX_LOCAL,
        ],
        Some(Installable),
    ),
    group!(
        "vuln-db",
        &[
            c!(
                "update",
                &[
                    o!(
                        &["-d", "--db"],
                        &[File],
                        "the database directory, default ~/.cache/cranix/vulndb"
                    ),
                    o!(&["--no-nvd"], &[], "do not download the NVD feeds"),
                    o!(
                        &["--nvd-years"],
                        &[Any],
                        "the years of the NVD feeds to download, as FIRST-LAST"
                    ),
                    o!(
                        &["--ecosystems"],
                        &[Any],
                        "the OSV ecosystems to download, separated by commas"
                    ),
                    o!(
                        &["--no-kev"],
                        &[],
                        "do not download the known exploited vulnerabilities"
                    ),
                    o!(&["--no-epss"], &[], "do not download the EPSS scores"),
                    o!(
                        &["--cve-list"],
                        &[],
                        "also download the CVE List (700 MB), whose records name affected files"
                    ),
                ],
                None
            ),
            c!(
                "import",
                &[
                    o!(
                        &["-d", "--db"],
                        &[File],
                        "the database directory, default ~/.cache/cranix/vulndb"
                    ),
                    o!(
                        &["--osv"],
                        &[File],
                        "import OSV records from a file, a directory or a ZIP archive"
                    ),
                    o!(
                        &["--nvd"],
                        &[File],
                        "import an NVD JSON feed, optionally gzip-compressed"
                    ),
                    o!(
                        &["--kev"],
                        &[File],
                        "import CISA's catalogue of known exploited vulnerabilities"
                    ),
                    o!(
                        &["--epss"],
                        &[File],
                        "import EPSS scores as CSV, optionally gzip-compressed"
                    ),
                    o!(
                        &["--cve-list"],
                        &[File],
                        "import the affected files from the archive of the CVE List or a file with CVE records"
                    )
                ],
                None
            ),
        ],
    ),
    group!(
        "cra",
        &[
            c!(
                "release",
                &[
                    o!(
                        &["-o", "--output"],
                        &[File],
                        "the directory of the kept releases"
                    ),
                    o!(&["--product"], &[Any], "the name of the product"),
                    o!(&["--product-version"], &[Any], "the version of the product"),
                    o!(
                        &["--support-until"],
                        &[Any],
                        "the last day of the support period, such as 2031-12-31"
                    ),
                    o!(
                        &["--sources"],
                        &[File],
                        "the builds' compiled source files, as a statement of compiled-sources or a directory of records"
                    ),
                    o!(
                        &["--artifact"],
                        &[Installable],
                        "a file that is shipped, or a package that makes some"
                    ),
                    PART,
                    MERGE,
                    o!(&["--source-archive"], &[], "keep the sources as well"),
                    o!(
                        &["--sign"],
                        &[],
                        "sign the release with the keys of secret-key-files"
                    ),
                    o!(
                        &["--scan-binaries"],
                        &[],
                        "list what Go and Rust binaries record"
                    ),
                    o!(
                        &["--scan-sources"],
                        &[],
                        "list the dependencies in lock files of the sources"
                    ),
                    SBOM_PROFILE,
                    CREATOR,
                    o!(
                        &["--db"],
                        &[File],
                        "the database directory, default ~/.cache/cranix/vulndb"
                    ),
                    o!(&["--vex"], &[File], "a VEX document with assessments"),
                    o!(
                        &["--max-db-age"],
                        &[Any],
                        "exit with status 3 if the database is older than this, such as 7d"
                    ),
                    o!(
                        &["--fetch-fixes"],
                        &[],
                        "download the commits that fix a vulnerability, to learn the affected files"
                    ),
                    o!(
                        &["--fail-on"],
                        &[OneOf(&[
                            "any",
                            "low",
                            "medium",
                            "high",
                            "critical",
                            "exploited"
                        ])],
                        "exit with status 2 on a finding of this severity or higher, or one known to be exploited"
                    ),
                ],
                Some(Installable)
            ),
            c!(
                "watch",
                &[
                    o!(
                        &["--all"],
                        &[],
                        "name all news of the releases that are no longer supported"
                    ),
                    o!(&["--dry-run"], &[], "do not note what was seen"),
                    o!(&["--report"], &[File], "write what is new to PATH as JSON"),
                    o!(
                        &["--db"],
                        &[File],
                        "the database directory, default ~/.cache/cranix/vulndb"
                    ),
                    o!(&["--vex"], &[File], "a VEX document with assessments"),
                    o!(
                        &["--max-db-age"],
                        &[Any],
                        "exit with status 3 if the database is older than this, such as 7d"
                    ),
                    o!(
                        &["--fetch-fixes"],
                        &[],
                        "download the commits that fix a vulnerability, to learn the affected files"
                    ),
                    o!(
                        &["--fail-on"],
                        &[OneOf(&[
                            "any",
                            "low",
                            "medium",
                            "high",
                            "critical",
                            "exploited"
                        ])],
                        "exit with status 2 on a finding of this severity or higher, or one known to be exploited"
                    ),
                ],
                Some(File)
            ),
            c!(
                "diff",
                &[
                    o!(&["--json"], &[], "write the changes as JSON"),
                    o!(&["-o", "--output"], &[File], "write to PATH"),
                    o!(
                        &["--db"],
                        &[File],
                        "the database directory, default ~/.cache/cranix/vulndb"
                    ),
                    o!(&["--vex"], &[File], "a VEX document with assessments"),
                    o!(
                        &["--max-db-age"],
                        &[Any],
                        "exit with status 3 if the database is older than this, such as 7d"
                    ),
                    o!(
                        &["--fetch-fixes"],
                        &[],
                        "download the commits that fix a vulnerability, to learn the affected files"
                    ),
                    o!(
                        &["--fail-on"],
                        &[OneOf(&[
                            "any",
                            "low",
                            "medium",
                            "high",
                            "critical",
                            "exploited"
                        ])],
                        "exit with status 2 on a new finding of this severity or higher, or one known to be exploited"
                    ),
                ],
                Some(File)
            ),
            c!(
                "record",
                &[
                    o!(&["--at"], &[Any], "when it happened, default now"),
                    o!(&["--note"], &[Any], "what you want to add"),
                    o!(
                        &["--release"],
                        &[File],
                        "an affected release, default those that the scan finds"
                    ),
                    o!(
                        &["--notify"],
                        &[OneOf(&["yes", "no"])],
                        "whether a notification is due"
                    ),
                    o!(&["--by"], &[Any], "who decided"),
                    o!(&["--reason"], &[Any], "why it was decided so"),
                    o!(
                        &["--notification"],
                        &[OneOf(&["early-warning", "notification", "final-report"])],
                        "what was submitted"
                    ),
                    o!(
                        &["--reference"],
                        &[Any],
                        "what the reporting platform calls the submission"
                    ),
                    o!(&["--file"], &[File], "a file that was submitted"),
                    o!(
                        &["--db"],
                        &[File],
                        "the database directory, default ~/.cache/cranix/vulndb"
                    ),
                    o!(&["--vex"], &[File], "a VEX document with assessments"),
                    o!(
                        &["--max-db-age"],
                        &[Any],
                        "exit with status 3 if the database is older than this, such as 7d"
                    ),
                    o!(
                        &["--fetch-fixes"],
                        &[],
                        "download the commits that fix a vulnerability, to learn the affected files"
                    ),
                ],
                Some(File)
            ),
            c!(
                "advisory",
                &[
                    o!(
                        &["--publisher"],
                        &[File],
                        "a JSON file with the name, namespace and contact_details of the manufacturer"
                    ),
                    o!(
                        &["--revise"],
                        &[File],
                        "the earlier document, whose texts and history are kept"
                    ),
                    o!(
                        &["--final"],
                        &[],
                        "write no draft, if all texts are written"
                    ),
                    o!(
                        &["--id"],
                        &[Any],
                        "the identifier of the document, default the first vulnerability"
                    ),
                    o!(&["--summary"], &[Any], "what changed in this revision"),
                    o!(&["-o", "--output"], &[File], "write to PATH"),
                    o!(
                        &["--db"],
                        &[File],
                        "the database directory, default ~/.cache/cranix/vulndb"
                    ),
                    o!(&["--vex"], &[File], "a VEX document with assessments"),
                    o!(
                        &["--max-db-age"],
                        &[Any],
                        "exit with status 3 if the database is older than this, such as 7d"
                    ),
                    o!(
                        &["--fetch-fixes"],
                        &[],
                        "download the commits that fix a vulnerability, to learn the affected files"
                    ),
                ],
                Some(File)
            ),
            c!("find", &[], Some(File)),
            c!(
                "report",
                &[
                    o!(
                        &["--aware"],
                        &[Any],
                        "when you became aware of the exploitation, such as 2026-12-30T14:05:00+01:00"
                    ),
                    o!(
                        &["--fix-available"],
                        &[Any],
                        "when a fix or mitigation was available"
                    ),
                    o!(&["--json"], &[], "write the facts as JSON"),
                    o!(&["-o", "--output"], &[File], "write to PATH"),
                    o!(
                        &["--db"],
                        &[File],
                        "the database directory, default ~/.cache/cranix/vulndb"
                    ),
                    o!(&["--vex"], &[File], "a VEX document with assessments"),
                    o!(
                        &["--max-db-age"],
                        &[Any],
                        "exit with status 3 if the database is older than this, such as 7d"
                    ),
                    o!(
                        &["--fetch-fixes"],
                        &[],
                        "download the commits that fix a vulnerability, to learn the affected files"
                    ),
                ],
                Some(Any)
            ),
            c!(
                "verify",
                &[
                    o!(
                        &["--artifact"],
                        &[File],
                        "a file that the releases have to name"
                    ),
                    o!(
                        &["--public-key"],
                        &[Any],
                        "a public key or a file with one, to trust as well"
                    )
                ],
                Some(File)
            ),
        ],
    ),
    c!(
        "vuln-scan",
        &[
            o!(
                &["-d", "--db"],
                &[File],
                "the database directory, default ~/.cache/cranix/vulndb"
            ),
            o!(
                &["--vex"],
                &[File],
                "a VEX document whose statements suppress findings"
            ),
            o!(
                &["--fail-on"],
                &[OneOf(&[
                    "any",
                    "low",
                    "medium",
                    "high",
                    "critical",
                    "exploited"
                ])],
                "exit with status 2 on a finding of this severity or higher, or one known to be exploited"
            ),
            o!(
                &["--max-db-age"],
                &[Any],
                "exit with status 3 if the database is older than this, such as 7d"
            ),
            o!(&["--report", "-o"], &[File], "write the report to PATH"),
            o!(
                &["--sources"],
                &[File],
                "dismiss findings in files that were not compiled, by a statement of compiled-sources or a directory of records"
            ),
            o!(
                &["--fetch-fixes"],
                &[],
                "download the commits that fix a vulnerability, to learn the affected files"
            ),
            o!(
                &["--write-vex"],
                &[File],
                "write the dismissed findings to PATH as OpenVEX"
            ),
        ],
        Some(File),
    ),
    group!(
        "key",
        &[
            c!(
                "generate-secret",
                &[
                    o!(
                        &["--key-name"],
                        &[Any],
                        "the name of the key, such as cache.example.org-1"
                    ),
                    o!(&["--pkcs11"], &[Any], "the PKCS#11 URI of a key on a token")
                ],
                None
            ),
            c!(
                "convert-secret-to-public",
                &[o!(
                    &["--pkcs11"],
                    &[Any],
                    "the PKCS#11 URI of a key on a token"
                )],
                None
            ),
            c!("convert-public-to-pem", &[], None),
        ],
    ),
    group!(
        "config",
        &[
            c!("check", &[], None),
            c!(
                "show",
                &[
                    o!(&["--json"], &[], "print JSON"),
                    o!(
                        &["--show-secrets"],
                        &[],
                        "show the values of secret settings"
                    ),
                    o!(
                        &["--no-net"],
                        &[],
                        "accepted for Nix; showing the settings never uses the network"
                    )
                ],
                Some(Setting)
            )
        ]
    ),
    c!(
        "daemon",
        &[
            o!(
                &["--daemon"],
                &[],
                "accepted for Nix; serving the socket is the default"
            ),
            o!(
                &["--stdio"],
                &[],
                "serve one client on standard input and output"
            ),
            o!(
                &["--socket", "--socket-path"],
                &[File],
                "serve on the Unix socket at PATH"
            ),
            o!(&["--force-trusted"], &[], "trust every client"),
            o!(
                &["--default-trust"],
                &[],
                "trust the clients that trusted-users names, as by default"
            ),
            o!(
                &["--process-ops"],
                &[],
                "accepted for Nix; every operation is carried out here"
            ),
            o!(&["--force-untrusted"], &[], "trust no client")
        ],
        None
    ),
    c!(
        "nix-env",
        &[
            o!(
                &["-p", "--profile"],
                &[File],
                "the profile to act on, default ~/.nix-profile"
            ),
            o!(
                &["-S", "--switch-profile"],
                &[File],
                "make the user's environment the one of the profile PATH"
            ),
            o!(
                &["-E", "--from-expression"],
                &[],
                "install what functions that take the file's value return"
            ),
            o!(
                &["--from-profile"],
                &[File],
                "install packages of another profile"
            ),
            o!(
                &["-f", "--file"],
                &[File],
                "the Nix expression to take packages from"
            ),
            o!(
                &["-A", "--attr"],
                &[],
                "take the arguments as attribute paths"
            ),
            o!(
                &["-a", "--available"],
                &[],
                "query the packages available in the expression"
            ),
            o!(
                &["--installed"],
                &[],
                "query the packages installed in the profile"
            ),
            o!(
                &["-P", "--attr-path"],
                &[],
                "show the attribute path of each package"
            ),
            o!(&["--out-path"], &[], "show the output path of each package"),
            o!(
                &["--drv-path"],
                &[],
                "show the store derivation of each package"
            ),
            o!(
                &["--description"],
                &[],
                "show the description of each package"
            ),
            o!(&["--no-name"], &[], "leave out the names of the packages"),
            o!(
                &["-c", "--compare-versions"],
                &[],
                "compare the versions with those installed or available"
            ),
            o!(
                &["-b", "--prebuilt-only"],
                &[],
                "query only packages that are built or in a substituter"
            ),
            o!(
                &["--system-filter"],
                &[Any],
                "take only packages of this system from the expression"
            ),
            o!(&["--xml"], &[], "print the query as XML"),
            o!(
                &["-r", "--remove-all"],
                &[],
                "remove all other packages from the profile"
            ),
            o!(
                &["--preserve-installed"],
                &[],
                "keep installed packages with the same name"
            ),
            o!(
                &["--dry-run"],
                &[],
                "print what would change and change nothing"
            ),
            o!(
                &["-i", "--install"],
                &[],
                "install packages into the profile"
            ),
            o!(
                &["-e", "--uninstall"],
                &[],
                "remove packages from the profile"
            ),
            o!(&["-u", "--upgrade"], &[], "upgrade packages of the profile"),
            o!(&["--lt"], &[], "upgrade to newer versions, the default"),
            o!(&["--leq"], &[], "upgrade also to the same version"),
            o!(&["--eq"], &[], "upgrade only to the same version"),
            o!(&["--always"], &[], "upgrade also to older versions"),
            o!(&["-q", "--query"], &[], "list packages"),
            o!(&["--set-flag"], &[], "set a meta attribute of packages"),
            o!(&["--set"], &[], "make the profile contain only the package"),
            o!(&["--json"], &[], "print the query as JSON"),
            o!(
                &["--meta"],
                &[],
                "include the meta attributes in the JSON or XML output"
            ),
            o!(
                &["-s", "--status"],
                &[],
                "show whether each package is installed, available or present"
            ),
            o!(
                &["--rollback"],
                &[],
                "switch the profile to the previous generation"
            ),
            o!(
                &["--list-generations"],
                &[],
                "list the generations of the profile"
            ),
            o!(
                &["--delete-generations"],
                &[],
                "delete generations: old, Nd, +N or numbers"
            ),
            o!(
                &["-G", "--switch-generation"],
                &[Any],
                "switch the profile to generation VALUE"
            ),
        ],
        Some(Any),
    ),
    Cmd {
        name: "profile",
        subs: &[
            fc!(
                "install",
                &[
                    PROFILE,
                    PRIORITY,
                    o!(
                        &["-f", "--file"],
                        &[File],
                        "the Nix file to take packages from"
                    ),
                    EXPR_ONLY
                ],
                Some(Installable)
            ),
            fc!(
                "add",
                &[
                    STDIN,
                    PROFILE,
                    PRIORITY,
                    o!(
                        &["-f", "--file"],
                        &[File],
                        "the Nix file to take packages from"
                    ),
                    EXPR_ONLY
                ],
                Some(Installable)
            ),
            c!(
                "remove",
                &[
                    PROFILE,
                    o!(&["--all"], &[], "act on every package of the profile"),
                    o!(
                        &["--regex"],
                        &[Any],
                        "act on the packages whose name matches the regular expression"
                    )
                ],
                Some(Any)
            ),
            fc!(
                "upgrade",
                &[
                    PROFILE,
                    o!(&["--all"], &[], "act on every package of the profile"),
                    o!(
                        &["--regex"],
                        &[Any],
                        "act on the packages whose name matches the regular expression"
                    ),
                    o!(
                        &["--dry-run"],
                        &[],
                        "print what would change and change nothing"
                    )
                ],
                Some(Any)
            ),
            c!(
                "list",
                &[PROFILE, o!(&["--json"], &[], "print the packages as JSON")],
                None
            ),
            c!(
                "rollback",
                &[
                    PROFILE,
                    o!(
                        &["--to"],
                        &[Any],
                        "the generation to switch to, default the previous one"
                    ),
                    o!(
                        &["--dry-run"],
                        &[],
                        "print what would change and change nothing"
                    )
                ],
                None
            ),
            c!("history", &[PROFILE], None),
            c!("diff-closures", &[PROFILE], None),
            c!(
                "wipe-history",
                &[
                    PROFILE,
                    o!(
                        &["--older-than"],
                        &[Any],
                        "delete the generations older than this, such as 30d"
                    ),
                    o!(
                        &["--dry-run"],
                        &[],
                        "print what would be deleted and delete nothing"
                    )
                ],
                None
            ),
        ],
        opts: &[],
        args: None,
        flake: false,
    },
    c!("completion", &[], Some(OneOf(&["bash", "zsh", "fish"]))),
    c!(
        "man",
        &[o!(
            &["-o", "--out"],
            &[File],
            "the directory to write the pages to, default ./man"
        )],
        None
    ),
];

/// `cranix completion SHELL`.
pub fn cmd_completion(args: &[String]) -> Result<(), String> {
    let script = match args {
        [s] if s == "bash" => BASH,
        [s] if s == "zsh" => ZSH,
        [s] if s == "fish" => FISH,
        _ => return Err("usage: cranix completion bash|zsh|fish".into()),
    };
    print!("{script}");
    Ok(())
}

/// Answers a completion request when `NIX_GET_COMPLETIONS` is set; the
/// words are the program's arguments.
pub fn hook() -> Option<()> {
    let idx: usize = std::env::var("NIX_GET_COMPLETIONS").ok()?.parse().ok()?;
    let mut words: Vec<String> = std::env::args().skip(1).collect();
    // The index counts the program name, like `argv`.
    let Some(i) = idx.checked_sub(1) else {
        return Some(());
    };
    words.truncate(i + 1);
    while words.len() <= i {
        words.push(String::new());
    }
    let out = complete(&words);
    let mut s = String::from(out.kind);
    s.push('\n');
    for w in out.words {
        s.push_str(&w);
        s.push('\n');
    }
    use std::io::Write;
    let _ = std::io::stdout().write_all(s.as_bytes());
    Some(())
}

#[derive(Debug, Default, PartialEq)]
pub struct Completions {
    pub kind: &'static str,
    pub words: Vec<String>,
}

impl Completions {
    fn normal(words: Vec<String>) -> Completions {
        Completions {
            kind: "normal",
            words,
        }
    }
    fn files() -> Completions {
        Completions {
            kind: "filenames",
            words: Vec::new(),
        }
    }
}

fn matching<'a>(cands: impl IntoIterator<Item = &'a str>, prefix: &str) -> Vec<String> {
    cands
        .into_iter()
        .filter(|c| c.starts_with(prefix))
        .map(String::from)
        .collect()
}

/// The setting flags: `--NAME` (and `--no-NAME`) for Booleans, `--NAME`
/// and `--extra-NAME` (lists) for the others.
fn setting_flags() -> Vec<String> {
    let mut v = Vec::new();
    for n in Settings::all_names() {
        v.push(format!("--{n}"));
        match Settings::kind(n) {
            Some(SettingKind::Bool) => v.push(format!("--no-{n}")),
            Some(SettingKind::List) => v.push(format!("--extra-{n}")),
            _ => {}
        }
    }
    v
}

/// The number of values a setting flag takes, if `flag` is one.
pub fn setting_flag_arity(flag: &str) -> Option<usize> {
    let n = flag.strip_prefix("--")?;
    for n in [
        n,
        n.strip_prefix("extra-").unwrap_or(""),
        n.strip_prefix("no-").unwrap_or(""),
    ] {
        match Settings::kind(n) {
            Some(SettingKind::Bool) => return Some(0),
            Some(_) => return Some(1),
            None => {}
        }
    }
    None
}

fn setting_values(name: &str, prefix: &str) -> Vec<String> {
    let name = name.strip_prefix("extra-").unwrap_or(name);
    let vals: &[&str] = match (name, Settings::kind(name)) {
        ("sandbox", _) => &["true", "false", "relaxed"],
        (_, Some(SettingKind::Bool)) => &["true", "false"],
        ("system", _) => SYSTEMS,
        _ => &[],
    };
    matching(vals.iter().copied(), prefix)
}

/// Completes the last of `words` (the arguments after the program name).
pub fn complete(words: &[String]) -> Completions {
    let Some((cur, before)) = words.split_last() else {
        return Completions::default();
    };
    let mut chain: Vec<&Cmd> = Vec::new();
    let mut it = before.iter().enumerate();
    // The option argument the current word is, as (kind, previous word).
    let mut pending: Option<(Arg, &str)> = None;
    while let Some((i, w)) = it.next() {
        if w == "--" {
            return Completions::files();
        }
        if w.starts_with('-') && w.len() > 1 {
            let arity = match find_opt(&chain, w) {
                Some(opt) => {
                    let left = before.len() - i - 1;
                    if left < opt.args.len() {
                        pending = Some((
                            opt.args[left],
                            before.last().map(String::as_str).unwrap_or(""),
                        ));
                    }
                    opt.args.len()
                }
                None => match setting_flag_arity(w) {
                    Some(n) => {
                        if n > 0 && i + 1 == before.len() {
                            pending = Some((SettingValue, w.trim_start_matches('-')));
                        }
                        n
                    }
                    // An unknown option: assume it takes nothing.
                    None => 0,
                },
            };
            for _ in 0..arity {
                if it.next().is_none() {
                    break;
                }
            }
            continue;
        }
        let subs = match chain.last() {
            None => COMMANDS,
            Some(c) => c.subs,
        };
        if !subs.is_empty()
            && chain
                .last()
                .is_none_or(|c| c.args.is_none() || subs.iter().any(|s| s.name == w))
        {
            match subs.iter().find(|s| s.name == w) {
                Some(s) => chain.push(s),
                // An unknown command: the line has an error in it.
                None => return Completions::default(),
            }
        }
    }
    if let Some((kind, prev)) = pending {
        return complete_arg(kind, prev, cur, before, &chain);
    }
    if cur.starts_with('-') {
        let mut v: Vec<String> = Vec::new();
        for opts in opt_lists(&chain) {
            for opt in opts {
                v.extend(matching(opt.names.iter().copied(), cur));
            }
        }
        if cur.starts_with("--") {
            v.extend(
                setting_flags()
                    .into_iter()
                    .filter(|f| f.starts_with(cur.as_str())),
            );
        }
        v.sort();
        v.dedup();
        return Completions::normal(v);
    }
    match chain.last() {
        None => Completions::normal(matching(COMMANDS.iter().map(|c| c.name), cur)),
        Some(c) if !c.subs.is_empty() => {
            let mut out = Completions::normal(matching(c.subs.iter().map(|s| s.name), cur));
            if let Some(a) = c.args {
                let more = complete_arg(a, "", cur, before, &chain);
                out.words.extend(more.words);
                if more.kind != "normal" {
                    out.kind = more.kind;
                }
            }
            out
        }
        Some(c) => match c.args {
            Some(a) => complete_arg(a, "", cur, before, &chain),
            None => Completions::default(),
        },
    }
}

fn opt_lists<'a>(chain: &[&'a Cmd]) -> Vec<&'a [Opt]> {
    let mut v: Vec<&[Opt]> = vec![GLOBAL_OPTS];
    if chain.iter().any(|c| c.flake) {
        v.push(FLAKE_OPTS);
    }
    v.extend(chain.iter().map(|c| c.opts));
    v
}

/// The command `word` below the last of `chain`.
pub fn command(chain: &[&'static Cmd], word: &str) -> Option<&'static Cmd> {
    let subs = chain.last().map_or(COMMANDS, |c| c.subs);
    subs.iter().find(|c| c.name == word)
}

pub fn find_opt<'a>(chain: &[&'a Cmd], w: &str) -> Option<&'a Opt> {
    opt_lists(chain)
        .into_iter()
        .flatten()
        .find(|o| o.names.contains(&w))
}

fn complete_arg(
    kind: Arg,
    prev: &str,
    cur: &str,
    before: &[String],
    chain: &[&Cmd],
) -> Completions {
    match kind {
        Any => Completions::default(),
        File => Completions::files(),
        OneOf(vals) => Completions::normal(matching(vals.iter().copied(), cur)),
        Setting => {
            let names: Vec<&str> = if chain.last().map(|c| c.name) == Some("show") {
                Settings::names().collect()
            } else {
                Settings::all_names().collect()
            };
            Completions::normal(matching(names, cur))
        }
        SettingValue => Completions::normal(setting_values(prev, cur)),
        StorePath => {
            let mut out = Completions::files();
            out.words = store_paths(before, cur);
            out
        }
        Installable => {
            if let Some((r, frag)) = cur.split_once('#') {
                let kind = chain.first().map(|c| c.name).unwrap_or("");
                return Completions {
                    kind: "attrs",
                    words: flake_attrs(before, kind, r, frag).unwrap_or_default(),
                };
            }
            let mut out = Completions::files();
            out.words = registry_names(cur);
            out.words.extend(store_paths(before, cur));
            out
        }
    }
}

/// The value of the global `--store`, if any.
fn global_store(before: &[String]) -> Option<&str> {
    before
        .windows(2)
        .find(|w| w[0] == "--store")
        .map(|w| w[1].as_str())
}

/// Paths in the local store that start with `cur`.
fn store_paths(before: &[String], cur: &str) -> Vec<String> {
    let (logical, real) = match global_store(before) {
        Some(s) if s.contains("://") || s == "daemon" => return Vec::new(),
        Some(s) => {
            let real = Path::new(s).join("store");
            let real = real.canonicalize().unwrap_or(real);
            (real.to_string_lossy().into_owned(), real)
        }
        None => {
            let dir = cranix_core::StoreDir::default();
            let real =
                cranix_store::build::default_root().join(dir.as_str().trim_start_matches('/'));
            (dir.as_str().to_string(), real)
        }
    };
    let Some(rest) = cur.strip_prefix(&format!("{logical}/")) else {
        return Vec::new();
    };
    if rest.contains('/') {
        return Vec::new();
    }
    let Ok(rd) = std::fs::read_dir(&real) else {
        return Vec::new();
    };
    let mut v: Vec<String> = rd
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| n.starts_with(rest) && !n.starts_with('.') && !n.ends_with(".lock"))
        .map(|n| format!("{logical}/{n}"))
        .collect();
    v.sort();
    v
}

/// Flake references from the user and system registries that start with
/// `cur`. The global registry is left out: reading it may need the network.
fn registry_names(cur: &str) -> Vec<String> {
    if cur.is_empty() || cur.contains(['/', ':', '.']) {
        return Vec::new();
    }
    use cranix_fetchers::registry::{Registry, system_registry_path, user_registry_path};
    let mut v: Vec<String> = Vec::new();
    for p in [user_registry_path(), system_registry_path()] {
        for e in Registry::read(&p).entries {
            if e.from.ty() == "indirect" {
                let id = e.from.to_string();
                let id = id.strip_prefix("flake:").unwrap_or(&id).to_string();
                if id.starts_with(cur) && !id.contains(['/', '?']) {
                    v.push(id);
                }
            }
        }
    }
    v.sort();
    v.dedup();
    v
}

/// A command line state good enough to evaluate a flake: the settings and
/// the global options among `before`.
fn completion_cli(before: &[String]) -> Option<crate::Cli> {
    let mut settings = Settings::load().ok()?;
    let mut store = None;
    let mut remote = None;
    let mut it = before.iter();
    while let Some(w) = it.next() {
        match w.as_str() {
            "--store" => {
                let v = it.next()?;
                match cranix_daemon::client::StoreUri::parse(v) {
                    Some(u) => remote = Some(u),
                    None => store = Some(PathBuf::from(v)),
                }
            }
            "--option" => {
                let (n, v) = (it.next()?, it.next()?);
                settings.set(n, v).ok()?;
            }
            "--system" => settings.set("system", it.next()?).ok()?,
            _ => {}
        }
    }
    // Completion only reads: it must not wait for a lock or the network
    // more than a normal command would, and never writes lock files, or a
    // profile.
    settings.eval_profiler = "disabled".into();
    Some(crate::Cli {
        store,
        remote,
        search: Vec::new(),
        args: Vec::new(),
        pure: true,
        show_trace: false,
        debugger: false,
        quiet: false,
        print_logs: false,
        settings,
        rest: Vec::new(),
    })
}

/// The attribute paths of the flake `r` that start with `frag`, as
/// complete installables.
fn flake_attrs(before: &[String], cmd: &str, r: &str, frag: &str) -> Option<Vec<String>> {
    let cli = completion_cli(before)?;
    let ev = crate::flake_cmd::new_eval(&cli, false).ok()?;
    let fref = flakeref::parse(r, Some(&crate::cwd()), false, true).ok()?;
    let flags = LockFlags {
        write_lock_file: false,
        update_lock_file: true,
        allow_unlocked: true,
        ..Default::default()
    };
    let locked = flake::lock_flake(&ev, &fref, &flags).ok()?;
    let (parent, prefix) = match frag.rfind('.') {
        Some(i) => (&frag[..i + 1], &frag[i + 1..]),
        None => ("", frag),
    };
    let sys = cli.system().to_string();
    let roots: Vec<String> = if let Some(p) = parent.strip_prefix('.') {
        vec![p.to_string()]
    } else if frag.starts_with('.') {
        vec![String::new()]
    } else {
        let mut v = Vec::new();
        match cmd {
            "run" => v.push(format!("apps.{sys}.")),
            "develop" => v.push(format!("devShells.{sys}.")),
            _ => {}
        }
        v.extend([
            format!("packages.{sys}."),
            format!("legacyPackages.{sys}."),
            String::new(),
        ]);
        v.into_iter().map(|b| format!("{b}{parent}")).collect()
    };
    let mut outputs: Option<Value> = None;
    let mut out = Vec::new();
    for root in roots {
        let path = root.trim_end_matches('.');
        let cache =
            crate::eval_cache::EvalCache::open(&cli, &ev, false, &locked, "complete-attrs", path);
        let names = match cache.as_ref().and_then(|c| c.get()) {
            Some(serde_json::Value::Array(a)) => a
                .into_iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect(),
            _ => {
                if outputs.is_none() {
                    outputs = Some(flake::call_flake(&ev, &locked).ok()?);
                }
                let names = attr_names(&ev, outputs.as_ref().unwrap(), path).unwrap_or_default();
                if let Some(c) = &cache {
                    c.put(serde_json::Value::Array(
                        names
                            .iter()
                            .cloned()
                            .map(serde_json::Value::String)
                            .collect(),
                    ));
                }
                names
            }
        };
        for n in names.iter().filter(|n| n.starts_with(prefix)) {
            let quoted = if n
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "_-'".contains(c))
            {
                n.clone()
            } else {
                format!("\"{n}\"")
            };
            out.push(format!("{r}#{parent}{quoted}"));
        }
    }
    out.sort();
    out.dedup();
    Some(out)
}

/// The names of the attribute set at `path` (dot separated) in `v`.
fn attr_names(ev: &cranix_eval::Eval, v: &Value, path: &str) -> cranix_eval::R<Vec<String>> {
    let mut v = ev.force(v)?;
    for k in crate::flake_cmd::parse_attr_path(path) {
        let Value::Attrs(a) = &v else {
            return Ok(Vec::new());
        };
        let Some(x) = a.get(&Sym::new(&k)) else {
            return Ok(Vec::new());
        };
        v = ev.force(&x)?;
    }
    match &v {
        Value::Attrs(a) => Ok(a.iter().map(|(k, _)| k.as_str().to_string()).collect()),
        _ => Ok(Vec::new()),
    }
}

const BASH: &str = r#"# cranix completion for bash: eval "$(cranix completion bash)"
_cranix_complete() {
    local -a words out
    local line=${COMP_LINE:0:COMP_POINT} cur kind w IFS=$' \t\n'
    read -ra words <<< "$line"
    [[ $line =~ [[:space:]]$ ]] && words+=("")
    cur=${words[${#words[@]}-1]}
    IFS=$'\n'
    out=($(NIX_GET_COMPLETIONS=$((${#words[@]} - 1)) "${words[@]}" 2>/dev/null))
    kind=${out[0]}
    COMPREPLY=()
    # Bash replaces only the part of the word after the last break
    # character, such as ':' in 'github:owner/repo#x'.
    local brk=${cur%"${cur##*[$COMP_WORDBREAKS]}"}
    for w in "${out[@]:1}"; do
        COMPREPLY+=("${w#"$brk"}")
    done
    case $kind in
        attrs) compopt -o nospace 2>/dev/null ;;
        filenames)
            compopt -o filenames 2>/dev/null
            COMPREPLY+=($(compgen -f -- "${COMP_WORDS[COMP_CWORD]}"))
            ;;
    esac
}
complete -F _cranix_complete cranix cx nix
_cranix_installer_complete() {
    COMPREPLY=($(compgen -W "install upgrade uninstall --dry-run --yes --root --platform --package --closure --cranix --build-users --systemd-unit-dir --apfs-container --help --version" -- "${COMP_WORDS[COMP_CWORD]}"))
}
complete -F _cranix_installer_complete cranix-installer
"#;

const ZSH: &str = r#"#compdef cranix cx nix cranix-installer
# cranix completion for zsh: source <(cranix completion zsh)
_cranix() {
    if [[ $words[1] == cranix-installer ]]; then
        compadd -- install upgrade uninstall --dry-run --yes --root --platform --package --closure --cranix --build-users --systemd-unit-dir --apfs-container --help --version
        return
    fi
    local -a out
    local IFS=$'\n'
    out=($(NIX_GET_COMPLETIONS=$((CURRENT - 1)) "${(@)words[1,CURRENT]}" 2>/dev/null))
    case $out[1] in
        attrs) compadd -Q -S '' -- "${(@)out[2,-1]}" ;;
        filenames) compadd -Q -- "${(@)out[2,-1]}"; _files ;;
        *) compadd -Q -- "${(@)out[2,-1]}" ;;
    esac
}
if (( $+functions[compdef] )); then
    compdef _cranix cranix cx nix cranix-installer
fi
"#;

const FISH: &str = r#"# cranix completion for fish: cranix completion fish | source
function __cranix_complete
    set -l tokens (commandline -opc) (commandline -ct)
    set -l out (env NIX_GET_COMPLETIONS=(math (count $tokens) - 1) $tokens 2>/dev/null)
    test (count $out) -gt 0; or return
    if test "$out[1]" = filenames
        __fish_complete_path (commandline -ct)
    end
    printf '%s\n' $out[2..-1]
end
complete -c cranix -f -a '(__cranix_complete)'
complete -c cx -f -a '(__cranix_complete)'
complete -c nix -f -a '(__cranix_complete)'
complete -c cranix-installer -f -a 'install upgrade uninstall --dry-run --yes --root --platform --package --closure --cranix --build-users --systemd-unit-dir --apfs-container --help --version'
"#;

#[cfg(test)]
mod tests {
    use super::*;

    fn words(s: &str) -> Vec<String> {
        let mut v: Vec<String> = s.split(' ').map(String::from).collect();
        if s.is_empty() {
            v = vec![String::new()];
        }
        v
    }

    fn cands(s: &str) -> Vec<String> {
        complete(&words(s)).words
    }

    #[test]
    fn commands_and_subcommands() {
        assert_eq!(cands("fl"), ["flake"]);
        assert!(cands("flake l").contains(&"lock".to_string()));
        assert_eq!(cands("store path"), ["path-from-hash-part", "path-info"]);
        assert_eq!(cands("key gen"), ["generate-secret"]);
        assert_eq!(cands("realisation "), ["info"]);
        assert_eq!(cands("--store /x st"), ["store"]);
    }

    #[test]
    fn options() {
        assert_eq!(cands("--show-t"), ["--show-trace"]);
        assert_eq!(cands("build --log-format t"), ["tree"]);
        assert!(cands("build --no-l").contains(&"--no-link".to_string()));
        assert!(cands("eval --imp").contains(&"--impure".to_string()));
        assert!(!cands("hash path --imp").contains(&"--impure".to_string()));
        assert!(cands("build --sand").contains(&"--sandbox".to_string()));
        assert!(cands("--no-sand").contains(&"--no-sandbox".to_string()));
    }

    #[test]
    fn settings() {
        assert_eq!(cands("--option sandbox-f"), ["sandbox-fallback"]);
        assert_eq!(cands("--option sandbox "), ["true", "false", "relaxed"]);
        assert_eq!(cands("build --option sandbox r"), ["relaxed"]);
        assert_eq!(cands("--option substituters "), Vec::<String>::new());
        assert_eq!(cands("hash convert --to n"), ["nix32"]);
        assert_eq!(cands("completion z"), ["zsh"]);
        assert_eq!(cands("vuln-scan --fail-on a"), ["any"]);
    }

    #[test]
    fn errors_are_silent() {
        assert_eq!(complete(&words("frobnicate ")), Completions::default());
        assert_eq!(complete(&words("--option")).kind, "normal");
        assert_eq!(cands("eval --expr "), Vec::<String>::new());
    }

    #[test]
    fn files() {
        assert_eq!(complete(&words("hash file ")).kind, "filenames");
        assert_eq!(complete(&words("build -o ")).kind, "filenames");
        assert_eq!(complete(&words("run nixpkgs#hello -- ")).kind, "filenames");
    }

    #[test]
    fn store_paths_from_store() {
        let root =
            std::env::temp_dir().join(format!("cranix-completion-store-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("store/aaaa-hello")).unwrap();
        std::fs::create_dir_all(root.join("store/bbbb-world")).unwrap();
        let real = root.join("store").canonicalize().unwrap();
        let w = vec![
            "--store".into(),
            root.to_string_lossy().into_owned(),
            "store".into(),
            "path-info".into(),
            format!("{}/a", real.display()),
        ];
        assert_eq!(
            complete(&w).words,
            [format!("{}/aaaa-hello", real.display())]
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Every option and command in the table appears in the usage text, so
    /// the table does not invent what the parser lacks.
    #[test]
    fn table_matches_usage() {
        fn walk(c: &Cmd, out: &mut Vec<&'static str>) {
            out.push(c.name);
            for o in c.opts {
                out.extend(o.names.iter().filter(|n| n.starts_with("--")));
            }
            for s in c.subs {
                walk(s, out);
            }
        }
        let mut names = Vec::new();
        for c in COMMANDS {
            walk(c, &mut names);
        }
        // Options handled by the parser but not spelled out in the usage.
        let unlisted = [
            "completion",
            "info",
            "--older-than",
            "--regex",
            "--all",
            "--priority",
            "--set-flag",
            "--status",
            "--query",
            "--upgrade",
            "--uninstall",
            "--install",
            "--preserve-installed",
            "--remove-all",
            "--attr-path",
            "--installed",
            "--available",
            "--file",
            "--nix32",
            "--out",
            "man",
            "--base64",
            "--command",
            "--cores",
            "--raw",
            "--rebuild",
            "--print-build-logs",
            "--keep-failed",
            "--max-jobs",
            "--out-link",
            "--attr",
            "--recursive",
            "--key-file",
            "--no-check-sigs",
            "--output",
            "--no-fetch-deps",
            "--db",
            "--no-nvd",
            "--nvd-years",
            "--ecosystems",
            "--no-kev",
            "--no-epss",
            "--kev",
            "--epss",
            "--all-systems",
            "--legacy",
            "--no-build",
            "--flake",
            "--template",
            "--write",
            "--registry",
            "--no-link",
        ];
        for n in names {
            assert!(
                crate::USAGE.contains(n) || unlisted.contains(&n),
                "{n} is in the completion table but not in the usage"
            );
        }
    }
}
