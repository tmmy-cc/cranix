# cranix, Nix, Lix and Snix

Four implementations of the same model: a lazy, pure language that produces
store derivations, and a content-addressed store that realises them. They
agree on the externally visible formats (store path fingerprints, ATerm
`.drv` files, NAR) and differ in architecture, scope and goals.

* **Nix** (CppNix): the reference implementation started by Eelco Dolstra,
  developed by the NixOS project. C++.
* **Lix**: a community fork of CppNix 2.18 started in 2024. C++, governed
  independently, aiming to stay a drop-in replacement while improving
  correctness, error messages and the build system, with Rust adopted
  incrementally.
* **Snix**: a 2025 fork of TVL's Tvix, a from-scratch Rust reimplementation
  split into independent services (evaluator, content-addressed store,
  builder) that talk over gRPC.
* **cranix**: this repository. A from-scratch Rust implementation of the
  evaluator, derivations and a local store with a builder, packaged as one
  CLI over four library crates.

The descriptions of Nix, Lix and Snix reflect their public designs as of
late 2025; they are summaries, not measurements, except where the
benchmark section says otherwise.

## Target version and compatibility policy

cranix has a single target: Nix 2.35.6. It follows that release alone, as
Nix itself has one current version at a time, and it has one set of
formats in and out:

* **Writes:** only the formats of Nix 2.35.6. A store or cache cranix
  writes is one that Nix 2.35.6 reads; there is no mode that writes the
  formats of an earlier Nix.
* **Reads:** older data where cranix supports it, which for each format is
  the data Nix 2.35.6 itself still reads. The remaining readers are
  tracked in [#181](https://github.com/tmmy-cc/cranix/issues/181).

The formats that differ between the releases are not switchable. Two
mechanisms differ in kind:

* The worker protocol negotiates: it serves clients from protocol 1.23 up
  and exchanges the protocol features of 2.35.6, so a Nix 2.24 client or a
  current one talks to a cranix daemon.
* The on-disk and on-cache formats are not negotiated; they are the 2.35.6
  formats here, including the SQLite schema version and the layout of
  realisations in the database and in binary caches. Nix 2.35.6 upgrades
  the database of an older store in place.

`builtins.nixVersion`, the daemon handshake and `nix --version` name the
target release and are updated together when it changes.

## At a glance

|                        | Nix 2.35.6                  | Lix                          | Snix                                   | cranix                                   |
|------------------------|-----------------------------|------------------------------|----------------------------------------|-----------------------------------------|
| Language               | C++                         | C++, gradual Rust            | Rust                                   | Rust                                    |
| Lineage                | original                    | fork of CppNix 2.18          | fork of Tvix (clean-room)              | clean-room                              |
| Evaluator              | AST interpreter             | AST interpreter (CppNix)     | compiler to bytecode + VM              | compiler to resolved IR + tree walker   |
| Variable binding       | static (level, displacement)| static                       | static, upvalue capture                | static (depth, slot); `with` dynamic    |
| Memory management      | Boehm GC                    | Boehm GC                     | reference counting                     | reference counting, cycles live until exit |
| I/O during evaluation  | synchronous                 | synchronous                  | VM suspends into async I/O             | synchronous                             |
| Store model            | `/nix/store` + SQLite DB    | same as Nix                  | BLAKE3 Merkle DAG (castore) + PathInfo service; NARs computed on demand | `/nix/store` layout + Nix's SQLite DB |
| Store backends         | local, daemon, binary caches, SSH, S3 | same as Nix          | pluggable (memory, files, object storage, gRPC) | local, daemon, `file://`/`http(s)://`/`s3://` binary caches, GitLab and GitHub package registries, SSH |
| Daemon protocol        | yes                         | yes, compatible              | partial (via `nix-compat`)             | yes, compatible (server and client, 1.38) |
| Builder                | goal/worker state machine, sandbox | same, sandbox             | separate build service (OCI / bubblewrap) | thread-pool scheduler, sandbox (macOS `sandbox-exec`, Linux namespaces), remote builders |
| Substituters / caches  | yes, signed                 | yes                          | yes (serves and consumes NAR/narinfo)  | yes, signed                             |
| Signing keys           | files                       | files                        | files                                  | files, PKCS#11 tokens, remote signer over SSH or a socket |
| Profiles               | `nix-env`, `nix profile`    | same as Nix                  | no                                     | `nix-env`, `profile`; profiles shared with Nix, Nix's default profile and `~/.nix-defexpr` |
| Fetchers               | `file`, `tarball`, `path`, Git, Mercurial, GitHub, GitLab, SourceHut | same as Nix | partial                         | same as Nix, with the same store paths and lock entries |
| Git hashing            | experimental (`git-hashing`); building such derivations fails in 2.35.6 | no (forked before it) | no | `git-hashing`: store paths, content addresses and builds |
| Flakes                 | experimental                | experimental                 | no                                     | yes, lock files compatible with Nix     |
| Configuration          | `nix.conf`, `NIX_CONFIG`, flags | same as Nix              | own options                            | Nix's files and flags, then `cranix.conf` and `CRANIX_CONFIG` |
| Shell completion       | bash, zsh, fish             | same as Nix                  | no                                     | bash, zsh, fish, same `NIX_GET_COMPLETIONS` protocol |
| Drop-in for `nix`      | —                           | yes                          | no (toolkit)                           | yes for the commands it has: one binary under the `nix`, `nix-*` names |
| Installer              | multi-user, Linux and macOS | multi-user, Linux and macOS  | no                                     | multi-user, Linux and macOS; upgrades Nix or Lix in place; uninstall from a receipt |
| nixpkgs `drvPath` parity | reference                 | yes                          | yes for large parts of nixpkgs         | yes for tested attributes (`hello`, `python3`, `git`) |

## Nix

The reference. One C++ code base holds the language, the store abstraction
with many backends (local SQLite-backed store, daemon, SSH, HTTP/S3 binary
caches), the build loop with platform sandboxes, substitution with
signatures, flakes and the fetchers. The evaluator parses with Bison/Flex
into an AST, binds variables statically and interprets the tree; values are
allocated with the Boehm conservative GC, which makes sharing cheap and frees
cycles, at the cost of a GC that scans the whole heap and global mutable
evaluator state. Its strength is completeness: every feature the ecosystem
relies on exists here first.

## Lix

Lix keeps CppNix's architecture and its compatibility promise (same
daemon protocol, same CLI, same store) and concentrates on the qualities of
that code base: the Meson build, error messages and REPL usability,
removing or deprecating misfeatures, a rewritten parser, test coverage, and
a stated intention to move components to Rust step by step. Choosing Lix is
a governance and quality decision more than a technical one; its evaluator
and store behave like Nix's.

## Snix

Snix is the most radical redesign. Each concern is its own crate and
service:

* `snix-eval` compiles Nix to bytecode for a VM whose execution can suspend,
  so builtins that need I/O (importing, reading files, adding paths) are
  served asynchronously by whatever store sits behind them.
* `snix-castore` stores file trees as a Merkle DAG of BLAKE3-addressed
  blobs and directories, deduplicating across store paths and making the
  store mountable through FUSE or virtiofs.
* `snix-store` maps Nix store paths to castore roots and produces NARs and
  narinfos on demand, so it can sit behind or act as a binary cache.
* `snix-build` runs builds behind a protocol, using OCI runtimes or
  bubblewrap.
* `nix-compat` implements the Nix wire formats (store paths, NAR, narinfo,
  derivations, parts of the daemon protocol) and is usable on its own.

The payoff is composability (an evaluator that can run against a remote
store, a store that is not a directory) and a modern async Rust stack. The
cost is that Snix is a toolkit rather than a replacement for the `nix`
command, and the service boundaries add machinery that a single-machine user
does not need.

## cranix

cranix takes Snix's starting point (a Rust implementation written against
Nix's observable behaviour, with the formats in a reusable crate) but keeps
Nix's single-process, single-machine shape:

* `cranix-core` plays the role of `nix-compat`: hashes, nix-base32, store
  path fingerprints, NAR streaming, ATerm and `hashDerivationModulo`, with no
  file system or evaluator dependencies.
* The evaluator compiles the syntax tree to an IR with resolved slots and
  leaked `&'static` nodes, so thunks are two words and need no reference
  counting of code. It walks that IR directly instead of interpreting
  bytecode, which keeps the implementation short (7.8k lines for parser,
  compiler, evaluator and builtins) and the call stack readable in error
  traces.
* Values are reference counted and 16 bytes wide; a thunk is 40 bytes.
  There is no tracing GC and no global evaluator state; cycles created by
  `rec`/`let` stay alive until the process exits.
* `a // b` with a small `b` on a large `a` is stored as a layer over the
  shared `a`, so overlays and bootstrap stages do not copy the package
  set. `mapAttrs` results are thunks holding the shared function, the
  attribute's interned symbol and its value, with no per-attribute closure
  or name string.
* The store separates the logical store directory from where objects live.
  The default is a chroot-style store in the user's home that produces real
  `/nix/store` paths without root, and that reads objects missing from it
  from the host's `/nix/store`. Every store keeps its metadata in Nix's
  SQLite database in Nix's schema, created when the store is new, with
  Nix's locking, GC roots and temporary roots, so cranix and Nix work on
  the same store at once without a daemon.
* The builder is a ready-queue scheduler over a scoped thread pool; it
  implements the parts of the builder environment that nixpkgs relies on
  (`passAsFile`, structured attributes as JSON, `impureEnvVars`),
  reference scanning, content-addressed and impure derivations, the build
  sandbox and remote builders (tested against a real builder over
  `ssh-ng://` and `ssh://`). A daemon speaks Nix's worker protocol, so
  Nix clients can use a cranix store and cranix can use a Nix daemon. The
  daemon substitutes from its binary caches with signature checks, builds
  under its own sandbox settings, and records and serves realisations, so
  real Nix builds content-addressed derivations through it with the same
  paths as in a Nix store.
* One settings value, read from the same files and in the same order as
  Nix (`nix.conf`, `NIX_CONFIG`, `--option`, `--NAME`/`--no-NAME`/`--extra-NAME`),
  configures the builder, substitution, fetchers, experimental features,
  remote builders and the daemon.
* Substitution fetches whole closures from `file://` and `https://` binary
  caches before building, checking signatures and streaming hashes, and
  remembers lookups on disk with Nix's TTLs (one file per path, where Nix
  uses SQLite); `copy --to` writes caches that Nix reads, over `PUT` for
  HTTP, with NARs compressed like cache.nixos.org's, together with the
  signed realisations of content-addressed outputs, which substitution
  checks against `trusted-public-keys`.
* `s3://` caches read and write AWS S3 and S3 compatible stores with
  Nix's parameters and credential sources, signed with AWS signature
  version 4 by cranix itself instead of the AWS SDK, with multipart uploads
  for large NARs.
* The package registry of a GitLab or GitHub project is a binary cache
  (`gitlab://`, `github://`), with separate read and write tokens and NARs
  grouped into registry packages by hash, by name or by release;
  `cache serve` exposes such a cache over plain HTTP for Nix.
* `upload-to` uploads each output while later builds run, closure by
  closure, so the cache stays complete even when a build stops half way;
  Nix uploads after the build with `nix copy` or a `post-build-hook`.
* `--log-format tree` is a built-in progress display in the manner of
  nix-output-monitor: builds along the derivation graph with timers and
  log tails, transfers with rates, and a summary. `--log-format
  internal-json` writes the activity stream of Nix, which `nom --json`
  reads; substitutions and uploads report as `copyPath` activities, and a
  daemon forwards its activities to the client.
* `copy` and uploads take filters by path type, download host, name and
  class (`system`, `test`), spreading name matches to everything built
  from them, so a shared cache can hold the generic builds of a system
  image without its configuration; `copy --dry-run` explains each choice.
* A flake packages cranix for the four Nix systems with NixOS and
  nix-darwin modules (`services.cranix`) that make it a system's Nix: the
  `nix-*` names dispatch to cranix, `nix-daemon` runs its daemon under
  systemd socket activation, and it registers paths in Nix's database, so
  a system can switch over and back without moving registrations
  (`store load-db`/`dump-db` move registrations between stores). Garbage
  collection there keeps what Nix's roots in `/nix/var/nix/gcroots` keep.
  The daemon builds as the `nixbld` users.
* The `nix`, `nix-*` names are links to the cranix binary, which maps
  Nix's command line by the name it is called by, so scripts, direnv's
  `use flake` (also through nix-direnv), home-manager and `nixos-rebuild`
  run cranix unchanged. `nix --version` prints `nix (cranix, compatible
  with Nix 2.35) 2.35.6`, as Lix names itself, so version checks see the
  Nix release cranix follows. `nix-channel`, `nix-collect-garbage -d`,
  `nix-shell` with packages or a file, `nix-store --realise` of a
  derivation and `nix repl` work; the repl has no debugger.
* `cranix-installer` installs cranix as a system's Nix on Linux and macOS
  (build users, `/nix` or an APFS volume, the daemon under systemd or
  launchd, `nix.conf`, a shell hook), or upgrades a Nix or Lix install in
  place, keeping the store, its database, profiles and GC roots. Every
  change goes into a receipt with what reverting it needs, and
  `uninstall` reverts exactly those changes; Nix's own installer has no
  uninstall command and documents the steps by hand. `--dry-run` prints the plan and `--root`
  runs against a fake root.
* `cranix sbom` writes deterministic CycloneDX 1.6 and SPDX 2.3 SBOMs of a
  package or NixOS system from its runtime closure or build graph, with
  licences from `meta`, ecosystem purls, the crates and Go modules its
  derivations vendor, and optionally what Go and Rust binaries record; Nix
  has no SBOM command.
* `cranix vuln-scan` checks such an SBOM against OSV and NVD data cached
  locally, with OpenVEX assessments and exit codes for CI.
* `cranix provenance` writes deterministic in-toto statements with SLSA
  Provenance v1 predicates for the outputs of a build (derivation, inputs by
  NAR hash, builder, sandbox settings, time limits), signs them as DSSE
  envelopes with the keys of `secret-key-files`, stores them beside the
  narinfo in a binary cache and verifies them; Nix has no provenance
  command.
* Signing keys can live on a PKCS#11 token (RFC 7512 URIs in
  `secret-key-files`, Ed25519 on Nitrokey 3, YubiKey 5.7+ or SoftHSM) or
  behind `cranix signer serve` on another host, which signs batched
  fingerprints over SSH or a Unix socket only for paths whose NAR it hashed
  itself or whose provenance a trusted builder signed, with a rate limit
  and an append-only audit log. Every signer also signs realisations,
  provenance and cosign signatures of pushed OCI manifests. Nix reads
  secret keys from files only.
* `cranix source-archive` bundles the downloads and local sources of a
  build graph, and with `--drvs` its derivations, into a directory, a
  tarball or any binary cache (`file://`, `s3://`, `gitlab://`, `github://`), with
  an index of source, URL, hash and licence. It fetches only fixed-output
  derivations, lists sources it cannot fetch and then exits non-zero; the
  bundle restores with `copy --from` and rebuilds offline. Nix has no such
  command; `nix flake archive` copies only flake inputs.
* Language and user-experience changes in the spirit of Lix, none of which
  changes an evaluation result or a store path:
  * `deprecation-warnings` and `deprecation-errors` warn about or reject
    URL literals, `__curPos`, `__overrides` and `let { … }` (Lix's names
    `url-literals`, `cur-pos`, `rec-set-overrides`, `ancient-let`), and
    `rec-shadowing`, which neither Nix nor Lix has, about a binding of a
    `rec { }` set that an inner `let`, function argument or `rec` set
    hides, or that a name inside a `with` within the set resolves to. Both
    are empty by default, so cranix accepts these silently, as Nix does;
    Lix rejects some of them by default. With either set, parsed files
    skip the syntax tree cache so every warning is seen.
  * `nix repl` completes variables, attribute paths and commands with Tab,
    keeps a history in `$XDG_STATE_HOME/cranix/repl-history` and has
    `:doc` for builtins, with the documentation text of Nix 2.35.6, and
    for functions and attributes with a doc comment, and
    `:edit`, which opens a path or a package's `meta.position` in
    `$EDITOR` and then reads every file again, as Nix 2.35.6 does.
  * `nix repl` prints values with the layout and the colours of Nix
    2.35.6: nested sets and lists as `{ ... }` and `[ ... ]`, and all of
    them with `:p`. It takes a file as an argument, for which Nix wants
    `--file`, and suggests close names after an error. Tables in the text
    of `:doc` are shown as they are written.
  * `NO_COLOR` turns off the bold labels of `nix flake metadata` and the
    colours of `nix flake show`, which Nix 2.35.6 writes regardless.
  * Errors show the source lines and suggest close names ("Did you mean
    …?") for missing attributes, undefined variables and unexpected
    function arguments, as Nix 2.35.6 and Lix do.
* `cranix build --check` rebuilds present outputs and compares them, as
  `nix build --rebuild` does, and names each differing file with its first
  differing line, where Nix reports only that the output is not
  deterministic.

### Measured against Nix 2.35.6 and Snix

Evaluation of `(import <nixpkgs> {}).<attr>.drvPath` on an Apple M-series
machine (aarch64-darwin), the nixpkgs the flake pins, `.drv` files already
present. Times are the best of three runs, memory the median peak RSS of
those runs. Nix, Snix and cranix (tree walker and VM) print the same paths
for all four rows. Snix is `snix-eval` at the revision whose language
tests `tests/langtest.py` runs, with its default in-memory stores; it
reads nixpkgs into its content-addressed store first, which is part of
its time.

| Attribute | Nix 2.35.6 | Snix | cranix, cache off | cranix, cold cache | cranix, warm cache |
|-----------|-----------:|-----:|------------------:|-------------------:|-------------------:|
| `hello`   | 0.26 s, 122 MiB | 0.98 s, 534 MiB | 0.30 s, 115 MiB | 0.36 s | 0.25 s, 117 MiB |
| `python3` | 0.24 s, 123 MiB | 1.00 s, 538 MiB | 0.30 s, 116 MiB | 0.39 s | 0.26 s, 119 MiB |
| `git`     | 0.34 s, 165 MiB | 1.37 s, 705 MiB | 0.44 s, 168 MiB | 0.55 s | 0.40 s, 171 MiB |
| NixOS `toplevel` | 1.72 s, 608 MiB | 9.98 s, 2693 MiB | 2.86 s, 1035 MiB | 3.10 s | 2.52 s, 1018 MiB |

The cache columns refer to the on-disk cache of parsed files
(`CRANIX_AST_CACHE=0` turns it off; a cold run fills it, a warm run reads
it). The NixOS row evaluates `config.system.build.toplevel.drvPath` of a
minimal `x86_64-linux` configuration through `<nixpkgs/nixos>`. The Snix
row is from the last measurement against nixpkgs 24.11pre; it runs on its
own eval, so the ratios to Nix hold, the absolute times move with the
nixpkgs release.

The Nix column is the reference binary, which links Nix's own shared
libraries and the Boehm GC of that build; this machine's binary is not
linked against mimalloc. cranix evaluates a single package attribute in
15% to 29% longer uncached and 4% faster to 18% longer with its parse
cache warm (6% less to 4% more on them). The NixOS
evaluation takes 66% longer uncached and 47% longer warm, and needs 70%
(67% warm) more memory, since reference counting does not reclaim the
cycles that the module system's fixpoints create. Snix, from the
measurement above, takes 3.8 to 5.8 times as long as Nix and uses about
4.3 to 4.4 times its memory. Later
measurements on a newer nixpkgs, with Lix and with every derivation of
`haskellPackages`, are in the
[Profiling](../README.md#profiling) section of the README. There a warm
cranix needs 23% more time and memory than Nix for the NixOS system, and
12% more time and 18% more memory for `haskellPackages`; it needs less
memory than Lix for the latter. Snix was not measured again. Evaluation
speed is tracked in [#220](https://github.com/tmmy-cc/cranix/issues/220).

**Where the time goes.** Sampling profiles (samply at 4 kHz, CPU time of
all threads, parse cache off), attributed by the innermost cranix function
of each sample:

| Share of CPU time            | `hello` | `python3` | NixOS | `flake check` | NixOS, VM |
|------------------------------|--------:|----------:|------:|--------------:|----------:|
| allocation, copies, freeing  | 38%     | 40%       | 42%   | 43%           | 43%       |
| system calls (file reads, page faults) | 20% | 15% | 11%  | 11%           | 11%       |
| derivation hashing           | 10%     | 11%       | 7%    | 9%            | 7%        |
| parsing                      | 9%      | 9%        | 10%   | 8%            | 9%        |
| dispatch (walker or VM)      | 8%      | 9%        | 13%   | 12%           | 15%       |
| attribute set operations     | 7%      | 7%        | 6%    | 6%            | 4%        |
| thunks and forcing           | 4%      | 5%        | 7%    | 6%            | 6%        |
| compile pass                 | 3%      | 3%        | 3%    | 3%            | 3%        |
| builtins, strings            | 1%      | 1%        | 1%    | 1%            | 1%        |
| building VM chunks           | –       | –         | –     | –             | 0.2%      |

Counting the frames below the parser as well, parsing is 17–19% of every
workload, which is what the warm cache saves. `flake check` is the check
of a flake with `hello`, `python3` and `git` as packages, one check and
one NixOS configuration.

**The bytecode VM.** `CRANIX_EVAL=vm` runs a bytecode VM beside the tree
walker. It compiles each thunk body, lambda body and file on first use into
a flat chunk of ops on a value stack, reuses the tree walker's operations,
and records error frames as regions over the ops, so results, errors and
traces are identical. Attribute selections carry an inline cache: the
index at which the key was found last time, tried before searching. It
hits 58% of lookups for `hello` and 75% for NixOS, but lookups are only a
few percent of the time, so it does not make up for the stack moves. With
a warm parse cache:

| Attribute        | Tree walker      | VM               |
|------------------|-----------------:|-----------------:|
| `hello`          | 0.25 s, 117 MiB  | 0.26 s, 125 MiB  |
| `python3`        | 0.26 s, 119 MiB  | 0.28 s, 126 MiB  |
| `git`            | 0.40 s, 171 MiB  | 0.47 s, 179 MiB  |
| NixOS `toplevel` | 2.52 s, 1018 MiB | 2.60 s, 1063 MiB |
| `flake check`    | 0.39 s, 171 MiB  | 0.41 s, 180 MiB  |

The VM is 3% to 18% slower and uses 4% to 7% more memory, so the tree walker
stays the default. Dispatch is 8–13% of the time, below the 20% at which a
VM would pay off, and the VM moves values through its stack where the
walker returns them in registers, which adds reference-count traffic. Its
chunks are not cached on disk: building them is 0.2% of the time, and they
point into the syntax trees that the parse cache already restores. A JIT
is not planned: the VM's own loop is 7% of the NixOS run, no small set of
functions dominates, and allocation, system calls and hashing, which a
JIT would not change, take two thirds of the time.

**Flake evaluation cache.** Flake installables and `flake check` cache
their results per locked flake. `eval --raw nixpkgs#<attr>.drvPath` and
`flake check --no-build` of the flake above, best of three. The cache
is cleared between the runs of the uncached column, since cranix fills it
even with `--no-eval-cache`.

| Command   | Nix 2.35.6 | cranix, `--no-eval-cache` | cranix, cache hit |
|-----------|-----------:|--------------------------:|------------------:|
| `hello`   | 1.98 s, 126 MiB | 0.29 s, 119 MiB | < 5 ms, 8 MiB |
| `python3` | 2.07 s, 128 MiB | 0.25 s, 120 MiB | < 5 ms, 8 MiB |
| `git`     | 2.27 s, 170 MiB | 0.40 s, 171 MiB | < 5 ms, 8 MiB |
| `flake check` | 2.09 s, 169 MiB | 0.39 s, 171 MiB | < 5 ms, 8 MiB |

Nix's evaluation cache does not cover the final value of `nix eval` or
`nix flake check`, so its times are the same with and without
`--no-eval-cache`. Unlocked flakes, dirty trees and `--impure` are never
cached. These changes left the uncached path as it was: with the cache
off, the tree walker took 0.31, 0.32, 0.43 and 2.18 s with the same peak
memory before them, and 0.31, 0.32, 0.43 and 2.15 s after.

Completion of attribute paths keeps the attribute names in the same cache.
`NIX_GET_COMPLETIONS=2 eval nixpkgs#he`, 89 candidates from both:

| | Nix 2.35.6 | cranix, first time | cranix, cached |
|-|-----------:|-------------------:|---------------:|
| `nixpkgs#he` | 0.03 s | 0.31 s | 0.007 s |

### Choosing between them

* Running NixOS or a production fleet: cranix is built for this. It is a
  drop-in `nix.package` with a NixOS module and daemon, it is compatible with
  Nix's store, profiles, lock files and binary caches, and its differential
  test suites pin its behaviour to the output of Nix 2.35.6. Production
  readiness
  is tracked in [#37](https://github.com/tmmy-cc/cranix/issues/37): CI with
  NixOS VM tests, nixpkgs-wide `drvPath` parity, a hardened daemon and
  sandbox, and soak tests. Until that lands, keep Nix or Lix available as a
  fallback; switching back is one `nix.package` change.
* Building infrastructure out of Nix concepts (remote evaluation, alternative
  store backends, a deduplicating content-addressed store, serving caches):
  Snix.
* Embedding Nix evaluation or derivation handling in a Rust program: cranix,
  whose crates can be used as libraries.