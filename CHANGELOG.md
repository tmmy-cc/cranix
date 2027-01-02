# Changelog

All notable changes to cranix are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and cranix uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). Each release
names the Nix release it is compatible with.

## [Unreleased]

### Added

- `cranix sbom --profile bsi` writes the data fields that the guideline BSI TR-03183-2 requires, among them the executable files and archives of each package with their SHA-512. The property `cranix:incomplete` tells why the dependencies of a component are incomplete. `cranix sbom check` names the fields that an SBOM of any tool lacks, `--write-vex` writes the vulnerabilities that patches fix as OpenVEX, and `cranix cra release` takes the profile too
- `cranix sbom` lists the modules that a package has from npm, pnpm, Yarn, Bun, NuGet, Maven, Gradle, Composer, Mix and Zig, as it does those of Cargo and Go. `vuln-db update` also downloads the advisories for NuGet, Maven, Packagist and Hex, and `vuln-scan` matches them by the version rules of these ecosystems
- `cranix sbom --format spdx3` writes SPDX 3.0.1, also with `--profile bsi`, and `cranix sbom check` reads it. With `--sources`, the document lists the source files that the compilers read, which `sbom-cve-check` uses to leave out vulnerabilities in code that was not compiled
- `cranix sbom --merge` keeps the licences, creators, hashes and inner components of the merged documents. It kept only names, versions and identifiers
- `cranix cra release --artifact` records the digests of shipped files, such as images, and refuses an image that is not built from the released system. `cra find` names the releases that have a file, and `cra verify --artifact` checks it. `--part` adds packages that the system does not refer to, such as a boot loader, also to `cranix sbom`, and `cra release` takes `--merge`
- `cranix cra diff` compares two kept releases by scans with the same database: the vulnerabilities that an update fixes, those that are gone for another reason such as an assessment, new ones, and the changed components and patches
- `cranix cra record` signs when a manufacturer became aware of an exploitation, what was decided and why, what was submitted, and when a fix was available. Each record names the one before, `cra report` takes its times from them, and `cra verify` checks them
- `cranix cra advisory` writes security advisories for users as CSAF 2.0 documents from the kept releases, as drafts until a person has written the missing texts. `--vex` also reads the CSAF documents of suppliers
- The OpenVEX documents of `vuln-scan` and `sbom` name the package URL as well, by which other tools find the product. `docs/sbom-tools.md` compares what grype and sbom-cve-check find in SBOMs of cranix

## [0.5.1] - 2027-01-02

cranix 0.5.1 targets Nix 2.35.6, as 0.5.0 does. It finds and repairs paths
that a cache replaced under 0.4.0 or earlier.

**Check the store once after the upgrade** if it ever took paths from a cache
that you do not trust fully:

- First, `cranix store verify --all --no-trust` names the paths that are damaged or were replaced.
- Then `cranix store repair PATH`, as root or a trusted user, replaces such a path from a cache or by a build of its deriver. If neither is there, as for many sources, it fails: delete the path and what refers to it, and evaluate or fetch it again.
- Packages that were built on this machine from a replaced path pass the check, but keep what came from it. Delete them and build them again. `cranix build --rebuild` shows whether one differs.

**From 0.4.0 or earlier, do not uninstall first**, as the old installer asks:
after a fresh install that deletes `/nix` with every package and profile in
it. Run `curl -sSfL https://cranix.cc/install.sh | sh -s -- upgrade` instead.
On NixOS and nix-darwin, update the flake input.

### Security

- `store verify`, `nix-store --verify --check-contents` and `nix-store --verify-path` compare the contents of content-addressed paths with their address. A path whose contents a cache replaced under 0.4.0 or earlier passed as intact after an upgrade. `cranix store verify --all --no-trust` finds such paths, and `cranix store repair PATH` replaces them from a cache or by a build of their deriver, if there is one

### Fixed

- A repair fails when the path is still damaged after the build of its deriver. It reported success. One path that cannot be repaired no longer keeps the others from it, and no repair builds from paths or derivations that are damaged
- Git hashes of files whose names differ only in case are right on macOS, and two files that stand for the same name are an error

## [0.5.0] - 2027-01-02

cranix 0.5.0 targets Nix 2.35.6, as 0.4.0 does. It fixes security problems
of all earlier releases, so an upgrade is advised.

**Upgrade with the installer of this release.** The one of 0.4.0 and before
asks for an uninstall first. Do not do that: after a fresh install it deletes
`/nix` with every package and profile in it. Run
`curl -sSfL https://cranix.cc/install.sh | sh -s -- upgrade` instead, which
keeps them. On NixOS and nix-darwin, update the flake input.

### Security

- A path from a cache that needs no signature because of its content address is compared with that address, also by `store repair`. A cache could replace the contents of sources and other content-addressed paths without a trusted key. All releases up to 0.4.0 are affected
- Evaluating or building a flake in a local Git repository no longer runs programs that the configuration of the repository names, as monitor, filter, pager or hook, and the same goes for Mercurial. An unpacked archive could have brought such a configuration. All releases up to 0.4.0 are affected. As in Nix, filters that the configuration of the repository or an `includeIf` for its place names, such as those of `git-crypt`, do not take part, so a changed file of theirs makes the tree dirty. A partial clone no longer downloads what it lacks
- Archives of `github`, `gitlab` and `sourcehut` inputs are cached per host. One from another host could stand in for the archive of the same revision, unless a lock file had its hash. All releases up to 0.4.0 are affected
- Damaged or hostile tar archives and NAR listings end in an error, where they could crash cranix
- A builder has no longer the terminal of the caller, from which it could read and to which it could write. It runs in a session of its own, as in Nix. All releases up to 0.4.0 are affected

### Added

- The SBOM of a package has its patches with their addresses and hashes, and `vuln-scan` clears the vulnerabilities that they fix, by the CVEs in their names or by the commits that the advisory gives. The report lists them under `fixedByPatch`
- `vuln-db update` downloads CISA's catalogue of known exploited vulnerabilities and the EPSS scores. `vuln-scan` shows both and puts the findings that matter most first, and `--fail-on exploited`, also as `--fail-on high,exploited`, fails on a known exploited vulnerability
- With the new setting `record-sources`, builds on Linux record which source files their compilers read, and which ones in the source tree none did, also when a package unpacks its source into an output and deletes it there, as the kernel does. `cranix compiled-sources` writes the lists, which can be signed and uploaded to a cache. `--rebuild` makes them for packages that came from a cache, and `--debug-info` reads them from debug information
- `vuln-scan --sources` dismisses the findings in code that no compiler read, by what `cranix compiled-sources` or a directory of records tells of the builds. `--write-vex` writes these assessments as OpenVEX, and the report has them under `notCompiled` with the files they rest on. The affected files come from CVE records (`vuln-db update --cve-list`), the affected packages from Go's advisories, and with `--fetch-fixes` the rest from the commits that fix a vulnerability
- A CycloneDX SBOM names the package whose outputs another one only arranges anew, as the kernel modules of a NixOS system do, in the property `cranix:repackages`. The record of the kernel's build counts for these too: in the example system it dismisses 42 of 335 findings
- `cranix cra` supports duties that the EU Cyber Resilience Act gives to manufacturers. `cra release` keeps the SBOM, provenance, compiled source files, assessments and scan of a release in one signed directory, `cra watch` scans the kept releases and tells what is new, `cra report` drafts the notifications about an exploited vulnerability with their deadlines and the digests of the releases, and `cra verify` checks a kept release. `docs/cra.md` tells which requirement each part supports and what stays with the manufacturer

### Fixed

- `cranix-installer upgrade` moves an installed cranix to the version of the installer and keeps the store, the profiles and `nix.conf`. It used to ask for an uninstall first, which deletes the store
- `cranix-installer` copies a store path again when an earlier copy was cut off. It used to register the incomplete one
- `cranix-installer uninstall` refuses when the generation of the Nix it goes back to was deleted, and changes nothing then
- A garbage collection removes what downloads, additions, imports and sandboxed builds left in the store directory when they were killed, once it is a day old
- Builds of root are sandboxed where the kernel refuses user namespaces, as in a chroot. `nixos-enter` could not build
- `flake init` and `flake new` lay out the welcome text of a template, which is Markdown, as Nix does
- `vuln-scan` leaves out products of the same name for something else: extensions of systems such as WordPress, and packages of another language than that of the component. A directory such as `dbus-1` that NixOS generates no longer counts as an old version of the package. Update the database with `vuln-db update` for this. The SBOM names Perl modules by their `pkg:cpan` purl and marks generated components with `cranix:generated`, and the report lists what was left out under `otherProducts`
- With a daemon, `build --dry-run`, the list of what will be built, `nix-env -qas`, `nix-store --verify --repair` and the commands that look up substitutes follow `--option` and the settings of the user. They used those of the daemon, and could wait for a cache that `--option substituters ''` leaves out
- With a daemon, `build --dry-run` lists store paths that will be fetched, and `nix-shell --dry-run` plans for the store of the daemon
- Another machine reached with `ssh-ng` keeps its own settings for lookups and plans
- `cranix run`, `shell`, `sbom` and `nix-shell` with a daemon tell once what will be built and fetched, where they told it twice
- On Linux, builds run in a store below another root, `--store local?root=DIR` or `nix-build --store DIR`, as `nixos-install` needs, and in the store of a user without a daemon. They always use the sandbox there, as in Nix. Such a store holds everything it needs itself and takes nothing from `/nix/store` unasked
- Another store of the machine serves as a substituter, as `auto?trusted=1`, `local?root=DIR` or `DIR` in `substituters`. `nixos-install` copies the packages of the installer this way
- `nix-env --set` accepts settings such as `--extra-substituters`, copies a path that the store lacks from a substituter, and refuses one that nobody has
- `cranix provenance` describes the outputs that are in the store, where it used to fail when a cache gave only some of them
- `cranix provenance` and `cranix source-archive` take a NixOS configuration, as `cranix sbom` does
- `cranix sbom` lists the download addresses and hashes of packages whose sources are in structured attributes, as in current nixpkgs
- `vuln-scan` uses the CVE records of the kernel developers. CVEs that the stable series of a kernel has fixed are listed under `fixedInSeries` instead of as findings, and CVEs that the NVD has not analysed are found. In the example system 114 findings go and 313 are new. `vuln-db update` downloads the records with the ecosystem `Linux`
- `cranix cra release` removes the hidden directory that one left when it was killed more than a day ago
- On macOS the garbage collector keeps a root whose link is replaced at that moment. It could miss the root and delete what it keeps, or end with the error `Invalid argument`
- On macOS `cranix profile add` keeps the packages of a profile that another process switches at that moment, where it could take the profile for empty
- A garbage collector root that is registered again is there all the time
- The garbage collector works on a full disk, where opening the database failed and the space kept for this was freed too late
- When a cache fails to deliver a path, the next one that has it is asked. A repair then builds the path if none delivers it
- A path is taken from a cache whose compressed file changed after its entry was written, when the contents have the NAR hash of the entry, as in Nix. cache.nixos.org has such a path for x86_64-linux, and cranix compiled gcc 4.6 and what follows from source instead
- `nix-store --realise` with `--dry-run`, `--check` or `--repair` takes the outputs of a derivation, as in `FILE.drv!out`
- `vuln-scan` finds the CVEs of Python, and those of curl, Expat and Node.js that the NVD lists under another name. The SBOM gave the Python interpreter the address of a PyPI package. Make the SBOM again for this
- The SBOM has a package whose cache names a derivation that the store lacks. It was missing without a word, and `sbom` warns about a path that has none at all
- `vuln-scan` counts a finding as assessed only if each component that has it is. An assessment `affected` of one of two builds hid that nobody had looked at the other
- An SPDX document gives the address of a package in PyPI, npm or crates.io first, as the CycloneDX one does. Scanners take the first one, and missed the vulnerabilities of Python packages

## [0.4.0] - 2026-12-30

cranix 0.4.0 targets Nix 2.35.6, as 0.3.1 does. It has every command and
option of that release. Command lines that cranix used to take although Nix
refuses them are errors now.

### Added

- `nix search`, `nix log`, `nix why-depends`, `nix edit`, `nix bundle` and `nix help`, also as `cranix …`
- `nix nar ls`, `nar cat` and `nar pack`, `nix store repair`, `store copy-log`, `nix registry pin` and `nix config check`
- The operations of `nix-store` that were missing: `--delete`, `--export`, `--import`, `--add`, `--add-fixed`, `--print-fixed-path`, `--print-env`, `--verify-path`, `--repair-path`, `--check-validity`, `--register-validity`, `--generate-binary-cache-key` and `--verify --repair`
- `build --repair`, and repairs, checks and build logs through the daemon
- `nix-channel` keeps generations: `--rollback` and `--list-generations`, and the default channels are found without `NIX_PATH`
- `nix-env --switch-profile`, `--from-expression` and `--from-profile`; `nix-shell` with scripts, `--exclude`, `--keep` and structured attributes; `nix-prefetch-url` with `--unpack`, `-A` and mirrors
- `develop --redirect`, `print-dev-env --redirect` and shells of derivations with structured attributes. The environment comes from a derivation, as in Nix, so that a profile of `develop --profile` works with both
- `store verify` checks signatures (`--sigs-needed`, `--no-trust`) and works with caches and daemons. It, `store sign`, `copy-sigs`, `delete`, `dump-path` and `make-content-addressed` take installables, `--all`, `--stdin` and `--derivation`
- `copy` between any two stores (`--from` with `--to`), with `--all`, `--derivation`, `--no-recursive` and `--substitute-on-destination`
- `--debugger`, with `builtins.break`, `--ignore-try`, `debugger-on-trace`, `debugger-on-warn` and the commands `:bt`, `:env`, `:st`, `:s` and `:c`
- `--offline`, which leaves out substituters and uses fetched flakes however old they are
- `--eval-store`, `derivation add --dry-run` and `derivation show --stdin`
- `nix profile add` takes outputs (`pkg^dev`, `pkg^*`), `profile upgrade` and `remove` take `--regex` and `--all`, and `nix-env -u` takes `--lt`, `--leq`, `--eq` and `--always`
- As `cranix` and `cx`, a live tree of the builds on a terminal, with their output, downloads, uploads and a summary at the end. Evaluation errors show the steps that matter, the source and a hint; `--show-trace` shows every step
- The progress bar of Nix, and `--log-format raw`, `raw-with-logs`, `bar` and `bar-with-logs`
- `log-lines` sets how much of the log the message of a failed build has
- The settings of Nix that cranix read without acting on them: `keep-derivations`, `keep-outputs`, `min-free`, `max-free`, `auto-optimise-store`, `gc-reserved-space`, `pre-build-hook`, `diff-hook`, `hashed-mirrors`, `impure-env`, `always-allow-substitutes`, `builders-use-substitutes`, `eval-system`, `trace-verbose`, `print-missing`, `warn-large-path-threshold`, `warn-short-path-literals`, `use-case-hack`, `sync-before-registering` and `require-drop-supplementary-groups`
- The settings in the `nixConfig` of a flake apply when they are accepted, and cranix names those that are not
- `nix upgrade-nix`, also as `cranix upgrade-nix`, which installs the release of Nix that nixpkgs names into the profile of Nix. It warns that this release takes the place of cranix
- A collection runs while other processes, such as a daemon, have the store open. What they use is kept
- `--dry-run` for `store add`, `add-path` and `add-file`; `--stdin` for `profile add` and `repl`; `--all`, `--recursive` and `--derivation` for `store repair` and `store build-trace info`; `--derivation` for `why-depends`; installables for `store diff-closures`; `--expr` and `--file` for `formatter build`; `--default-trust` and `--process-ops` for the daemon, and the remaining options of each command of Nix
- The old names of commands, such as `nix cat-store` and `nix doctor`
- `-L` shows the build logs of `run`, `shell`, `develop` and `flake check` too
- BLAKE3 hashes, with the experimental feature `blake3-hashes`, and `store add --mode text`

### Changed

- The output depends on the name of the command. As `nix`, `nix-build`, `nix-store` and the other names of Nix it has the messages, colours and progress of Nix 2.35.6, on a terminal and in a pipe
- Wrong command lines name the command that helps, and a misspelled command gets a suggestion
- A failed build is reported as Nix reports it: the reason, the output paths, the end of the log and the command that shows all of it. Each build that this kept from starting says how many of its dependencies failed
- `nix-build`, `nix-instantiate` and `nix build -f` take derivations out of nested sets with `recurseForDerivations`, and say where a function that lacks an argument is
- `nix … --expr` evaluates purely unless `--impure` is given, as in Nix
- The exit status tells how a build failed: 100, 101 for a timeout, 102 for a wrong hash and 104 for a build that is not deterministic
- `nix-build`, `nix-store` and `nix-shell` print the output of builders without the name of the derivation, and `run`, `shell`, `develop` and `nix-env` say first what they will build
- Evaluation errors have the text, the trace and the positions of Nix 2.35.6: 316 of the 321 messages in Nix's language tests are the same to the letter. Under Nix's names cranix gives no advice of its own
- A value whose evaluation failed keeps its error, as in Nix, rather than being evaluated again
- `copy --to` makes up to `http-connections` uploads at a time: 151 paths take 2.6 s instead of 10.5 s where each request takes 50 ms. `copy --from CACHE --to STORE` fetches in parallel too
- Store path names may start with a period, as in Nix
- Error messages no longer have the number of an error of the system: `No such file or directory (os error 2)`

### Fixed

- A collection that is killed no longer leaves half-deleted paths that count as valid
- `nix-store --register-validity` and `--load-db` keep a collection from removing the files they register
- Expressions that read what a derivation builds (import from derivation) work through a daemon, which makes the build; evaluation stopped with `cannot build in this store`. The settings for builds apply to these builds
- The error of a build that failed in a daemon started as `nix-daemon` has the end of the log and the command that shows all of it
- `max-build-log-size` ends a build whose log is longer
- Output without a line break counts as output for `max-silent-time`
- Store paths that are given as such are announced before they are fetched, and each one that nothing has is named in the error
- `nix why-depends` and `nix copy` fetch the path they are given if a cache has it
- A wrong `exportReferencesGraph` is an error before anything is built, and an unknown builtin builder is a failed build
- `build --rebuild` checks derivations with content-addressed outputs, `copy` takes the records of their builds along and checks their signatures, and `store build-trace info` takes installables
- Lines typed ahead in `cranix repl` are no longer lost
- URLs and headers that hold passwords or tokens are no longer among the arguments of `curl`, which every user of the machine can read
- A collection keeps the derivations of live paths, as `keep-derivations` is on by default in Nix
- Derivations with `allowSubstitutes = false` are built here even if a cache has their outputs
- The daemon applies all settings that a trusted client sends, such as `sandbox`
- `ssh-ng://` stores with `remote-store` find their paths, and `copy --from` fails for a path that the other store lacks
- `nix-collect-garbage -d` also prunes the profiles in the state directory of Nix that the user can change
- `nix-build`, `nix-instantiate` and `build -f` refuse options they do not know
- Every command refuses an option it does not know, and says so before it does anything. `flake init --bogus` wrote its files, and `eval`, `registry add` and most `flake` commands ran
- Changes to a profile that are made at the same time all count
- A client gets an answer from the daemon to a request that is malformed or not allowed, before the connection ends
- `NIX_STORE_DIR` applies to daemons and to `local?root=…` stores
- `--override-input` leaves the lock file as it is, `flake update` and `flake lock` look for new versions of inputs that were fetched a moment ago, and `flake new` and `flake init` go on after a file that is in the way
- The evaluation of a flake in a Git working tree with changes is cached, and `flake metadata` shows its fingerprint
- `throw` and `abort` refuse numbers, lists and other values that are no strings, as Nix does
- A tar archive that is cut off or has a damaged header is an error
- `fetchTree` ends with 102 for a wrong `narHash`, and takes a `lastModified` or `revCount` that differs, as Nix does

## [0.3.1] - 2026-12-28

cranix 0.3.1 targets Nix 2.35.6, as 0.3.0 does.

### Changed

- `nix-env -qa` evaluates only the names of the packages and the columns it prints: listing all of nixpkgs takes 11 s and 3.8 GB instead of 65 s and 15.8 GB
- Evaluating a NixOS system takes 7 % less time, and `builtins.genericClosure` no longer slows down with the square of the number of string, path and number keys
- `copy --to` uploads up to `upload-jobs` paths at a time, and asks the cache for several paths at a time
- `nix-store --realise` and `store ensure` fetch several paths together, and the paths of a large closure are registered in one pass
- A build reads each derivation of its graph once instead of twice when it records the resolved derivations

### Fixed

- `nix-env -qa` and `nix-env -i` find the packages Nix finds: a package that fails with `throw` is left out only when the failing part is shown, one with several names is listed under the first, names such as `with space` are passed over, lists are searched, and `-A` takes the number of a list element
- `nix-env -i` and `-u` choose among packages of one name as Nix does: one for this system first, then by priority, where none counts as 0. Both leave packages with `keep`, `-u` never lowers the priority, and its names select from the expression. `-iA` takes quoted names
- `nix-env -q --status` and `--prebuilt-only` ask the substituters also for valid paths and through a daemon
- `-A 1` takes the list element 1, and is an error for a set, as in Nix
- `builtins.genericClosure` takes `1` and `1.0` as the same key and refuses all lists that cannot be compared, as Nix does

## [0.3.0] - 2026-12-28

cranix 0.3.0 targets Nix 2.35.6. It writes the formats of that release alone:
the content-addressed store and realisation layout and the worker
protocol it negotiates, 1.38 with the protocol features of 2.35.6. A Nix
2.24 install, its store and its binary caches are read where Nix 2.35.6
reads them.

### Changed

- `store make-content-addressed [--json] PATH...` of Nix 2.35.6, for the local store; self-references are hashed with their positions as Nix 2.35 does
- Builds run in `build-dir`, which defaults to `builds` below the state directory instead of `$TMPDIR` or `/tmp`, in a directory named `nix-<pid>-<n>` without the derivation name, as in Nix 2.30 and 2.32; with build users it and its parents must be neither world-writable nor symlinks
- `store verify` takes paths, `-r`, `--all` and `--no-contents`, prints `checking '…'...` for each path and the expected and the actual hash of a modified path, as Nix does, and exits 1 for a modified path and 4 for one that cannot be checked, as Nix does; trust is not checked, so `--no-trust`, `--check-contents`, `-n` and `-s` are accepted and change nothing; a daemon store is refused
- The operators `|>` and `<|` with the experimental feature `pipe-operators`; `import` of a store derivation gives the derivation; `1 == 2 == 3` and other chained comparisons are syntax errors, and so are unknown parameters, branch names and hosts in `github:`, `gitlab:` and `sourcehut:` references. Syntax errors, integer overflows and the `lint-*` warnings read as in Nix 2.35.6, which also warns about `__json` and `no-url-literals`
- `store optimise` hard-links identical files of the store under `.links`, as Nix does, and the daemon answers `OptimiseStore` with it
- `repl` reads and prints as Nix 2.35.6 does: several bindings on a line and `inherit`, the names that `:a`, `:l` and `:lf` add, nested values as `{ ... }` unless printed with `:p`, colours, and a blank line after each result; `:doc` shows the `/** … */` comments of functions and attributes and lays out their Markdown, `:ll` and `:r` follow the last load, and notices go to standard error
- SIGINT, SIGTERM and SIGHUP end the running builders and then cranix, with `error: interrupted by the user` and exit code 1, as Nix does; the builders went on running. A daemon ends the builds of a client that is gone, and a remote build ends with the build that asked for it
- `nix-build FILE` evaluates a Nix file that is in the store and registered, as Nix does, instead of taking the path as already built
- Unpacking keeps every file below its directory: a Git tree with a name twice or with `..`, a tarball with members below a symbolic link, and a NAR with a file in the place of a link are refused, as are submodules below a link; each could write or delete a file elsewhere. `flake.lock` is not written through a link. On macOS, file names that differ only in case get the `~nix~case~hack~` suffix of Nix (#322)
- `store copy-sigs` of Nix 2.35.6: `-s URL` (repeatable), `-r` and `--all`, printing `imported N signatures`, for the local store only (a daemon store is refused)
- Builds between cranix and Nix 2.35 over `ssh://` work again, in both directions, as do `nix build` of Nix 2.34 and older through the cranix daemon and cranix builds through their daemons: the build results were sent and read in the layout of another version. A cranix of an earlier commit and this one do not understand each other's build results over `ssh://`
- `store diff-closures BEFORE AFTER` of Nix 2.35.6, for store paths (not flake installables), also on a daemon store
- `nix-store --realise` with several derivations, and `build` with several derivation paths, build them together, so that they run in parallel and spread over remote builders; `build` took only the last path before.
- The references and the size of build outputs are checked as Nix does: `allowedReferences`, `allowedRequisites`, `disallowedReferences`, `disallowedRequisites` and, with structured attributes, `outputChecks`. They had no effect. `unsafeDiscardReferences` drops the references of an output, and a fixed-output derivation whose output refers to store paths fails (#317)
- `store prefetch-file` of Nix 2.35.6, with `--json`, `--name`, `--executable` and `--expected-hash` (SHA-256 only; `--unpack` is not supported)
- `builtins.path` and `builtins.filterSource` apply their filter to a path that is itself in the store; the filter was never called there and the whole path was taken, which gave NixOS systems with a manual, installer images and `nixos-install-tools` other store paths than Nix. Both also follow a symbolic link given as the path, as Nix does, where they added the link itself
- `build --dry-run` and `nix-build --dry-run` print what would be built and fetched and stop there; the option was ignored and the build ran
- `builtins.path` and `builtins.filterSource` keep the references of a store path they copy, build a derivation output given as the path first if the store can build, and name the copy of a path that ends in `/`, `/.` or `/..` as Nix does; each gave another store path or an error before. `builtins.path` checks `sha256` with `recursive = false` too, does not read the source if the expected path is in the store, and refuses unknown arguments
- a file added with flat hashing is never executable, so that `store verify` finds it unmodified
- A derivation that requires system features this machine lacks, or any derivation with `max-jobs = 0`, is refused with the reasons Nix gives; `-j4` without a space sets it, as `-j 4` does; the daemon follows a client's `max-jobs = 0` and `cores = 0`; `max-jobs` no longer grows by the jobs of remote builders, and builtin builders such as `builtin:fetchurl` go to remote builders too, as in Nix
- Builders get the environment Nix gives them: `NIX_OUTPUT_CHECKED` in fixed-output derivations, an empty value for variables of `impureEnvVars` that are not set, and with structured attributes neither the outputs nor other attributes as variables
- `build`, `run`, `shell`, `develop`, `print-dev-env` and `copy` take the installables of Nix 2.35.6: several of them, attributes of `--file` or `--expr`, `PKG^OUTPUT`, store paths and `--stdin`; `run`, `shell` and `develop` change the environment with `-i`, `-k`, `-s` and `-u`, `develop` runs a phase (`--phase`, `--build` and others), `build` takes `--profile` and `--print-out-paths`, `--inputs-from` resolves flake names through the inputs of a flake, and `--arg-from-file` and `--arg-from-stdin` pass arguments. The links of `build` with several installables are `result`, `result-1`, `result-2` as in Nix; the second was `result-2` (#325)
- Only the outputs that are wanted of a derivation are built or fetched, as in Nix: a cache that holds `out` alone is enough for a build that needs `out`, where cranix built the whole derivation. A build leaves outputs that are valid already in place, where it replaced them. An output the derivation lacks is refused with the message of Nix
- `store path-info` and `derivation show` take what Nix 2.35.6 takes: flake outputs, `DRV^OUTPUT`, `--file`, `--expr` and, without arguments, the default package of the flake; `path-info` has `--derivation`, prints `null` in the JSON for a path that is not valid, lists the paths of a `file://` cache with `--all`, and works through a daemon, which now tells the signatures, the registration time and the derivers of paths; outputs of content-addressed derivations are found in every kind of store; `eval` shows a function, or a set with `__functor`, as it is unless `--arg` is given, where it called it before
- Pure evaluation reads only the flakes, fetched trees and store paths the expression itself brought in, and `restrict-eval` with `allowed-uris` limits files to the search path and downloads to the listed addresses, as in Nix; both were accepted without effect. In pure mode `builtins` lacks `currentSystem` and `currentTime`, `nixPath` is empty, and `storePath` and the path of a link that leads elsewhere are refused. `lastModified` of a `path:` tree no longer follows the links in it
- `store cat`, `store dump-path` and `store path-from-hash-part` of Nix 2.35.6, and `store add-path` and `store add-file` as the old names of `store add`
- Signatures travel with the paths that are copied to a daemon, over `ssh://` or between local stores, and are checked as in Nix: the daemon takes paths signed by a trusted key from untrusted clients, and a trusted client's unsigned paths only with `--no-check-sigs`; `copy --to` takes `daemon` and `unix://`, and only paths built here count as `ultimate`. Derivations that are added or built are refused when they name output paths that do not follow from them, as are links in the place of flat outputs
- Remote builders build content-addressed and impure derivations; their outputs failed as not realised after the build
- `eval` prints values as Nix 2.35 does: functions as `«lambda f @ FILE:LINE:COLUMN»` and `«primop map»`, a nested failure in its place as `«error: …»`, and a value inside itself as `«repeated»`; it takes `--apply`, `--write-to`, and an attribute path beside `--file` and `--expr`. `nix-instantiate --eval` leaves nested values as `<CODE>` without `--strict`, takes several files and `-A`, and prints `--xml`, `--json` and `--raw`. Values in error messages are cut the way Nix cuts them, and errors name the builtin that has the wrong type
- A build no longer waits now and then for an unrelated one that inherited its log
- Two processes substituting the same path no longer replace each other's files: contents that match the narinfo and are in place already are kept; the downloads of an incomplete closure stay in the store, unregistered, instead of being removed under another process, until the path is substituted again
- The old names `commit-lockfile-summary`, `build-compress-log`, `binary-caches-parallel-connections`, `build-impersonate-linux-26`, `build-keep-log` and `substitution-max-jobs` of Nix settings are accepted
- `__dump-language` prints the documentation of the built-ins and constants of the language as JSON, as Nix 2.35.6 does
- CI runs its macOS jobs in throwaway VMs on a self-hosted Mac, and on GitHub's runners for pull requests from forks
- `store info` prints what Nix 2.35.6 does: `Store URL`, `Version` and `Trusted`, or the same as JSON with `--json`; `store ping` warns that it is the old name. The directories of a local store it printed before are behind `--paths`
- Garbage collection of a store shared with Nix keeps the profiles and their generations in `/nix/var/nix/profiles` also where `/nix/var/nix/gcroots` has no link to them; it deleted them. Files in `gcroots` named after a store path are roots too, the `state` and `real` parameters of a `local?root=` URL and `NIX_STATE_DIR` for the store in `/nix` are honoured, and a collection fails when it cannot read all roots. Percent-encoded characters in local store URLs are decoded, and `local://ROOT` names a local store (#321)
- `store delete` keeps paths that running processes hold; without `--store`, it and `store gc` act on the store Nix picks, for a user the one of the daemon (`--store "local?root=$HOME/.local/share/cranix"` names the store of a user's evaluations); `copy` heeds `state` and `real` in local store URLs (#321)
- The packages install `cx` as a short name for `cranix`, and shell completions for `cx` and `nix`
- `nix-store --optimise` runs `store optimise`. The NixOS and nix-darwin modules accept `nix.optimise.automatic`, and `nix.gc.options` with `-d` or `--delete-older-than`, which they refused
- Fetched tarballs, forge archives and Mercurial trees are hashed once and moved into the store, where they were hashed twice and copied. A build reads the derivations of its closure once instead of three times when it draws no progress tree, and drawing the tree for 10,000 derivations takes 36 ms instead of 295 ms
- `nix-store --gc --print-roots`, `--print-live` and `--print-dead` print and delete nothing; they ran a full collection. `--max-freed` and `store gc --max` stop after that many bytes, `nix-collect-garbage -d --dry-run` keeps the old generations, and unknown options are refused before anything is deleted. `--max-freed 0` deletes nothing; older versions of cranix send it to a daemon for a full collection and have to be updated together with the daemon (#321)
- `config show` lists every setting of Nix 2.35.6 with its default, among them `abort-on-warn`, `allow-dirty-locks`, `debugger-on-warn`, `eval-attrset-update-layer-rhs-threshold`, `trust-tarballs-from-git-forges` and `warn-large-path-threshold`, which `nix.conf` can set; the default `substituters` is `https://cache.nixos.org/`
- A full garbage collection removes the entries of the store directory that no database row describes (leftovers of cut-short builds, imports and downloads); entries with a lock file beside them, lock and `.chroot` files and anything a Nix client holds a temporary root for are kept, and a dry run lists them
- `filetransfer-retry-attempts`, `-delay`, `-delay-rate-limited`, `-max-delay` and `-jitter` decide when failed transfers of caches, fetchers and `builtin:fetchurl` are tried again, as in Nix, with the `Retry-After` header; the URL of a cache overrides them with `retry-attempts`, `retry-delay`, `retry-delay-rate-limited` and `retry-max-delay`
- A response of a binary cache that breaks off is an error that is tried again; it was taken for the whole file
- `flake prefetch` (with `--json` and `--out-link`), `flake prefetch-inputs` and `flake clone` of Nix 2.35.6; `flake info` warns that it is the old name of `flake metadata`
- `nix-instantiate --parse` prints the parsed expression, of every file given, as Nix does; `a = rec { … }` merges into an earlier definition of `a`; a blank last line after an escaped newline in an indented string is kept
- Store URLs take the parameters of Nix 2.35.6: `secret-keys`, `compression-level`, `parallel-compression`, `narinfo-compression`, `ls-compression`, `log-compression`, `write-nar-listing`, `index-debug-info`, `tls-certificate`, `tls-private-key` and more compression methods; for S3 `multipart-upload` (off by default), `multipart-chunk-size`, `storage-class`, endpoints with a path, and credentials of `aws sso login`, assumed roles and web identity tokens. Credentials in the environment come before `profile`
- `fetchurl` and `fetchTarball` download `s3://` URLs
- `lfs = true` for Git inputs, and `inputs.self.lfs`, put the files of Git LFS in place of their pointers
- `netrc-file` applies to every download; only binary caches used it
- `user-agent-suffix`, `connect-timeout`, `stalled-download-timeout`, `download-speed`, `http2`, `http3` and `ssl-cert-file` apply to every download; they were accepted and ignored. As in Nix, `ssl-cert-file` goes before `CURL_CA_BUNDLE`
- `config show --json`; the list is sorted, has no old names of settings, and shows integers with a unit as numbers. `extra-` appends to every list setting, and all old names of Nix settings are accepted
- `NIX_CACHE_HOME`, `NIX_CONFIG_HOME` and `NIX_STATE_HOME` name the directories of the user, and `NIX_SSHOPTS` is split like a shell command, as in Nix
- `vuln-db update` downloads the OSV data from the address OSV publishes it at; the one it used does not exist, so the update failed; advisories OSV has withdrawn are left out of the database
- `--eval-profiler flamegraph` with `--eval-profile-file` and `--eval-profiler-frequency`: a stack sampling profile of the functions an evaluation ran, in the folded format that `flamegraph.pl` reads
- The installer VM test waits longer for a machine to boot without KVM, as on the arm runners of CI
- A structured attribute of the wrong type, such as `requiredSystemFeatures` given as a string, is an error, as in Nix; it was taken as missing
- A build lasts until the processes its builder leaves behind have closed the log, as in Nix; they were killed when the builder exited
- `keep-going` and `build -k` go on with the builds that do not need a failed one; the setting and the flag of `nix-build` and `nix-store --realise` were ignored. Without it, a failed build ends the ones that run, as in Nix, where they ran to their end before
- `external-builders`: helper programs build derivations for systems this machine is not, with the experimental feature of the same name. They get the JSON description of the build that Nix gives them; the setting was accepted and ignored before
- `.zip` archives are unpacked on Linux systems without `bsdtar`, with the `unzip` of the package; cranix ran GNU tar, which cannot read them. `lastModified` of a `.zip` archive is the time of its newest entry, as in Nix; it was the time of the download
- builds outside the Linux sandbox keep the supplementary groups of their build user, such as `kvm`, as in Nix
- Syntax errors point at the token Nix points at for a misplaced `let`, an unterminated comment, `<a/b/>` and duplicate arguments, and a path with a trailing slash is refused; the old `let { … }` can be applied and selected from; an invalid `__json` fails the derivation; references to GitHub, GitLab and SourceHut accept every valid branch name and nested groups (`gitlab:group%2Fsub/project`), and refuse invalid branch names and hosts given as attributes
- Relative flake inputs (`path:./a`, `path:../b`, `./a`) are locked to the flake that names them, with `parent` in the lock file, as in Nix 2.35.6; `inputs.self.submodules` is applied, inputs are looked up in the global registries only, and `allow-dirty-locks` is honoured
- `abort-on-warn` and `NIX_ABORT_ON_WARN` end an evaluation at the first `builtins.warn`, as in Nix
- `scopedImport {}` no longer panics when the imported file uses a builtin
- `builtins.fromTOML` bounds the nesting of dotted keys and table headers at 2048 levels as it does for arrays and inline tables, so a key of thousands of parts is an error instead of a stack overflow
- cranix sends a daemon of the same machine the settings of the user, among them `timeout` and `max-silent-time`, as Nix does; they were lost
- An empty `builders` setting of a client turns off the daemon's remote builders for its builds, as in Nix
- Builds as root give the store directory to `build-users-group`, as in Nix; with a group other than the store's own they failed with `Permission denied`
- `flake check` checks what Nix 2.35.6 does: system names, apps, overlays, modules, templates, bundlers, Hydra jobs and NixOS configurations; it takes `--all-systems`, `--keep-going`, `--print-out-paths` and `--out-link`, names the attribute whose build failed, and leaves out checks a cache has. `flake show` leaves out what needs an import from a derivation, `allow-import-from-derivation` and `trace-import-from-derivation` take effect, and `flake archive` takes `--to`, `--dry-run` and `--no-check-sigs`
- `builtins.parseFlakeRef` keeps `dir` as an attribute of `path:` references, bare paths and `git+file:` URLs, as Nix does
- `post-build-hook` runs after each local build with `DRV_PATH` and `OUT_PATHS`, its output goes to the build log, and a failing hook fails the build (it was accepted but never run); it also runs for `--check` builds that find no difference, but not for outputs another process built meanwhile. Unlike Nix 2.35 it runs in the build's own thread, `NIX_CONFIG` is passed on as it is, and a client's `post-build-hook` is not applied by the daemon
- A daemon reports the failure of a `post-build-hook` for the derivation that was asked for (it reported success), a failed build ends the hooks that run, and on macOS a hook, `builtin:fetchurl` or the `ssh` of a remote builder no longer holds up an unrelated build whose log it inherited
- **Target version:** cranix follows Nix 2.35.6. `nix --version` prints
  `nix (cranix, compatible with Nix 2.35) 2.35.6`, `cranix --version`
  names 2.35.6, `builtins.nixVersion` is `2.35.6`, the daemon reports it
  to its clients, and the package has the version `2.35.6`, so NixOS and
  nix-darwin pick the syntax and commands of that release.
- **Incompatible with Nix 2.24 and earlier:** a store cranix writes holds
  content-addressed store paths in the form of 2.35.6 and keeps
  realisations in its layout, in the database and in binary caches, which
  Nix 2.24 cannot read. The worker protocol is 1.38 and negotiates the
  protocol features of 2.35.6; the daemon serves clients from protocol
  1.23 up, so a Nix 2.24 client can use a cranix daemon, and cranix can
  use a Nix 2.24 daemon.
- The query for the realisations a daemon knows sends the derivation path and the output name as Nix 2.35 reads them; the daemon could not read it and closed the connection. `build --dry-run --json` asks the daemon for the paths of content-addressed outputs built before, and building a content-addressed derivation on an `ssh://` store says that the store does not report the path
- `nix --version` names 2.35.6 from a single value in the source, used by
  the daemon handshake, the REPL banner and the downloader's user agent as
  well.
- The documented and measured comparison with Nix in
  [docs/comparison.md](https://github.com/tmmy-cc/cranix/blob/main/docs/comparison.md) and on the site is re-taken
  against Nix 2.35.6.
- The package brings `zstd`, `bzip2` and `brotli`, which cranix runs to unpack archives; without them on the machine, fetching `nixpkgs` failed with `running zstd: No such file or directory`
- Syntax-tree nodes are 32 bytes instead of 48 (selections, calls, lets, ifs and lambdas keep their parts in a node of their own, lists of parts are boxed slices), which lowers the peak memory of evaluating a big nixpkgs set by about 5% when the syntax tree is parsed and 1.5% when it comes from the cache
- `max-call-depth` is a setting with Nix's default of 10000 function calls,
  replacing the fixed limit of 100000, and `cranix config show` reports it.
  Expressions that recurse 10000 to 100000 calls deep and evaluated before
  now fail with `stack overflow; max-call-depth exceeded`.
- `cranix vuln-db update` and `import` build the database one record at a
  time and `cranix vuln-scan` reads only the advisories of the packages in
  the SBOM: with the full OSV and NVD data they need under 100 MB of
  memory, where they took several gigabytes. The database is now one SQLite
  file, `db.sqlite`; one built by an earlier version has to be updated.
- Evaluation needs less memory and time: every `drvPath` of
  `haskellPackages` takes 8 s and 1.9 GiB in place of 20 s and 3.4 GiB, and
  the top level of a small NixOS system 0.43 GiB in place of 0.85 GiB (#220).
  Attribute sets of the same shape share the list of their names, sets, lists
  and partial calls take one allocation each, and files and names are looked
  up with less work.
- The store needs less time and memory: adding a nixpkgs tree takes 9 s and
  14 MiB in place of 17 s and 62 MiB, `store optimise` works on all cores, NARs
  go from store to store without being held in memory, and collections, `store
  path-info` and `store closure` find references with an index.
- A binary cache is asked for the narinfos of a closure over up to 50 shared
  connections, where each path took a connection of its own: 2000 of them from
  a server 20 ms away take 2.5 s in place of 6.1 s.
- `packages.<system>.cranix-profiled` is cranix compiled with a profile of
  evaluating packages, which makes evaluation about 4% faster.
- `builtins.unsafeGetAttrPos` knows the attributes that `removeAttrs` and
  `intersectAttrs` keep, and gives the positions of dynamic attributes, of
  `listToAttrs` and of `__overrides` as Nix does.
- `nix-store --query` answers every query of Nix 2.35.6, among them
  `--references`, `--referrers`, `--deriver`, `--outputs`, `--tree` and
  `--roots`, and lists requisites in the order of Nix; it knew `--requisites`
  alone
- With `ca-derivations`, the build trace names a fixed-output derivation by its resolved form, as in Nix
- `print-dev-env --json` prints the variables and functions of the environment as Nix does
- The `.attrs.sh` of a build with structured attributes is that of Nix: a list loses its `false` elements, `2.0` is `2`, and numbers with a fraction are left out
- `store closure` refuses a path that is not valid; it printed the path
- `nix-hash` prints MD5 in base 16 unless told otherwise, as Nix does, where it printed SHA-256 as SRI, and takes `--to-base16`, `--to-base32`, `--to-base64`, `--to-sri`, `--base64` and `--truncate`; `hash convert` takes `--hash-algo` and `--from`, and `hash` rejects unknown options
- `nix-shell --run` and `--command` run in the shell itself, so that they can use its functions, such as `genericBuild`, and variables that are not exported
- `registry add` replaces the entry of the same name instead of adding a second one, `registry` without a command no longer panics, and `fmt` takes the options of flakes
- Interrupting the REPL during a download returns to its prompt; it could be reported as a failed download, or end the REPL
- Files added to the store have the time of their symbolic links set to 1, as in Nix
- `eval --log-format tree` leaves its result on the terminal.
- `nix-instantiate --eval`, `nix-env -q`, `flake check --no-build` and `eval --read-only` evaluate without writing derivations and files to the store, as in Nix; `nix-instantiate --eval --read-write-mode` writes them
- `nix-env -q` takes `--drv-path`, `--system`, `--description`, `--no-name`, `--compare-versions`, `--prebuilt-only`, `--system-filter`, `--xml` and `-A ATTR`, and reports unknown options and names that match nothing; it took options it did not know for names of packages and printed nothing
- `flake check` ends with `all checks passed!`, which `--quiet` leaves out, and `-v` is accepted by every command
- Every error starts with `error:`, as in Nix, and `nix-store -r` reports a path that nothing has once, after it asked the `ssh` stores too, and ends with the exit status of the failed build
- `NIX_STORE_DIR` names the store directory, and with `NIX_STATE_DIR` cranix keeps its own files there if it cannot write to `/nix/var`
- Errors of operators name the operand and the operator as Nix does: `… while calling the 'div' builtin` for `1 / 0`, `… in the left operand of the AND (&&) operator`, and the values that cannot be compared
- `store delete` works on every local store, leaves a path that another one refers to with `--skip-alive`, and takes `--also-referrers` without `--skip-alive`
- `local?store=DIR&state=DIR` names a store with its own store and state directories, `--store dummy://` evaluates without writing derivations, and `store info` prints the URL with its parameters
- `netrc-file` is `/etc/nix/netrc` by default, as in Nix, unless `~/.config/cranix/netrc` exists
- The store parameter `ignore-gc-delete-failure` keeps a collection going after a path that it cannot delete
- An `external-builders` setting that cannot be read is a warning, as in Nix, and `config show` leaves out the settings that only Linux has on other systems
- A derivation evaluated for a daemon, with `--store` or `NIX_REMOTE`, is in the store of the daemon afterwards

### Security

- The daemon takes build logs from trusted users alone, as Nix does; any user it serves could replace the log of a build

### Added

- `examples/nixos` is a small `nixos-26.11` system with its own lock file, and the weekly workflow `example-sbom.yml` makes its CycloneDX and SPDX SBOMs and a CVE report, uploads them and proposes them for `examples/sbom` when the nixpkgs revision changes
- `examples/sbom` holds the CycloneDX and SPDX documents and the vulnerability report of the example NixOS system (#228)
- `store path-info` prints what Nix 2.35.6 does without `--json`: the path,
  with tab-separated columns for `-s`, `-S`, `-h` and `--sigs`, and takes
  `--all` and `--stdin`.
- `derivation show` and `derivation add`, as in Nix 2.35.6: `show` prints
  derivations in the JSON format 4 (`-r` adds the ones they need, also for
  `show-derivation`), and `add` reads one from standard input, accepting
  format 4 alone and checking the output paths of an input-addressed
  derivation.
- `json-log-path` gets the events of every program as JSON, `fsync-store-paths`
  and `fsync-metadata` decide what is flushed to disk, `build --rebuild` and
  `--check` work through a daemon, `copy --include-outputs` copies the outputs
  a daemon has, and a closed output ends a command without a panic (#331).
- `build --rebuild` and `--check` leave the outputs in place while they are
  rebuilt, as in Nix, so that other builds and programs go on using them
  (#331). The rebuild runs at another path of the same length, which is
  replaced afterwards. A file that depends on its path in another way, such
  as a signed macOS library with its own path as install name or a
  compressed file, is reported as different, as Nix does.
- `nix-copy-closure --include-outputs` and `cranix copy --include-outputs`
  also copy the valid outputs of the derivations in the closure, as in Nix.
- `store add --mode git` and `hash path --mode git` ingest Git objects
  with SHA-256 as Nix 2.35.6 does, matching its store paths and content
  addresses; SHA-1 stays accepted and other algorithms are refused.

## [0.2.0] - 2026-12-04

cranix 0.2.0 stays compatible with Nix 2.24.10.

### Added

- `nix build --json` prints the derivations and their outputs as JSON,
  as Nix does; `darwin-rebuild switch --flake` reads the system from it.
- `nix-store` takes settings anywhere on its command line, as
  `--option NAME VALUE` or as the setting's own flag, and `nix-store -r`
  copies the paths no binary cache has from the `ssh://` and `ssh-ng://`
  stores among the `--substituters`, as Nix's ssh substituter does.
- `libexec/nix-nswrapper FIRST_ID ID_COUNT COMMAND...` (Linux) runs
  `nix-daemon` as root of a user namespace with the daemon user's
  subordinate ids mapped through `newuidmap`/`newgidmap`, as Nix's does,
  for the nixpkgs module's `nix.daemonUser` other than root (#172).
- The garbage collector keeps runtime roots, as in Nix: store paths that
  running processes use as executable, working directory, open or mapped
  file or in their environment (from `/proc` on Linux, `lsof` elsewhere).
  `nix-store --gc --print-roots` lists them, censored for untrusted
  daemon clients.
- The local store URL `local?PARAMS` with Nix's `use-roots-daemon`
  setting: the collector gets runtime roots from `nix store roots-daemon`
  (experimental feature `local-overlay-store`). `nix-daemon` serves the
  local store that `NIX_REMOTE` names.
- `nix store roots-daemon` serves the runtime roots on
  `gc-roots-socket/socket`, or the socket systemd passes, for a
  collector with `use-roots-daemon`, with Nix's protocol.
- `allow-new-privileges` lets Linux builders under the seccomp filter gain
  privileges through setuid binaries, as in Nix.
- `nix repl` prints nested sets and lists over several indented lines and
  elides deep or long values; `:p` prints everything.
- The `rec-shadowing` deprecation warns about or rejects a binding of a
  `rec { }` set that an inner `let`, function argument or `rec` set hides,
  or that a name inside a `with` within the set resolves to (#96).
- `trusted-substituters` (alias `trusted-binary-caches`): untrusted
  daemon clients may choose `substituters` from it and from the daemon's
  `substituters`, as in Nix. Other entries are ignored with Nix's
  warning, and `extra-substituters` is refused as a restricted setting.
- The seccomp filter (`filter-syscalls`) covers riscv64 and powerpc64le
  builds, with their 32-bit ABIs.
- The seccomp filter covers big-endian powerpc64, s390x, mips64 (n64, n32
  and o32, in both byte orders) and loongarch64 builds, and 32-bit PowerPC
  and MIPS hosts.
- Trusted daemon clients set `substituters` and `extra-substituters` to
  any caches, as in Nix.
- `auto-allocate-uids` (with the experimental feature of that name),
  `start-id` and `id-count`: builds run with uids allocated per build, as
  in Nix.
- Derivations requiring the `uid-range` system feature build with 65536
  auto-allocated uids and a cgroup they manage, as in Nix. `uid-range` is
  in the default `system-features` on Linux.

### Changed

- Evaluating every `haskellPackages` attribute's `drvPath` needs 4.00 GB
  instead of 5.84 GB at peak (Nix 2.24: 3.49 GB): string contexts are
  shared, thunks, environments and attribute sets are smaller, forced
  variables, set entries and list items drop their thunks, and `//` shares
  the left set more often (#66, #104, #128).

### Fixed

- The macOS daemon's launchd job sets `NIX_SSL_CERT_FILE` to
  `/etc/ssl/cert.pem`, as Nix's does: without it the daemon's curl
  failed on every HTTPS substituter and `builtin:fetchurl` download with
  exit status 60.
- `vuln-scan` tells patch releases apart: `sudo 1.9.17p2` is no longer
  reported for a CVE that only `1.9.17` has (#328).
- Without `NIX_SSL_CERT_FILE` cranix verifies HTTPS with `SSL_CERT_FILE`
  or the first CA bundle found, as Nix's `ssl-cert-file` default, so
  `sudo darwin-rebuild switch` fetches its flake inputs.
- A build registers its outputs in dependency order, so an output that
  refers to another (`foo` to `out`) no longer fails with "its reference
  is not valid", on remote builders as well (#164).
- `nix-store --load-db` run as root gives what it creates below
  `/nix/var` to the owner of `/nix/var`, so a daemon running as
  `nix.daemonUser` can open the store when the NixOS VM registers its
  paths after systemd-tmpfiles handed `/nix/var` to that user (#172).
- `builtins.toXML` on a set that contains itself, such as `builtins`,
  fails with a stack overflow error instead of crashing cranix, and stops
  at the evaluation limit (#166).
- A `flake.lock` whose locked inputs refer to each other in a cycle is
  freed with the lock file instead of staying in memory (#167), also when
  the lock file fails to parse after such a cycle (#204).
- The `nix.package` output is named `nix-<version>` as Nix's package is,
  so `nix upgrade-nix` and `nix-env -i` replace an installed Nix in a
  profile instead of failing on conflicting files (#161).
- A build on a remote builder whose outputs refer to each other (`foo`
  to `out`) is copied back in dependency order; it failed with "its
  reference ... is not valid" (#164).
- `nix-daemon --stdio` run by a user other than root, as `nix.sshServe`
  does, passes the connection to the running daemon instead of opening
  the store, which failed on `/nix/var/gc.lock` (#160).
- `cranix-installer upgrade` on macOS waits for launchd to remove the
  stopped daemon before starting the new one, instead of failing with
  `Bootstrap failed: 5: Input/output error`.
- `exportReferencesGraph` hands builds the closure of its paths: as path
  infos in `.attrs.json` under `__structuredAttrs`, which `closureInfo`
  and NixOS VM tests need, and as registration files otherwise (#155).
- The generations of `nix-env --set` and the links of `nix-store --realise
  --add-root` are GC roots of the store, so the daemon's collector keeps a
  profile outside its profiles directory, such as home-manager's.
- `nix-store --realise` of a path that is no derivation makes it valid on
  the daemon instead of the local evaluation store.
- `nix-env --set` accepts `--verbose` and `--quiet`, which home-manager's
  activation passes.
- `nix-store --realise --add-root` creates the missing directories of the
  root, as Nix does, so home-manager's activation can root its generation.
- An unsandboxed build fails while `/homeless-shelter` exists, as in Nix.
- `nix-env -p PROFILE --set PATH` creates the profile's directory, as in
  Nix.
- Builds of the macOS daemon started by launchd run in `/tmp` when
  `$TMPDIR` is unset, as in Nix, so the build users can enter their build
  directories.
- A failed build's directory kept with `keep-failed` belongs to the
  daemon's user instead of the released build user.
- Sandboxed builds as a build user work on hosts that restrict unprivileged
  user namespaces: root creates the namespace and maps it to the build user,
  as in Nix.
- `--log-format tree` keeps running and failed builds on screen when the
  graph is taller than the terminal, leaves out finished and waiting ones
  first, no longer floods the scrollback on redraws, and marks running
  builds with ⏳.
- A failed build's directory kept with `keep-failed` belongs to the
  daemon's user instead of the released build user.

## [0.1.0] - 2026-11-29

The first release. cranix 0.1.0 is compatible with Nix 2.24.10: the same
expressions give the same `.drv` paths, it speaks the worker protocol up
to 1.37, and it reads and writes Nix's store database.

### Added

- **Language and evaluation:** a parser and lazy evaluator for the Nix
  language with a bytecode VM beside the tree walker, inline caches for
  attribute selection, about 120 builtins (including `fromTOML` with
  timestamps, `toXML`, `unsafeGetAttrPos`, `fetchMercurial` and
  `addDrvOutputDependencies`), content-addressed and impure derivations,
  `outputHashMode = "git"`, an evaluation step limit and error messages
  with source snippets and traces. It passes the language tests of Nix
  and Snix (#18).
- **Evaluation speed:** an evaluation profiler, an on-disk cache of parsed
  files and a cache of flake evaluation results (#8).
- **Flakes and fetchers:** flakes with lock files compatible with Nix, the
  flake commands and installables; fetchers for files, tarballs, paths,
  Git, Mercurial and GitHub, GitLab and SourceHut, with the fetcher cache.
- **Store:** a local store that keeps all path metadata in Nix's SQLite
  database and shares it when Nix's exists (#27), chroot stores
  (`--store local?root=DIR`), reference scanning, Nix's GC roots and
  garbage collection, verification, build users, content-addressed
  derivations with signed realisations, text-hashed outputs and the git
  file ingestion method.
- **Builds:** a parallel builder with Linux namespaces, a chroot, Nix's
  system call filter and personality, the macOS sandbox, process-group
  kills, time limits, cgroups for Linux builds (#53), build hooks,
  `build --check` and substitution of outputs before building.
- **Binary caches:** file, HTTP, S3 (#9) and GitLab and GitHub package
  registry caches (#1) with retries, a narinfo cache and signed narinfos;
  uploads while building (#2), filters for copy and upload (#3) and
  `cache serve`.
- **Daemon and remote builds:** `cranix daemon` serves Nix clients over the
  worker protocol and systemd socket activation, clients for `unix://`,
  `ssh-ng://` and `ssh://` stores, remote builders from a machines file
  tested against a real builder (#12), a daemon that can refuse chosen
  operations.
- **Signing:** keys in files, PKCS#11 tokens and a remote signer with a
  policy and audit log (#33); cosign signatures on pushed OCI manifests.
- **EU Cyber Resilience Act tooling:** CycloneDX and SPDX SBOMs of
  closures and lock files (#4), vulnerability scans against OSV and NVD
  with OpenVEX assessments (#5), SLSA build provenance in DSSE envelopes
  and a reproducibility check (#6), and source bundles of a release (#7).
- **Command line:** the `nix` and `nix-*` names in one binary, answering
  the commands NixOS, home-manager, nix-direnv and nixos-rebuild run;
  profiles and `nix-env` with Nix's defaults (#10, #26), `print-dev-env`,
  `nix repl`, `nix-shell` with a file, `config show`, shell completion for
  bash, zsh and fish (#14), manual pages, and an optional live build tree
  in the layout of nix-output-monitor (#15).
- **Packaging:** a flake with an overlay, apps, a dev shell and checks; a
  nixpkgs-style package; NixOS and nix-darwin modules (#16);
  `cranix-installer` to install, upgrade from Nix or Lix and uninstall,
  shipped as a self-contained bundle; a one-line `install.sh` (#54).
- **Release engineering:** signed release bundles with SHA-256 sums,
  SBOMs and provenance, a changelog, a support and security policy.
- **Testing:** differential tests against Nix, nixpkgs `release.nix`
  drvPath parity, fuzzing of the protocol, NAR, narinfo, derivation and
  expression parsers (#45), and CI on Linux and macOS with NixOS VM tests
  (#44).

### Fixed

- Profile environments built by a Nix daemon now get a `manifest.json`
  (#25).

[Unreleased]: https://github.com/tmmy-cc/cranix/compare/v0.5.1...HEAD
[0.5.1]: https://github.com/tmmy-cc/cranix/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/tmmy-cc/cranix/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/tmmy-cc/cranix/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/tmmy-cc/cranix/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/tmmy-cc/cranix/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/tmmy-cc/cranix/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/tmmy-cc/cranix/releases/tag/v0.1.0
