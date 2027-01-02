<p align="center">
  <img src="site/favicon.svg" alt="cranix logo: a crane lifting a package" width="128" height="128">
</p>

<h1 align="center">cranix</h1>

<p align="center"><i>pronounced like German</i> Kranich <i>(crane)</i>: /ˈkʁaːnɪç/</p>

<p align="center">
  <strong>The Nix package manager, rebuilt in Rust with the EU&nbsp;CRA in mind.</strong>
</p>

<p align="center">
  <a href="https://cranix.cc">cranix.cc</a> ·
  <a href="LICENSE">LGPL-2.1-or-later</a> ·
  bit-compatible with Nix 2.35.6
</p>

<p align="center">
  <a href="https://github.com/tmmy-cc/cranix/actions/workflows/ci.yml"><img src="https://github.com/tmmy-cc/cranix/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI status"></a>
  <a href="https://github.com/tmmy-cc/cranix/actions/workflows/parity.yml"><img src="https://github.com/tmmy-cc/cranix/actions/workflows/parity.yml/badge.svg?branch=main" alt="nixpkgs parity status"></a>
  <a href="https://tmmy-cc.github.io/cranix/"><img src="https://img.shields.io/endpoint?url=https%3A%2F%2Ftmmy-cc.github.io%2Fcranix%2Fbadge.json" alt="test coverage"></a>
</p>

A Rust implementation of the Nix package manager: the Nix language, store
derivations, the NAR format, a local store with garbage collection, and a
parallel derivation builder. It is written from the specification of Nix's
observable behaviour (store path fingerprints, ATerm, NAR, evaluation
semantics) and designed around Rust idioms; it is not a line-by-line
translation of the C++ code base. The name joins the EU Cyber Resilience
Act (CRA) and *Kranich*, German for crane.

Its output is bit-compatible with Nix 2.35.6: evaluating
`(import <nixpkgs> {}).hello.drvPath` produces the same `.drv` path as
`nix-instantiate`, which means every derivation in the darwin stdenv
bootstrap graph hashes identically.

## Layout

| Crate          | Lines | Contents |
|----------------|------:|----------|
| `cranix-core`   | 3.7k  | Hashes (md5/sha1/sha256/sha512), nix-base32, SRI, store paths and their fingerprints, streaming NAR writer/reader, derivations (ATerm, `hashDerivationModulo`, input-addressed, fixed-output, floating and impure outputs), narinfo and ed25519 signatures |
| `cranix-store`  | 30.7k | Local store, path metadata in Nix's SQLite database, build users, `add_text`/`add_path`, reference scanning, closures, GC roots and collection, verification, parallel builder, build sandbox, realisations of content-addressed outputs, binary caches (files, HTTP, S3, GitLab and GitHub registries) and substitution, settings |
| `cranix-eval`   | 19.7k | Lexer/parser, scope-resolving compiler, lazy evaluator, ~120 builtins including `fromTOML` and `toXML`, `derivationStrict`, printing, JSON, error rendering with source snippets and traces |
| `cranix-daemon` | 6.2k  | Nix worker protocol (1.38 and its 2.35.6 features) and serve protocol (2.7): `cranix daemon`, `cranix store serve`, clients for `unix://`, `ssh-ng://` and `ssh://` stores, remote builders |
| `cranix-fetchers` | 5.3k | Fetchers for files, tarballs, paths, Git and GitHub/GitLab/SourceHut, the fetcher cache, flake registries |
| `cranix-sbom`   | 7.7k  | CycloneDX and SPDX SBOMs of closures and lock files, Go and Rust binary metadata, SLSA provenance statements and DSSE signatures, release source bundles, vulnerability scans, compiled source files, releases kept for the EU CRA |
| `cranix`        | 36.6k | CLI, flake commands and installables, the `nix`, `nix-*` names of the binary, shell completion, manual pages |
| `cranix-installer` | 2.2k | `install`, `upgrade` from Nix, Lix or an older cranix and `uninstall` on Linux (systemd) and macOS (APFS volume, launchd), with a receipt of every change |

`flake.nix` and `nix/` package cranix for Nix: `nix/package.nix` (a
nixpkgs-style `callPackage` function, with the `nix-*` command names as
links to the binary), the installer's release bundle, the NixOS and
nix-darwin modules, the flake checks and the NixOS VM tests.

## Installing

```bash
curl -sSfL https://cranix.cc/install.sh | sh -s -- install
```

[`site/install.sh`](site/install.sh) downloads the installer bundle for
the machine (x86_64 or aarch64 Linux, aarch64 or x86_64 macOS) from the
latest GitHub release, checks the cosign or minisign signature of the
release's checksums when either tool is installed, checks its SHA-256
and runs its `install` with the
script's arguments, through sudo; `sh -s -- upgrade --dry-run` and the
like work the same way.

cranix installs in place of Nix, as Lix does. `cranix-installer install`
sets it up on a machine without Nix, `upgrade` switches a Nix or Lix
install, or an older cranix, to it while keeping the store, its database, profiles and GC
roots, and `uninstall` reverts exactly what either changed. Each takes
`--dry-run`. With cranix installed, `nix`, `nix-build`, `nix-env`,
`nix-store`, `nix-shell`, `nix-channel` and the other names run cranix,
`cx` is short for `cranix`, and `nix --version` reports `nix (cranix, compatible with Nix 2.35)
2.35.6`. [docs/install.md](docs/install.md) has the details, and
[docs/nixos.md](docs/nixos.md) the NixOS and nix-darwin modules.

## Support

cranix is compatible with **Nix 2.35.6**: the language, store paths and
derivations, the worker protocol with the features of that release, the
store database, `nix.conf` and the command line. `nix --version` reports
that Nix release, and `cranix --version` cranix's own, for example
`cranix 0.5.1 (compatible with Nix 2.35.6)`. Newer Nix features are
taken over only when cranix moves to a newer Nix release, which is a
minor release of cranix and is named in [CHANGELOG.md](CHANGELOG.md).

- **Target version:** cranix has a single target, Nix 2.35.6. It follows
  that release alone, writes only the formats of Nix 2.35.6, and reads
  older data where it supports it. There is no mode that writes the
  formats of an earlier Nix. [docs/comparison.md](docs/comparison.md) has
  the details.
- **Releases:** only the newest release is supported; before 1.0 there
  are no maintenance branches, so fixes, security fixes included, come in
  the next release.
- **Systems:** x86_64 and aarch64 Linux with systemd, aarch64 and x86_64
  macOS, and NixOS and nix-darwin through the modules in `nix/`. They are
  built and tested in CI, except for x86_64 macOS: it is built on such a
  machine for each release, and CI compares its derivations with those of
  Nix, while the daemon and the installer are not tested there.
- **Compatibility bugs:** any difference from Nix 2.35.6's observable
  behaviour is a bug unless [docs/comparison.md](docs/comparison.md)
  lists it as intended.
- **Security:** report vulnerabilities privately, as
  [SECURITY.md](SECURITY.md) describes. Releases are signed; see
  [RELEASING.md](RELEASING.md) for the assets and how to verify them.

The core crate has no knowledge of the evaluator or the file system layout of
a store, so it can be reused by tools that only need hashing, NAR or
derivation handling.

## Design

**Evaluator.** Source is parsed by a hand-written recursive-descent parser
(string and path bodies are lexed on demand, so interpolation nests without a
lexer state stack). A compile pass lowers the syntax tree to an IR in which
every statically bound variable is a `(depth, slot)` pair; only names that
can only come from `with` are looked up by name at run time. Undefined
variables are reported before evaluation starts. Nested attribute paths
(`a.b.c = 1; a.b.d = 2;`) are merged at compile time.

Parsed files are cached on disk under `$XDG_CACHE_HOME/cranix/ast` (default
`~/.cache/cranix/ast`) in a compact binary form with a shared string table,
keyed by the SHA-256 of the cranix version, the source text and the
directories that path literals resolve against. A file that was not changed
since is found by its path, inode, size and times alone. Files in the cache
are decoded instead of lexed and parsed; entries are written by a background
thread, and a damaged entry is parsed again. `CRANIX_AST_CACHE=0` turns the cache off.

`CRANIX_EVAL=vm` runs a bytecode VM in place of the tree walker. Each file,
lambda body and thunk body is compiled on first use into a chunk of ops on
a value stack; the ops share the tree walker's operations, and the error
frames and positions the walker adds around a sub-expression are regions
over its ops. Results, errors and traces are the same as the
tree walker's; the VM is up to 6% slower on nixpkgs, and the profile in
[docs/comparison.md](docs/comparison.md) shows why it is not the default
and why there is no JIT.

Compiled expressions are leaked to `&'static`. Values are a 16-byte enum of
immediates and reference-counted pointers. A lazy value is an expression and
its environment in the set entry, list item or variable that holds it, and
the result replaces it there; only a value with several places gets a thunk
of its own. Attribute selections remember the index where they last found
their key; attribute sets are sorted vectors keyed by interned symbols
(pointer equality, string ordering), so `attrNames` needs no sort. Thunks black-hole while being forced (infinite
recursion detection) and restore themselves when forcing fails, which keeps
`tryEval` semantics identical to Nix. `map`, `genList` and friends allocate
dedicated application thunks instead of boxed closures.

Memory is reference counted. Cyclic structures (recursive sets, `let`) are
not reclaimed while an evaluation runs, which suits one-shot CLI evaluation.
To keep that affordable, `a // b` with a small `b` on a large `a` is a layer
over the shared `a` (overlays and bootstrap stages do not copy the package
set), `mapAttrs` results share one function and the attribute's interned
name, and `intersectAttrs` walks its smaller argument. A set that nothing
else uses gives its entries to the result of `//`. Evaluating nixpkgs takes
less memory than Nix 2.35.6 and Lix need, and less time than Nix except for a
whole NixOS system, which takes about 1% more, as the table under
[Profiling](#profiling) shows.

**Store.** A store has a *logical* directory (the one baked into hashes) and
a *physical* one. By default the logical directory is `/nix/store` and
objects live below `~/.local/share/cranix/nix/store` (a chroot store), so
evaluation results are identical to a regular Nix install without needing
root. `--store DIR` selects a store whose logical and physical directories
coincide, and `--store local?root=DIR` a chroot store below `DIR`, as in Nix.
Under the names of Nix, `--store DIR` is a chroot store too. Builds in a chroot
store need Linux, where they always run in the sandbox: it shows them the
objects at their logical paths. `--store local` is the system store
at `/nix`; with `local?use-roots-daemon=true` (and the experimental
feature `local-overlay-store`) the collector asks `nix store roots-daemon`
on `/nix/var/nix/gc-roots-socket/socket` for runtime roots instead of
reading `/proc`, as a daemon running as an unprivileged user must. With
`ignore-gc-delete-failure=true` it goes on after a path that it cannot
delete.

Path metadata lives in Nix's SQLite database, `var/nix/db/db.sqlite`
beside the store directory (`/nix/var/nix` for `--store /nix`,
`DIR/nix/var/nix` for `--store local?root=DIR`), created as `nix-store
--init` creates it when the store is new. cranix reads and writes
validity, references, derivers, signatures, content addresses, derivation
outputs and realisations there in the schema of Nix, holding
`db/big-lock` shared and writing through SQLite's write-ahead log as Nix
does, so either tool can add, build and collect while the other runs. The
store keeps its GC roots in Nix's `gcroots` (indirect roots in
`gcroots/auto`) and its temporary roots in `temproots/<pid>`; a collection
takes Nix's `gc.lock` and answers on `gc-socket/socket`, and both
collectors honour each other's roots. Objects are
canonicalised (read-only, mtime 1) and registered after they are complete.
Store paths that are not in this store are read from the host's `/nix/store`,
so nixpkgs checkouts there can be imported directly.

**Builder.** `realise` loads the derivation graph, prunes everything whose
outputs are valid and runs a ready-queue scheduler over a thread pool (`-j`).
Builders get Nix's environment (`NIX_BUILD_TOP`, `HOME=/homeless-shelter`,
`PATH=/path-not-set`, `passAsFile`, `NIX_ATTRS_JSON_FILE` for structured
attributes, `impureEnvVars` for fixed-output derivations). Outputs are
scanned for references against the input closure with a windowed scanner,
fixed-output hashes are verified, logs are kept per derivation and the tail
is shown on failure. `builtin:fetchurl` is implemented with `curl`.
Each builder runs in a session of its own, without the terminal of the
caller, and its process group is killed when it exits,
fails or exceeds `timeout` or `max-silent-time`.

**Sandbox.** The `sandbox` setting (`true`, `false` or `relaxed`; enabled by
default on Linux, disabled on macOS, as in Nix) confines builders to their
input closure, `sandbox-paths` and their build directory. On Linux the
builder is PID 1 of new user, mount, PID, IPC, UTS and network namespaces,
in a chroot assembled from bind mounts (inputs and sandbox paths read-only)
with minimal `/dev`, `/proc`, `/dev/shm`, a writable `/tmp`, the build
directory at `/build`, hostname `localhost`, a loopback-only network and
Nix's `/etc/passwd`, `/etc/group` and `/etc/hosts`. As in Nix, Linux
builds run without address space randomisation, and `i686-linux` builds on
x86_64 (and 32-bit ARM builds) with the 32-bit personality. Inside, it is `nixbld`
(uid 1000, gid 100), mapped to the invoking user, so no privileges are
needed. On macOS it runs under `sandbox-exec` with a profile generated like
Nix's, honouring `__impureHostDeps` (within `allowed-impure-host-deps`),
`__sandboxProfile` and `__darwinAllowLocalNetworking`. Fixed-output
and impure derivations keep network access. In relaxed mode `__noChroot`,
fixed-output and impure derivations build unconfined. Where the kernel does not allow
user namespaces, builds of root with build users are sandboxed without one.
Other builds run unsandboxed there with a warning (`sandbox-fallback`, default
`true`), except in a store below another root, where they fail.

**Substitution.** Before building, `realise` asks the configured binary
caches (default `https://cache.nixos.org`) for the missing outputs of each
derivation; derivations whose outputs are all available are fetched with
their closures instead of built, and their inputs are skipped. Lookups and
downloads run in parallel (`max-substitution-jobs`). NARs are streamed from
`curl` through the decompressor (xz, zstd, bzip2 or none) into the store
while the file and NAR hashes are checked, and paths are registered in
dependency order once their references are valid. With `require-sigs`, a
narinfo must carry an ed25519 signature by one of `trusted-public-keys` over
Nix's fingerprint, or be content-addressed, or come from a cache whose URL
has the parameter `trusted=true`. Cache URLs take Nix's parameters
`priority`, `trusted`, `compression` and `secret-key`
(`https://host/cache?priority=10&trusted=true`). `builtins.storePath` substitutes
missing paths the same way. Caches hold `/nix/store` paths, so substitution
applies to the default chroot store. HTTP requests are retried on
connection errors, 408, 429 and most 5xx (the `filetransfer-retry-*`
settings, or `retry-*` parameters of the cache URL), and take
credentials from `netrc-file` (default `~/.config/cranix/netrc` if it exists,
else `/etc/nix/netrc`). Lookups,
including misses, are remembered per cache under the store's
`narinfo-cache` directory for `narinfo-cache-positive-ttl` (30 days) and
`narinfo-cache-negative-ttl` (1 hour). `copy --to` uploads each NAR before
the narinfo that names it, so an interrupted upload never leaves a narinfo
without its NAR.

Content-addressed outputs are substituted through their realisations:
`realise` reads `realisations/<id>.doi` from the caches and, with
`require-sigs`, uses one only if it carries a signature by one of
`trusted-public-keys` over Nix's realisation fingerprint. Realisations the
store registers, from its own builds or from daemon clients, are signed
with `secret-key-files`, and `copy --to` uploads the realisations of the
outputs it copies, signed with the copy keys.

**Upload while building.** With `upload-to` (`build --upload-to URL`), each
output goes to that cache as soon as it is built and registered, while
later builds run, on `upload-jobs` threads (default 4). `copy --to` makes
up to `http-connections` uploads at a time. Any cache URL works, the registry caches included. A path is uploaded only once every
path it references is in the cache, and its NAR before its narinfo, so the
cache holds complete closures at every moment, also when the build is
stopped half way. At the end the closures of the requested outputs are in
the cache, substituted and already present paths included, with the
realisations of content-addressed outputs. Uploads are signed with
`secret-key-files` and the URL's `secret-key`. A failed upload prints a
warning with the URL's secrets hidden, keeps the paths that refer to the
failed one out of the cache, and fails the build only with
`upload-required` (`--upload-required`). The daemon uploads what it builds
for its clients, and a store using remote builders uploads the outputs
they return, through the same queue.

```sh
cranix --store ~/build build --upload-to 'file:///tmp/cache?compression=zstd' --secret-key-files ./key ./default.nix
cranix build --upload-to 'gitlab://gitlab.example.com/group/project?token-file=/run/secrets/gl' --upload-jobs 8 .#hello
```

**Choosing what goes into a cache.** `copy --to` and uploads while
building take the same filters. Each chosen path goes up with its runtime
closure, and a path whose closure holds a left-out path is left out too,
so a cache only ever holds complete closures.

| `copy` flag | upload setting | effect |
|---|---|---|
| `--type TYPES` | `upload-types` | take these kinds of paths from the derivation graph of the given paths (a `.drv`, or an output's deriver): `source`, `drv`, `drv-out-path`, `fixed-output-drv`, `fixed-output-out-path`, `build-drv`, `build-out-path`, `toplevel-drv`; without types, the given paths themselves |
| `--exclude-host GLOB` | `upload-exclude-hosts` | leave out outputs of fixed-output derivations whose `url` or `urls` name a matching host (`*.github.com`) |
| `--exclude-name GLOB` | `upload-exclude-names` | leave out derivations whose name matches, their outputs, and everything built from them |
| `--exclude-class system\|test` | `upload-exclude-classes` | the same for built-in name patterns: `system` for the parts of one machine (`nixos-system-*`, `etc`, `etc-*`, `unit-*`, `initrd*`, `system-path`, `system-units`, `user-units`, `*.pam`, `udev-rules`, `tmpfiles.d`, `security-wrapper-*`, `X-Restart-Triggers-*`, `*-image`, `*.img`, `*.iso`, …), `test` for `vm-test-run-*`, `nixos-test-*`, `*-test`, `*-tests` |
| `--exclude-local` | `upload-exclude-local` | leave out outputs of derivations with `preferLocalBuild = true` or `allowSubstitutes = false`, except fixed-output ones (nixpkgs' fetchers set `preferLocalBuild` too) |

Name and class matches spread to everything built from the derivation,
also without a runtime reference: a package built against generated
configuration is as specific as the configuration. Host and local-build
matches apply to outputs only, so the `.drv` files of the derivations built
from them stay complete. Paths missing from the local store are left out
with a warning that lists them. `copy --dry-run` prints `copy PATH (TYPE)`
for each path it would upload (`reference` for paths taken as part of a
closure) and `skip PATH: REASON` for each one it leaves out.
`copy --to-nars DIR` writes the selection as `DIR/<path>.nar` files with
`DIR/index.json` (path, NAR hash and size, references, deriver,
signatures, in upload order); `--to file:///DIR` writes a binary cache.

A shared cache for generic builds, filled while building a system image:

```sh
cranix build .#targetImage --upload-to 'gitlab://gitlab.example.com/group/common-cache?token-file=/run/secrets/gl' \
  --upload-exclude-classes system --upload-exclude-local --upload-exclude-names 'myproject-*'
cranix copy --to-nars /tmp/x --dry-run --type build-drv --exclude-class system --exclude-local ./image.drv
```

**Registry caches.** The package registry of a GitLab or GitHub project
serves as a binary cache:

* `gitlab://HOST/GROUP/PROJECT` keeps files in the project's GitLab generic
  package registry (`https://HOST/api/v4/projects/GROUP%2FPROJECT/packages/generic/PACKAGE/VERSION/FILE`).
* `github://OWNER/REPO` keeps them in the GitHub container registry
  (`ghcr.io/OWNER/REPO/PACKAGE`). Each file is an OCI manifest tagged
  `VERSION.FILE` whose one layer is the file, stored as a content-addressed
  blob. `registry=URL` names another OCI registry.

Files are grouped into registry packages. A narinfo goes to
`nix-<first two characters of its hash>`, realisations and logs to
`nix-meta`, and NARs by the `layout` parameter: `hash` (the default, by
the first two characters of the file hash, beside the narinfos), `name`
(one package per store path name without its version, such as `hello`) or
`group=NAME` (one package for everything, for example all a release
needs). The package of a NAR is part of the `URL:` in its narinfo, so
reading needs no layout. `version` (default `v1`) is the package version
(GitLab) or tag prefix (GitHub). `nix-cache-info` is answered locally
(`StoreDir: /nix/store`, or `store-dir=DIR`). File names are checked before
any request is sent: segments of `[A-Za-z0-9._+:!=-]`, none empty, `.` or
`..`; other characters are escaped in registry file names and tags.

Reads (`GET`, `HEAD`) send the read token and uploads the write token, each
standing in for the other when only one is given: `read-token-file=FILE`,
`write-token-file=FILE` or `token-file=FILE` for both, otherwise the
`access-tokens` entry of the host (`gitlab.example.com=TOKEN`, or
`github.com=TOKEN` for ghcr.io). GitLab tokens go in `PRIVATE-TOKEN`
(`Deploy-Token` for `gldt-` tokens, `JOB-TOKEN` with `token-type=job`).
For GitHub the token is exchanged at the registry's token endpoint for a
bearer token per repository. Messages hide all tokens.
`scheme=http` talks plain HTTP to a GitLab host.

```sh
cranix copy --to 'gitlab://gitlab.example.com/group/project?write-token-file=/run/secrets/gl&secret-key=/path/to/key' ./result
cranix --option extra-substituters 'github://owner/repo?layout=name' build .#hello
cranix cache serve --listen 127.0.0.1:5000 'gitlab://gitlab.example.com/group/project?token-file=/run/secrets/gl'
nix copy --from http://127.0.0.1:5000 /nix/store/...-hello-2.12.1
```

`cache serve [--listen ADDR:PORT] URL` answers `GET` and `HEAD` for the
files of any cache URL cranix opens, so that Nix and other HTTP clients read
a registry cache. It prints its URL (`http://127.0.0.1:5000` by default)
and streams NARs as they arrive.

**S3 caches.** `s3://BUCKET[/PREFIX]` keeps a binary cache in an S3 bucket
or an S3 compatible object store, in the layout Nix uses, so Nix reads and
writes the same bucket. Requests are signed with AWS signature version 4,
with the first credentials of `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`
and `AWS_SESSION_TOKEN`, a session of `aws sso login`, `~/.aws/credentials`
and `~/.aws/config` (keys or a role to assume), a web identity token
(`AWS_WEB_IDENTITY_TOKEN_FILE` and `AWS_ROLE_ARN`), the container
credentials endpoint and the instance role of an EC2 instance. `profile`,
else `AWS_PROFILE`, else `default` names the profile. Without any
credentials, requests go unsigned and read public buckets. `fetchurl` and
`fetchTarball` download `s3://BUCKET/KEY` URLs the same way, with
`versionId` for one version of the object. The parameters are Nix's:

* `region` (default `us-east-1`), `profile`, `scheme` (`https` or `http`);
* `endpoint=HOST[:PORT]` (or a URL) for an S3 compatible service, which is
  addressed by path (`ENDPOINT/BUCKET/KEY`); AWS buckets are addressed as
  `BUCKET.s3.REGION.amazonaws.com`, and `addressing-style=path|virtual`
  overrides either;
* `storage-class` for the objects that are uploaded;
* `multipart-upload=true` uploads files larger than `multipart-threshold`
  (default 100 MiB) in parts of `multipart-chunk-size` (default 5 MiB).

Every cache URL also takes `compression` (`xz`, `zstd`, `bzip2`, `gzip`,
`br`, `lz4`, `lzma` or `none`), `compression-level`, `parallel-compression`,
`secret-key`, `secret-keys` (separated by commas), `write-nar-listing`,
`index-debug-info`, `priority` and `trusted`. HTTP and S3 caches take
`narinfo-compression`, `ls-compression` and `log-compression`, and HTTP
caches `tls-certificate` and `tls-private-key`.

```sh
cranix copy --to 's3://my-cache?region=eu-central-1&secret-key=/path/to/key' ./result
cranix build --upload-to 's3://cache?endpoint=minio.example.org:9000&scheme=http' .#hello
cranix --option substituters 's3://my-cache?region=eu-central-1' build .#hello
```

Another store of the machine serves as a substituter too: `auto`, `daemon` or
`local` is the one in `/nix`, and `local?root=DIR` or `DIR` one below `DIR`.
Its paths need a trusted signature like those of a cache, unless the URL has
`trusted=1`:

```sh
nix-build --store /mnt --extra-substituters 'auto?trusted=1' '<nixpkgs>' -A hello
```

Keys and session tokens go to curl on its standard input and never appear
in messages, which show cache URLs with their secrets redacted.

**SBOMs.** `cranix sbom INSTALLABLE` (or a file, `--expr`, `-A`) writes a
software bill of materials as CycloneDX 1.6 JSON, as SPDX 2.3 JSON with
`--format spdx` or as SPDX 3.0.1 JSON-LD with `--format spdx3`, to standard
output or `-o FILE`. It builds or substitutes
the outputs and follows their runtime references; for a path from the host
store, the references come from a scan for the hashes of the build graph.
`--build-time` takes the build graph instead and needs no outputs.

* Components: the outputs of one derivation form one component, named by
  `pname` and `version` (else the name split before the version), with each
  store path as a `nix:store_path` property. Paths without a version, such
  as sources and generated files, are no components; dependencies pass
  through them. Downloads (fixed-output derivations) are the sources of the
  components that use them, with their URL and file hash.
* Identifiers: `pkg:nix/NAME@VERSION`, and the ecosystem purl where the
  derivation shows one (`pkg:pypi` for Python packages, `pkg:npm` with
  `npmDeps`, `pkg:cargo` with `cargoDeps`, `pkg:golang` from a Go binary's
  main module), which CycloneDX gets as `purl` and the others as
  properties. CPEs are `meta.identifiers.cpe`, else built from name and
  version with an unknown vendor.
* Metadata: licences (SPDX IDs, other licences by name), descriptions and
  homepages come from `meta` of the derivations reachable from the
  evaluated value through its build-input attributes. For a NixOS
  configuration (`.#nixosConfigurations.NAME`) the SBOM describes
  `config.system.build.toplevel`, and the metadata also comes from
  `environment.systemPackages`, `systemd.packages`, `services.udev.packages`,
  the kernel and `hardware.firmware`.
* Linked code, by default from the derivations: crate downloads
  (`crate-NAME-VERSION.tar.gz`), the `Cargo.lock` of the vendored
  `cargoDeps` (a tarball or directory), the `modules.txt` of `goModules`, and
  the downloads of npm, pnpm, Yarn, Bun, NuGet, Maven, Gradle, Composer, Mix
  and Zig. They are fetched when missing (`--no-fetch-deps` keeps to
  what is in the store), and listed below the package as nested
  components with `cranix:found-in`. Packages that a lock file of npm or
  Composer marks as only for development are left out, unless Composer
  installed them. The other package
  managers do not mark them, so that their lists also have tools of the build,
  such as the plugins of Maven.
* `--scan-binaries` also reads ELF and Mach-O files: the module list of Go
  binaries and the crate list `cargo auditable` writes into `.dep-v0`, and
  names executables with statically linked code and no such list
  (`cranix:unlisted-binary`), so the gaps show. `--scan-sources` reads
  `Cargo.lock` and `package-lock.json` files in unpacked sources.
* `cranix sbom lock Cargo.lock|package-lock.json` writes the SBOM of a lock
  file, and `--merge DOC` adds the components of CycloneDX documents to an
  SBOM, with their licences, creators, hashes and the components inside them.
  Of several with the same `bom-ref`, the first stays. `--part PACKAGE` adds a
  package that is shipped as well, such as a boot loader.
* SPDX 3.0.1 has a `build_Build` for each derivation. `--sources FILE|DIR`, with
  the records of `cranix compiled-sources`, lists the source files that the
  compilers read as inputs of the build, which `sbom-cve-check` uses to leave
  out CVEs in code that was not compiled. Name such a file `*.spdx.json` for it.
* `--profile bsi` writes a CycloneDX or SPDX 3.0.1 document with the data fields that the
  guideline [BSI TR-03183-2](https://www.bsi.bund.de/dok/TR-03183-en), version
  2.1.0, requires. Each package contains its executable files and archives with
  their SHA-512. Creators are homepages or project pages, licences are SPDX
  expressions, `compositions` says whether the dependencies are complete, and
  the property `cranix:incomplete` why they are not.
  `--creator EMAIL|URL`, or the setting `sbom-creator`, names who makes the
  SBOM. The timestamp is `SOURCE_DATE_EPOCH`, else the current time. The CVEs
  that patches fix are left out, and `--write-vex FILE` writes them as OpenVEX;
  `vuln-scan` still takes them from the names of the patches.
* `cranix sbom check FILE` names the required fields that a CycloneDX or SPDX 3
  document of any tool lacks, by component, and exits with 2 if there are any.
* Without a profile the output is deterministic: no timestamp, components and
  dependencies sorted, and the serial number (SPDX: the namespace) a UUID made
  from the content. SPDX requires a creation time; it is `SOURCE_DATE_EPOCH`, else
  the Unix epoch.

```sh
cranix sbom nixpkgs#ripgrep -o ripgrep.cdx.json
cranix sbom .#nixosConfigurations.target --build-time --format spdx -o system.spdx.json
cranix sbom lock ./Cargo.lock -o deps.cdx.json
cranix sbom .#app --profile bsi --creator security@example.org -o app.bsi.json
cranix sbom check app.bsi.json
```

**Vulnerability scanning.** `cranix vuln-scan SBOM` checks a CycloneDX
SBOM from `cranix sbom` against a local database of OSV advisories and NVD
CVEs and fails while a finding that nobody assessed remains:

```sh
cranix vuln-db update                      # OSV (PyPI, crates.io, npm, Go, NuGet, Maven, Packagist, Hex, Linux), the NVD feeds, KEV and EPSS
cranix sbom .#app -o app.cdx.json
cranix vuln-scan app.cdx.json --vex release.vex.json --fail-on high,exploited --max-db-age 7d --report findings.json
```

* The database lives in `~/.cache/cranix/vulndb` (`--db DIR`) as an SQLite
  file with the time of the update. `vuln-db update` downloads the OSV
  dumps of `--ecosystems` and the NVD 2.0 feeds of `--nvd-years` (or
  `--no-nvd`), CISA's catalogue of known exploited vulnerabilities (KEV,
  `--no-kev`) and the EPSS scores (`--no-epss`), which estimate the
  probability that a CVE is exploited in the next 30 days. `vuln-db import
  --osv FILE|DIR|ZIP --nvd FEED.json[.gz] --kev FILE.json --epss
  FILE.csv[.gz]` builds one from files already at hand, such as a mirror.
* Ecosystem packages (`pkg:pypi`, `pkg:cargo`, `pkg:npm`, `pkg:golang`, also
  the crates and Go modules nested in a package) are matched against the
  OSV advisories of their ecosystem, by `introduced`/`fixed`/`last_affected`
  ranges and listed versions.
* Other components are matched against the NVD by CPE product: the product
  of the component's CPE (or its name, with `-` and `_` treated alike), any
  vendor unless the SBOM's CPE names one, and the release part of the
  version (`5.2p37` is `5.2`) against the CVE's exact version or range.
  Extensions of another system that have the same name are left out, by the
  platform (`target_sw`) in the CVE, for example those of WordPress if the
  SBOM has no WordPress, and so are the packages of another language for a
  component whose language is known. A component that Nix generated, such as
  the configuration directory `dbus-1`, is not matched if the SBOM has the
  version that it is named after. The report lists what was left
  out under `otherProducts` with the reason.
* The Linux kernel is also matched against the records of its developers,
  who assign its CVEs (OSV's ecosystem `Linux`). They add the CVEs that the
  NVD has not analysed. A CVE of the NVD that they say is fixed in the
  stable series of the kernel is no finding: the report lists it under
  `fixedInSeries` with the version that has the fix. Where OSV does not
  name the series, the range of the NVD decides.
* Findings in code that the build did not compile are dismissed with
  `--sources`, by the records of [compiled source
  files](docs/compiled-sources.md#dismissing-cves), and written as OpenVEX with
  `--write-vex`.
* A patch of the package clears the vulnerabilities that it fixes. The SBOM
  has the patches of each derivation (`pedigree.patches` in CycloneDX, with
  their hashes in `cranix:patch` properties). The patches fix an advisory
  when their file names or addresses name each of its CVEs, or when they
  are all the commits that it gives as fixes. A reverted patch, one part of
  a fix, and a patch for tests or a regression fix nothing
  (`cranix:partial-patch`). A patch that nixpkgs names after a CVE counts as
  its fix, also when it has only some files of a commit. The report lists each cleared vulnerability with
  its patches under `fixedByPatch`. An OpenVEX statement decides the rest:
  `fixed` clears a CVE that only the text of a patch mentions, and
  `affected` keeps one that a patch or the kernel's series would clear.
* The findings that are known to be exploited come first, then those with
  the highest EPSS and CVSS scores. The report has both as `exploited` and
  `epss`.
* A vulnerability appears once per product and version, listing every
  component that maps to it.
* `--vex FILE` (repeatable) reads OpenVEX 0.2.0 and CSAF 2.0 documents. A statement names
  the vulnerability (or an alias), products by purl (a purl without a
  version names every version) or `bom-ref`, and a status. `not_affected`
  (which needs a `justification` or `impact_statement`) and `fixed` remove
  the finding; `affected` and `under_investigation` keep it in the report
  as assessed. Later statements win.
* Exit codes: 0 when no unassessed finding of at least `--fail-on` severity
  (`any`, the default, `low`, `medium`, `high`, `critical`) remains, or with
  `exploited` none that is known to be exploited (`high,exploited` checks
  both), 2 when
  one does, 3 when the database is missing, broken or older than
  `--max-db-age` (`7d`, `12h`; without it, a database older than a week
  gives a warning), 64 for wrong arguments. Findings without a score count at every
  threshold. Severities are CVSS base scores (CVSS 3 vectors are computed),
  else the advisory's own severity.
* `--report FILE` writes the remaining findings as JSON: ID, aliases,
  severity, score, what matched, the components and the assessment.

Matching by product name has limits. cranix knows the other names of curl,
Expat, Node.js and Python in the NVD. Another Nix package whose name differs
from the product (`gtk4` against `gtk`) misses CVEs, and a name shared by
unrelated software can match CVEs of the other one; a CPE in
`meta.identifiers.cpe` with its vendor makes the match exact. CVEs that the NVD has not analysed are found for the
kernel and for packages of PyPI, crates.io, npm, Go, NuGet, Maven, Packagist
and Hex. Versions are compared by their release part and
an upstream patch release such as `p2` of `1.9.17p2`.
NVD ranges written for another versioning scheme compare loosely.

**EU Cyber Resilience Act.** `cranix cra` supports the duties of a
manufacturer that concern vulnerabilities and their documentation:

```sh
cranix cra release .#app -o releases --support-until 2031-12-31 --vex release.vex.json --sign
cranix cra watch releases                  # what is new in the releases that are still supported
cranix cra diff releases/app-1.4 releases/app-1.5   # what an update fixes, and what changed
cranix cra report CVE-2026-1234 releases --aware 2026-12-30T14:05:00+01:00 -o CVE-2026-1234.md
cranix cra advisory CVE-2026-1234 releases --publisher publisher.json -o draft.json   # CSAF 2.0, for users
```

`release` keeps the SBOM, provenance, compiled source files, assessments and
scan in one directory with a signed list of the files, and keeps nothing
while a finding is not assessed. `report` drafts the early warning, the
notification and the final report with the affected releases and the
deadlines. A person decides and submits. [docs/cra.md](docs/cra.md) tells
which requirement each part supports and what stays with the manufacturer.

**Example.** [`examples/nixos`](examples/nixos) is a small NixOS system on
`nixos-26.11` with a lock file of its own. The weekly workflow
[`example-sbom.yml`](.github/workflows/example-sbom.yml) updates it, runs
`cranix sbom` for it in CycloneDX and SPDX form and `cranix vuln-scan`
against a fresh database, writes the revision and the findings by severity
in its job summary, uploads the three documents as the artifact
`example-sbom` and commits them to [`examples/sbom`](examples/sbom)
through a pull request when the revision changed. The documents are
deterministic: two runs on one revision give identical files (about
0.5 MB CycloneDX and 0.6 MB SPDX for 540 components).

**Hardware and remote signing.** Every place that signs (`store sign`,
`copy --to`, upload while building, `cache serve --sign`, `provenance`,
realisations and OCI manifests) takes a key file, a PKCS#11 key whose
secret stays on a token, or a remote signer.

```sh
cranix --pkcs11-module /path/to/opensc-pkcs11.so key generate-secret --pkcs11 'pkcs11:token=cranix;object=cache-key?x-key-name=cache-1'
cranix --secret-key-files 'pkcs11:token=cranix;object=cache-key?x-key-name=cache-1' --pkcs11-pin-file ./pin copy --to s3://bucket .#app
cranix --signer 'ssh://signer.example?key=cache-1' build --upload-to s3://bucket .#app
```

* `secret-key-files`, a cache's `secret-key` and `store sign --key` take
  RFC 7512 PKCS#11 URIs, opened with `pkcs11-module` and the PIN from
  `pkcs11-pin-file` or a prompt. Tokens need PKCS#11 3.0 Ed25519 (Nitrokey 3,
  YubiKey 5.7+, SoftHSM 2.6+); others are refused. `key generate-secret
  --pkcs11` makes a non-extractable key on the token and `key
  convert-secret-to-public` reads its public half. Nix reads
  `secret-key-files` as file names, so URIs and the new settings go in
  `cranix.conf` or `CRANIX_CONFIG`; cranix warns about a URI in a file
  Nix reads.
* `cranix signer serve` runs on the host with the key, over SSH
  (`--stdio`) or a Unix socket, and answers batched fingerprint requests.
  It signs a path only when it hashed the path's NAR from
  `signer-verify-from` itself or the path's provenance is signed by one of
  `signer-trusted-builders`, at most `signer-rate-limit` signatures a
  minute, and appends every decision to `signer-audit-log`. Build machines
  name it with `signer = ssh://…` or `unix://…` and hold no key.
* `github://` caches with `sign-manifests=true` push a cosign signature for
  each manifest, which `cosign verify --key` checks with the key from
  `key convert-public-to-pem`.
* [docs/signing.md](docs/signing.md) describes key references, the signer
  and its policy, and [docs/nitrokey.md](docs/nitrokey.md) a manual check
  with a Nitrokey 3.

**Build provenance.** `cranix provenance INSTALLABLE` (or a file, `--expr`,
`-A`) builds the installable and writes, for each output, an in-toto
Statement v1 with a SLSA Provenance v1 predicate, one per line (JSON Lines):

```sh
cranix provenance .#app -o app.provenance.jsonl
cranix provenance .#app --sign --to gitlab://group/project
cranix provenance verify app.provenance.jsonl --public-key ./cache-key.pub
cranix provenance verify --from gitlab://group/project /nix/store/...-app-1.0
```

* The subject is the output path with the SHA-256 of its NAR (its
  `NarHash`). The build definition names the derivation and output, and
  lists the `.drv` file, the input sources and the outputs of the input
  derivations with their NAR hashes; its internal parameters hold the
  system, the system features, the sandbox mode, paths and allowed host
  dependencies, `timeout` and `max-silent-time`. The builder is cranix and
  its version. [docs/provenance.md](docs/provenance.md) describes the
  build type.
* Statements hold no wall-clock time and their keys are sorted, so the same
  build gives the same statements on every run.
* `--sign` wraps each statement in a DSSE envelope signed with the ed25519
  keys of `secret-key-files`; `keyid` is the key name.
* `--to URL` (which signs) stores each envelope as `<hash>.provenance.json`
  beside the narinfo of the output, in any binary cache that `copy --to`
  takes, the registry caches included.
* `provenance verify` reads envelopes from a file (or stdin) or, with
  `--from URL PATH...`, from a cache. Each needs a valid signature by a key
  of `trusted-public-keys` or `--public-key` (a key or a file holding one),
  an in-toto statement as payload, and, for paths this store holds,
  subject digests that match their NAR hashes.

**Compiled source files.** With `record-sources = true`, cranix notes on Linux
which source files the compilers of each build read, with their hashes, and
which ones in the source tree none did. `cranix compiled-sources` writes these
lists as in-toto statements:

```sh
cranix compiled-sources .#app --rebuild -o app.sources.jsonl
cranix compiled-sources .#app --sign --to gitlab://group/project
cranix compiled-sources --debug-info $(cranix build .#app.debug)
```

* The build is watched through the kernel, so packages need no change, and
  derivations and output paths stay as they are. It works for any compiled
  language and for the Linux kernel.
* `--rebuild` records packages that came from a cache by building them again,
  and says whether the outputs are identical. `--debug-info` reads the source
  files from DWARF debug information instead.
* [docs/cra.md](docs/cra.md) maps `cranix cra` to the articles of the EU Cyber
  Resilience Act.
* [docs/compiled-sources.md](docs/compiled-sources.md) describes what counts as
  compiled, and the format.

**Release sources.** `cranix source-archive INSTALLABLE` (or a file,
`--expr`, `-A`) bundles every source the build graph of the installable is
made from, for the documentation and retention duties of the EU Cyber
Resilience Act:

```sh
cranix source-archive .#app -o app-1.0-sources
cranix source-archive .#app --tarball app-1.0-sources.tar.gz
cranix source-archive .#app --drvs --to gitlab://group/project
```

* It walks the `.drv` graph (the build-time closure) of the installable and
  takes the outputs of fixed-output derivations (`fetchurl`,
  `fetchTarball`, `fetchGit`, `fetchTree`) and the local `inputSrcs` of
  every derivation, which include paths fetched during evaluation, with the
  closure of their references. `--drvs` adds the derivations, so the exact
  build graph rebuilds without evaluating again.
* Missing downloads are substituted, or else built, inputs first. Nothing
  that is not fixed-output is built: a download whose fetcher needs such a
  derivation that is not in the store counts as unavailable. `--no-fetch`
  takes only what the store holds.
* The bundle is a binary cache: `-o DIR` writes it to a directory,
  `--tarball FILE` to a gzip-compressed tar archive (the same bytes on every
  run), and `--to URL` to any cache that `copy --to` takes (`file://`,
  `s3://`, `gitlab://`, `github://`, HTTP), signed with the keys of
  `secret-key-files`. The filters of `copy` (`--exclude-host`,
  `--exclude-name`, `--exclude-class`, `--exclude-local`) leave sources out.
* `sources.json` at its root lists each entry with its kind (`fetched`,
  `local` or `derivation`), the derivation that fetches it, its URLs, its
  hash as the derivation states it, the licences of the packages that use
  it and those packages. A source that cannot be fetched has
  `"available": false` and a `reason`, is counted in `missing` and makes the
  command exit non-zero after the bundle is written; one a filter left out
  has a `reason` and is counted in `excluded`.
* All its paths are content-addressed, so `cranix copy --from URL PATH...`
  takes them into a store without signatures, and the release rebuilds
  there without network access.
* Paths that import-from-derivation creates exist only after a full
  evaluation that builds them; the bundle holds those that the evaluation
  before it produced.

**Reproducibility checks.** `cranix build --check` (or `--rebuild`) builds
the installable as usual, then rebuilds each of its derivations and compares
the result with the outputs already present, as `nix build --rebuild` does.
It fails with one line per differing file, and the first differing line of
text files:

```text
error: output '/nix/store/...-stamp' of '/nix/store/...-stamp.drv' differs from its rebuild:
  share/stamp: contents differ at line 1
    - Sat Nov 28 10:23:42 CET 2026
    + Sat Nov 28 10:23:43 CET 2026
the rebuild is kept at '/nix/store/...-stamp.check'
```

The existing outputs stay registered and return to their paths whatever the
result; with `--keep-failed` a differing rebuild stays at `<path>.check`.
Outputs whose path depends on their contents (floating content-addressed
outputs) cannot be checked this way.

**Settings.** One configuration value, in `nix.conf` syntax, feeds builds,
substitution, fetchers, experimental features, remote builders and the
daemon. It is read in Nix's order, later sources winning:
`$NIX_CONF_DIR/nix.conf` (`/etc/nix/nix.conf`), the user `nix.conf`
(`$NIX_USER_CONF_FILES`, else `nix/nix.conf` under `$XDG_CONFIG_DIRS` and
`$XDG_CONFIG_HOME`, or in `$NIX_CONFIG_HOME` itself),
`~/.config/cranix/cranix.conf`, `$CRANIX_CONFIG`, `$NIX_CONFIG`, and then
the command line. Files may `include` and
`!include` others, and list settings take `extra-NAME` to append. Every
setting also has the flags Nix derives from it: `--option NAME VALUE`,
`--NAME VALUE`, `--extra-NAME VALUE` for lists and `--NAME`/`--no-NAME` for
Booleans. Settings of Nix that cranix does not use are accepted silently;
unknown ones produce one warning each. `cranix config show [NAME]` prints
the values in effect.

**Daemon and remote builders.** `cranix daemon` serves a store to Nix
clients over a Unix socket (or stdin/stdout with `--stdio`, which is what
`ssh-ng://` runs on the far side), one thread per client. It speaks the
worker protocol of Nix 2.35.6 (1.38 and its protocol features): framed
NAR transfers, log
and error messages, and the operations real clients use, from
`QueryPathInfo` and `AddMultipleToStore` to `BuildPathsWithResults`,
`BuildDerivation`, `NarFromPath` and `CollectGarbage`. Every path a
connection adds, builds or asks to keep becomes a temporary GC root that
lives as long as the connection. Build output streams to the client as
Nix's build activities, so `nix build -L` shows it live; substitutions and
resolved derivations are reported in the same stream. The daemon builds
with its own settings, so its `sandbox`, `sandbox-paths` and substituters
apply whatever the client asks for; clients may set `cores`, `timeout`,
`max-silent-time` and `useSubstitutes`, and trusted clients may enable
`ca-derivations`. Missing paths are substituted from the daemon's caches,
with signature checks, for `EnsurePath`, `BuildPaths` and
`BuildPathsWithResults`, and `QueryMissing` and the substitutable-path
queries answer from the caches. Content-addressed derivations build through
`BuildPaths` and `BuildDerivation`, `QueryRealisation` and
`RegisterDrvOutput` read and record realisations (untrusted clients need a
signature by a trusted key), and build results carry the realisations of
the outputs. Clients build
concurrently; each derivation's outputs are locked while it builds, so a
second request for it waits and then finds it built. The daemon's own user and
`trusted-users` are trusted; other clients may add content-addressed paths
only (their names are checked against their contents) and cannot build
input-addressed derivations with `BuildDerivation`.

`cranix store serve [--write]` (also `cranix --serve`, matching
`nix-store --serve`) speaks the serve protocol of `ssh://` stores and
builders, as client and server. As in Nix, `localhost` in an `ssh://` or
`ssh-ng://` URI runs the remote command directly, without ssh, unless the
URI names a port (such as a builder VM's `ssh-ng://builder@localhost:2222`).

`--store daemon`, `unix://SOCKET`, `ssh-ng://HOST` or `ssh://HOST` builds
through a daemon (or `nix-store --serve`): evaluation writes `.drv` files and sources into a local store with
the daemon's store directory, their closure is copied over, and the daemon
builds and roots the result. Remote builders come from the `builders`
setting (Nix's machines format, default `@/etc/nix/machines`); a derivation goes to the least loaded machine that
supports its system and `requiredSystemFeatures`, its input closure is
copied there, it is built with `BuildDerivation` and its outputs are copied
back, with the remote build's output shown as the local build's. Unreachable machines are skipped, and the build falls back to the
local builder when it can run the derivation.

## Usage

```bash
cargo build --release
```

On Linux, set `CRANIX_SANDBOX_SHELL` to a static shell, such as busybox, when
you build cranix this way. The sandbox shows it as `/bin/sh`, which many
packages need to build. The package in `nix/` has one. With a binary that was
built without it, `sandbox-paths = /bin/sh=/path/to/busybox` does the same.

```bash
target/release/cranix eval --expr '(import <nixpkgs> {}).hello.drvPath' -I nixpkgs=/path/to/nixpkgs
```

```bash
target/release/cranix --store ~/cranix-store build tests/build.nix -j 8 -L
```

```bash
target/release/cranix build --expr '(import <nixpkgs> {}).hello' -I nixpkgs=/path/to/nixpkgs
```

What a command prints depends on the name it runs as. As `nix`,
`nix-build`, `nix-store` and the other names of Nix it prints what Nix
2.35.6 prints: the same messages, colours and one-line progress bar on a
terminal, and the same lines elsewhere. As `cranix` or `cx` it draws a live
tree of the builds on a terminal and prints lines elsewhere, and an
evaluation error shows the steps that matter, the source and a hint
(`--show-trace` shows every step).

`--log-format` chooses how a build reports, under every name: `raw`,
`raw-with-logs`, `bar`, `bar-with-logs`, `internal-json` or `tree`. `tree`
draws the display of nix-output-monitor natively, with no other tool: the dependency graph with inputs above what needs them
(`⏵` running with a spinner, its phase, its time and the last lines of
its log, `✔` done, `⚠` failed with the tail of its log, `⏸` waiting for
N inputs, `↓` downloads with size and rate), other transfers, and a
table of builds, downloads and uploads per host with a `∑` row and the
time taken. When the command ends, the last tree stays with a line that
says what was built or failed. `tree` prints raw lines when stderr is not a
terminal, when `NO_COLOR` is set, or when the terminal is smaller than 40
× 8. `internal-json` writes Nix's `@nix` activity messages (`start`,
`result`, `stop`, `msg`, with Nix's field names and activity types), so
nix-output-monitor works as a front end. Builds through a daemon report
the daemon's activities in the same way.

```bash
target/release/cranix build tests/build.nix --log-format internal-json 2>&1 | nom --json
```

```bash
target/release/cranix copy --to 'file:///tmp/cache?compression=zstd&secret-key=/path/to/key' ./result
```

```bash
target/release/cranix --store ~/cranix-store daemon --socket /tmp/cranix.sock
```

```bash
nix-store --store "unix:///tmp/cranix.sock?store=$HOME/cranix-store/store" -q --references PATH
```

```bash
target/release/cranix --store daemon build tests/build.nix
```

```bash
target/release/cranix build tests/build.nix --builders 'ssh-ng://builder@host x86_64-linux - 4'
```

Commands: `eval` (`--json`, `--raw`, `--lazy`), `instantiate`, `build`
(`-o`, `--no-link`, `-j`, `-L`, `--keep-failed`, `--check`, `--upload-to`,
`--upload-jobs`, `--upload-required`), `provenance` and `provenance verify`,
`compiled-sources` (`--rebuild`, `--debug-info`) and `compiled-sources verify`,
`source-archive` (`-o`, `--tarball`, `--to`, `--drvs`, `--no-fetch` and the
filters of `copy`), `cra release`, `cra watch`, `cra report` and `cra verify`,
`show-derivation`,
`realisation info`,
`hash path|file|convert`, `nar dump|restore`, and
`store add|path-info|sign|closure|ls|verify|gc|serve` (`path-info --json -r
--closure-size`, for store paths, flake outputs, `--file` and `--expr`, also
against a daemon or a cache with `--store URL`), `copy --to URL` and
`copy --from URL` for `file://`, `http(s)://`, `s3://`, `gitlab://` and `github://`
caches (uploads with `PUT`; filters, `--dry-run` and `--to-nars`), `cache serve`, and
`key generate-secret|convert-secret-to-public`, `config show [NAME]`, and
`daemon` (`--stdio`, `--socket`, `--force-trusted`, `--force-untrusted`),
`nix-env` (`-i`, `-e`, `-u`, `--set`, `-q` with `-a`, `-s`, `-P`,
`--out-path`, `--json` and `--meta`, `--set-flag`, `--rollback`,
`--switch-generation`, `--list-generations`, `--delete-generations`),
`profile install|remove|upgrade|list|rollback|history|diff-closures|wipe-history`,
`completion bash|zsh|fish` and `man [--out DIR]`.
Global options: `--store`, `-I`, `--arg`, `--argstr`, `--pure`,
`--show-trace`, `--option NAME VALUE` and the flags of every setting, such
as `--system`, `--builders`, `--sandbox`/`--no-sandbox`, `--timeout`,
`--max-silent-time`, `--trusted-users` and
`--extra-experimental-features`. `NIX_PATH`
entries that are absolute paths or `flake:` references (`nixpkgs=flake:nixpkgs`)
are honoured.

Flakes: `flake metadata|show|lock|update|check|init|new`, and installables
such as `.#hello` or `nixpkgs#hello` for `eval`, `build`, `run`, `shell` and
`develop`, with the default attribute lookup of Nix (`packages.<system>.default`,
`legacyPackages.<system>.`, `apps.<system>.`, `devShells.<system>.`).
Flake evaluation is pure unless `--impure` is given; the lock flags of Nix
(`--no-write-lock-file`, `--update-input`, `--override-input`,
`--override-flake`, `--recreate-lock-file`, `--commit-lock-file`,
`--refresh`, …) are accepted. `eval`, `build` and `instantiate` of a flake
installable, and a passing `flake check`, keep their results (the printed value, or the derivations to
build) in an evaluation cache under `$XDG_CACHE_HOME/cranix/eval-cache-v2`,
one JSON file per flake fingerprint, so a repeated command on the same
locked flake only locks it; derivations a cached entry names must be valid
in the store. Unlocked inputs and `--impure` get no cache, and
`--no-eval-cache` (the `eval-cache` setting) turns it off. `run`, `shell` and `develop` use outputs that
are already in the host store and build the missing ones: through the
daemon given with `--store` (such as `--store daemon` for the system Nix
daemon), else in the evaluation store, which substitutes what it can and
hands builds to the configured remote builders. When the default chroot
store would have to build and no builders are configured, they say how to
make building possible.

`develop` runs the dev shell's `shellHook` and opens the `bashInteractive`
of the flake's `nixpkgs` input, as Nix does, with `~/.bashrc` and the
`bash-prompt`, `bash-prompt-prefix` and `bash-prompt-suffix` settings (also
from the flake's `nixConfig`); `--command` runs a program in the
environment instead.

```bash
target/release/cranix eval nixpkgs#hello.drvPath
target/release/cranix flake lock && target/release/cranix flake metadata
```

Profiles have Nix's layout: the profile is a symlink to `profile-N-link`
(relative, in the same directory), and each generation link points at a
user environment in the store and is registered as an indirect GC root.
`nix-env` keeps the packages in the environment's `manifest.nix`, written
with Nix's bytes so that both build the same user environment (with
`drvPath` only under `env-keep-derivations`), the
`profile` commands in a version 3 `manifest.json` (versions 1 and 2 and
`nix-env` profiles are read as well), so Nix and cranix can take turns on
the same profile. Environments are built by the `builtin:buildenv` builder
from a derivation, with Nix's priorities, collision errors and
`propagated-user-env-packages`; for the `profile` commands, `manifest.json`
is then added and the result stored as the content-addressed path
`profile`, as Nix does, so a Nix daemon builds them as well. `-p PROFILE`
and `--profile PATH` name the profile. The default is Nix 2.35.6's: the
target of `~/.nix-profile` (`$XDG_STATE_HOME/nix/profile` with
`use-xdg-base-directories`), which is first linked to
`$XDG_STATE_HOME/nix/profiles/profile` when missing, so an existing link
to `/nix/var/nix/profiles/per-user/$USER/profile` is kept; `nix-env`
takes `NIX_PROFILE` first. `nix-env --set` makes one package the whole
generation. `profile install` takes flake installables (their source is
recorded for `profile upgrade`), store paths and `-f FILE ATTR` or
`--expr E ATTR`; `nix-env -i` takes names, attribute paths with `-A`, and
store paths, from the expression given with `-f`, by default
`~/.nix-defexpr` (`$XDG_STATE_HOME/nix/defexpr`), whose `.nix` files and
directories, such as the `channels` link, are combined as Nix combines
them. `nix-env -q --json` and `profile diff-closures` print what Nix
prints.

```bash
target/release/cranix --store ~/cranix-store nix-env -p /tmp/p/env -f tests/profiles.nix -iA hello
target/release/cranix --store ~/cranix-store profile install --profile /tmp/p/new nixpkgs#hello
```

### Shell completion

`cranix completion bash|zsh|fish` prints a completion script. It completes
commands, subcommands, options, setting names after `--option` and the
values of enumerated settings, file and store paths, flake references from
the user and system registries, and flake attribute paths after `#`:

```bash
eval "$(cranix completion bash)"        # ~/.bashrc
```

```bash
source <(cranix completion zsh)         # ~/.zshrc, after compinit
```

```bash
cranix completion fish > ~/.config/fish/completions/cranix.fish
```

The packages install these scripts, which also complete `cx` and `nix`.

The scripts call `cranix` with the words of the command line and
`NIX_GET_COMPLETIONS` set to the index of the word to complete, the
protocol `nix` uses. Attribute names come from the evaluation cache when
the flake is locked, so `cranix eval nixpkgs#he<TAB>` takes about 0.3 s the
first time and under 10 ms after that. A command line with an error in it
completes to nothing.

### Manual pages

`cranix man --out DIR` writes `cranix(1)`, a page per command and
subcommand (`cranix-build(1)`, `cranix-flake-lock(1)`, …) and the settings
in `cranix-conf(5)`, from the same command table as completion. The pages
need no store, network or configuration, and take their date from
`SOURCE_DATE_EPOCH`:

```bash
target/release/cranix man --out /tmp/cranix-man && man -M /tmp/cranix-man cranix-flake-lock
```

```bash
man -l /tmp/cranix-man/man5/cranix-conf.5
```

macOS has no shell in the sandbox unless one is listed:

```bash
target/release/cranix --store ~/cranix-store build tests/build.nix --option sandbox true --option sandbox-paths "/bin/sh /bin/bash /bin/cat /bin/mkdir"
```

## NixOS and nix-darwin

```bash
nix run github:tmmy-cc/cranix -- eval nixpkgs#hello.drvPath
```

`packages.<system>.default` is cranix with the `nix`, `nix-daemon`,
`nix-store`, `nix-instantiate`, `nix-build`, `nix-env`, `nix-collect-garbage`,
`nix-channel`, `nix-shell` and `nix-prefetch-url` names, for
`x86_64-linux`, `aarch64-linux`, `x86_64-darwin` and `aarch64-darwin`.
`nixosModules.default` and `darwinModules.default` make it the system's Nix
with `services.cranix.enable = true`, and take cranix's own settings in
`services.cranix.settings`. On the system store, garbage collection also
keeps what Nix's roots in `/nix/var/nix/gcroots` keep.
`packages.<system>.cranix-profiled` is the same program, compiled twice: the
second time with a profile of evaluating packages, which makes evaluation
some percent faster. No binary cache has it.
[docs/nixos.md](docs/nixos.md) describes the
commands, the two-step switch of a system to cranix and the way back.

## Scope

Implemented: the Nix language (including `with`, `rec`, formals with
defaults and `@` patterns, dynamic attributes, `__functor`, `__toString`,
indented strings, path interpolation, search paths, `<nix/fetchurl.nix>`),
string contexts, `derivation`/`derivationStrict` with structured attributes,
`__ignoreNulls`, multiple outputs and fixed-output derivations,
`builtins.path`/`filterSource`, import from derivation, `fromTOML` (TOML
1.0) and `toXML`, content-addressed (floating) and impure derivations
behind the `ca-derivations` and `impure-derivations` experimental features
(realisations, resolution of inputs, `text` hashing with
`dynamic-derivations`), the local store operations listed above, binary
caches (narinfo reading and writing,
signatures, substitution and `copy`), the daemon protocol (server and
client), remote builders over `ssh-ng://` and `ssh://`, the fetchers (`fetchurl`, `fetchTarball`,
`fetchGit`, `fetchMercurial`, `fetchTree` with the types `file`, `tarball`, `path`, `git`,
`hg`, `github`, `gitlab`, `sourcehut` and `indirect`), the `git` hashing mode
of the `git-hashing` experimental feature (`outputHashMode = "git"`,
`hash path --mode git`, `store add --mode git`, through the daemon too) and flakes (`flake.nix`,
`flake.lock` version 7, flake references, the user, system and global
registries, `getFlake`, `parseFlakeRef`).

Fetched inputs get the same store paths and attributes as in Nix, and lock
files are interchangeable with Nix's. Downloads and ref lookups are recorded
in `~/.cache/cranix/fetcher-cache-v1` (below `$NIX_CACHE_HOME` or
`$XDG_CACHE_HOME` if set), Git clones
are kept in the store's state directory (`gitv3`), and both expire after
`tarball-ttl` (read from `nix.conf`). Archives are decompressed
with `gzip`, `xz`, `bzip2` or `zstd` and Git repositories are read with the
`git` command line tool; Mercurial repositories with `hg`, cloned into the
state directory (`hg`).

Errors are printed like Nix 2.35.6: the position with the surrounding
source lines, a short trace (all frames with `--show-trace`), and hints
such as close names for a missing attribute or an undefined variable.

`nix repl` on a terminal edits lines (arrows, Ctrl-A/E/K/U/W), completes
variables, attribute paths (`pkgs.hel<Tab>`) and commands with Tab, keeps
its history in `$XDG_STATE_HOME/cranix/repl-history` (default
`~/.local/state`), and shows Nix 2.35.6's documentation of builtins with
`:doc map`, and the `/** … */` comment of a function or attribute. Piped input is read as before.

`--debugger` stops where the evaluation fails, or where it calls
`builtins.break`, in a REPL with the variables of that place. `:bt` shows
the trace, `:st N` goes to a frame of it, `:env` lists the variables, `:s`
does one step and `:c` goes on. Errors that `tryEval` catches stop too,
unless `--ignore-try` is given; `debugger-on-trace` and `debugger-on-warn`
stop at `builtins.trace` and `builtins.warn`.

Deprecated constructs that Lix warns about, and the `rec { }` shadowing
that cranix lints, are accepted silently, as in Nix. The settings `deprecation-warnings` and `deprecation-errors` (in
`nix.conf` or with `--option`) take their names, or `all`, and warn about
or reject them with the source position:

| Name                | Construct                       |
|---------------------|---------------------------------|
| `url-literals`      | unquoted `http://example.org`   |
| `cur-pos`           | `__curPos`                      |
| `rec-set-overrides` | an attribute named `__overrides`|
| `ancient-let`       | `let { …; body = …; }`          |
| `rec-shadowing`     | a `rec` set binding hidden by an inner `let`, argument or `rec` set, or used past a `with` inside the set |

```bash
cranix --option deprecation-warnings all eval -f default.nix
```

Colour in error messages, the progress tree, `nix flake metadata`,
`nix flake show` and `nix store diff-closures` is off when `NO_COLOR` is
set to a non-empty value.

## Testing

* `nix flake check` builds the package and runs the unit tests, the
  differential and language tests against the reference Nix, the `nix-*`
  names and, on Linux, the NixOS configuration check and VM test (see
  [docs/nixos.md](docs/nixos.md#checks)).
* `cargo test` runs unit tests that pin hashes, store paths and `.drv` paths
  to values produced by Nix.
* `tests/difftest.py` evaluates every expression in `tests/exprs.nix` with
  both `nix-instantiate --eval --strict --json` and `cranix eval --json` and
  compares the output. The corpus covers the language, the builtins,
  derivation hashing, nixpkgs `lib` (including the module system and
  `systems.elaborate`) and the `drvPath`s of `hello`, `python3` and `git`
  from nixpkgs.
* `crates/cranix-eval/tests/errors.rs` pins the rendered output of evaluation
  errors: snippets, traces, hints and colour.
* `tests/catest.py` builds content-addressed, impure and text-hashed
  derivations with Nix and with cranix in the same scratch store location and
  compares drvPaths, output paths, realisations, rebuilds and messages, then
  has real Nix build the same derivations through `cranix daemon`
  (`nix build --store unix://…`) and compares again.
* `crates/cranix-daemon/tests/daemon.rs` runs a client against an in-process
  daemon: copying closures, NAR transfer, temporary roots against the
  collector, untrusted clients, remote builds through a daemon socket,
  concurrent clients building overlapping graphs, substitution of signed
  paths from the local cache server (and refusal of paths signed by an
  untrusted key), and every command of the serve protocol.
* `crates/cranix/tests/settings.rs` checks the precedence of every
  configuration source and of the command line flags through
  `cranix config show`, and that unknown settings warn once.
* `crates/cranix/tests/completion.rs` loads the script of each of bash, zsh
  and fish, drives its completion function and checks the candidates for
  commands, subcommands, options, setting names and values, and that a line
  with an unknown command completes to nothing. A shell that is not
  installed is skipped.
* `crates/cranix/tests/man.rs` writes the manual pages, lints each with
  `mandoc -T lint` (or `groff -ww`) and checks that they do not depend on
  the environment; unit tests check that every command dispatched in
  `main.rs` and every option literal the parsers match on is in the pages.
* `crates/cranix/tests/flake_build.rs` runs a flake package with `cranix run`
  and `cranix shell` through a `cranix daemon` that builds it, and checks
  the error without any builder.
* `crates/cranix-daemon/tests/protocol.rs` sends the operations of the worker
  protocol word by word, as clients of several versions do.
* `crates/cranix/tests/forge_inputs.rs` and `git_remotes.rs` fetch from a
  fake GitHub, GitLab and SourceHut and from a Git repository that is read as
  a remote one.
* `crates/cranix/tests/repl.rs` types into the REPL, through a pipe and on a
  terminal, and interrupts it.
* `crates/cranix-store/tests/realisations.rs` signs the realisation of a
  content-addressed build, uploads it, substitutes it into a store that
  cannot build, and refuses one signed by an untrusted key.
* `tests/flaketest.py` compares fetchers and flakes with Nix: store paths
  and attributes of `fetchGit` (clean and dirty trees, export-ignore),
  `fetchTree`, `fetchTarball` and `fetchurl`; `fetchMercurial` and `hg`
  inputs of local repositories (clean, unclean, by revision and by branch,
  with `hg` from nixpkgs if it is not installed); the `flake.lock` of a
  flake with a `follows` input, which `nix flake metadata` must leave
  unchanged, and of one with `hg+file` inputs; flake outputs, `getFlake`
  and `flake metadata --json`; `flake show` on nixpkgs and on flakes with
  `legacyPackages`, nested `hydraJobs`, non-derivation and broken outputs;
  and `nixpkgs#hello.drvPath`. `--network` adds remote Git and GitHub inputs.
  The unit tests round-trip a `flake.lock` written by Nix.
* `tests/commands.py` runs the scripts of `tests/commands/` with cranix and
  with the reference Nix, each on a store of its own, and compares the output
  and exit status of every command: `nix-store`, `nix-shell`, `nix-channel`,
  `nix-env`, `nix develop`, the commands of the store, those of a daemon and
  expressions that import from derivations.
* `tests/store-query.py` compares the answers of `nix-store --query` with
  those of Nix, for the outputs, derivations and links of a small closure.
* `tests/git-hashing.py` compares the `git` hashing mode with Nix:
  `hash path --mode git`, `store add --mode git` and its content
  addresses, the `.drv` files of git-hashed derivations, the errors for a
  disabled feature and a SHA-256 hash, and real Nix adding git-hashed
  objects through `cranix daemon`. The reference Nix cannot build
  git-hashed derivations, so the outputs of cranix's builds are compared
  with where `nix store add --mode git` puts the same trees.
* `tests/develop.py` types `develop` commands into bash, zsh and fish on a
  pseudo-terminal, for `nix` and `cranix`, and compares the prompt
  (`bash-prompt`, `bash-prompt-prefix`), the dev shell's variables, its
  `shellHook`, `~/.bashrc`, the packages on PATH, and `--command` with each
  shell, both with `-c` and interactively.
* `tests/profiles.py` has Nix and cranix take turns on the same profiles,
  with real Nix using the store through `cranix daemon`: `nix-env` and
  `nix profile` read and change profiles made by `cranix nix-env` and
  `cranix profile` and the other way round, and the packages, store paths,
  generations, rollbacks, upgrades, `profile list` output and history
  agree; a real Nix daemon on a second scratch store builds the
  environment of `cranix profile install`, which `nix profile list` reads.
* `tests/profile-defaults.py` runs `nix-env`, `nix profile` and cranix in
  separate temporary HOME and XDG directories against one Nix daemon and
  compares what they choose and leave there: the default profile and
  `~/.nix-defexpr`, with `use-xdg-base-directories`, `NIX_PROFILE` and an
  existing per-user link, the packages of a `~/.nix-defexpr` directory,
  `nix-env --set`, `-q --json`, `--meta`, `-s` and `profile diff-closures`.
  Unit tests cover `builtin:buildenv` collisions and priorities,
  generation links and version ordering.
* `tests/build.nix` exercises the builder: parallel leaves, references,
  `passAsFile`, multiple outputs and a fixed-output derivation.
* `tests/langtest.py` runs the language tests of Nix 2.35.6
  (`tests/functional/lang`) and of Snix (`snix_tests`), cloned at pinned
  revisions with `--fetch` into `~/.cache/cranix/langtests`: `eval-okay`
  cases must print their `.exp` output, `eval-fail` and `parse-fail` cases
  must fail, `parse-okay` cases must parse and Snix's `identity` cases must
  evaluate to their own text. For failing cases it also counts how often
  the first error line matches Nix's. Tests cranix does not pass yet are
  listed in `tests/langtest-known.txt`; a test outside the list that fails,
  fails the run, and `--update-known` rewrites the list.
* The `vuln` integration test of the CLI imports a fixture database (OSV
  records as files and a zip archive, an NVD feed) and checks matching by
  ecosystem, by CPE product with and without vendor and by release part,
  one finding per product, OpenVEX statements by purl, alias and
  `bom-ref`, severity thresholds, the report and the exit codes 0, 2, 3
  and 64.
* `cranix-sbom` compares the CycloneDX and SPDX documents of a small SBOM
  with golden files, and the `sbom` integration test of the CLI builds a
  closure with `meta`, vendored crates and Go modules and checks the
  components, both formats, lock files, merging, `--build-time` and that
  two runs give identical documents. `tests/sbom-schema.py` validates the
  golden files and generated SBOMs against the CycloneDX 1.6 and SPDX 2.3
  schemas in `crates/cranix-sbom/tests/schemas` (it needs Python's
  `jsonschema`).
* The `provenance` integration test of the CLI builds a derivation with two
  outputs, a source and an input derivation, and checks the statements,
  that two runs give identical output, that signed envelopes verify from a
  file and from a `file://` cache, and that an envelope without a trusted
  key or with a changed payload fails. `tests/provenance-schema.py`
  validates generated statements and envelopes against the in-toto
  Statement v1, SLSA Provenance v1 and DSSE schemas in the same directory.
* The `source_archive` integration test of the CLI bundles a package with a
  fetched and a local source, a download that fails and one whose fetcher
  needs a derivation that is not fixed-output. It checks the index (URL,
  hash, licence, users, reasons, the exit code), that nothing else is
  built, that two tarballs are identical, that `--exclude-host` leaves a
  download out, and that a tarball and a `file://` cache restore into a
  collected store in which the package rebuilds after its upstream is gone.
  `tests/registry-cache.sh` pushes a release with `--drvs` to the fake
  GitLab and GitHub registries and reads a source back.
* The `build_check` integration test of the CLI checks that `--check`
  passes for a reproducible derivation, and fails for one that writes the
  time with the differing line, keeping the rebuild with `--keep-failed`
  and the existing output unchanged.
* The `copy_filters` integration test of the CLI builds a small graph
  (a source, a download, packages, a generated unit, a build input matched
  by name, a system toplevel and a test) and checks each path type and
  filter with `copy --dry-run`, `--to-nars`, `--to file://` and the
  `upload-*` filter settings.
* The `upload` integration test of the CLI builds a chain of derivations
  with `--upload-to` and checks that each output reaches the cache while
  the next one builds, that a build killed half way leaves only complete
  closures, and that failed uploads warn with the URL's secrets hidden or,
  with `--upload-required`, fail the build. A daemon test checks the
  uploads of the daemon and of remote builds.
  `tests/upload-while-building.sh` reads such a cache with
  `nix path-info` and `nix store verify`.
* `tests/log-format.sh` builds a two-step graph with `--log-format
  internal-json` and compares the stream with Nix's for the same graph
  (`tests/log-format-compare.py`: field names and action sequence), feeds
  it to `nom` when `nom` is on PATH or named by `NOM`, checks that a
  daemon forwards the same activities, and that `tree` falls back to raw
  lines off a terminal. The tree itself is tested by rendering a recorded
  stream at a fixed size against `crates/cranix/tests/progress/frames.golden`.
* `tests/terminal.py` runs `cranix` on a pseudo terminal and checks the
  frames of the tree, its summary, a failed build and an evaluation error,
  and that pipes, `NO_COLOR` and dumb terminals get plain lines. What the
  names of Nix show on a terminal is compared with Nix by
  `tests/commands/terminal.sh`.
* `tests/nix-db.sh` shares a scratch Nix store and its database between
  cranix and Nix: paths each adds or builds are valid in the other,
  `nix-store --verify --check-contents` passes after cranix builds, either
  collector keeps the other's GC roots and the roots of a build running in
  the other tool, and both add paths concurrently.
* `tests/crash-safety.sh` kills clients and daemons at random moments of
  builds, substitutions, copies and collections, and checks that the store
  is whole and that the operation succeeds when it is run again.
* `tests/gc-while-building.sh` collects garbage, through the daemon and
  directly, while others build through the daemon and directly.
* `tests/http-cache.sh` uploads a closure to a local HTTP cache (the
  `cache-server` example of `cranix-store`) and reads it back with
  `nix path-info`, `nix store verify` and `nix copy`. The same server backs
  the `http_cache` integration test run by `cargo test`.
* `tests/registry-cache.sh` copies a closure to a `gitlab://` and a
  `github://` cache on a fake registry (the `registry-server` example of
  `cranix-store`), reads it back with `copy --from`, and with `nix path-info`,
  `nix store verify` and `nix copy` through `cache serve`. The same fake
  registry, which checks read and write tokens and the services' naming
  rules, backs the `registry_cache` integration test. Both push a manifest
  with `sign-manifests=true`; the script checks its signature with real
  `cosign verify` and the test against the manifest digest.
* `tests/pkcs11.sh` generates an Ed25519 key in SoftHSM2 (from nixpkgs)
  and signs through its PKCS#11 URI with `copy --to`, `store sign --key`
  and `cache serve --sign`; `nix store verify` accepts each signature. It
  also tries a wrong PIN and greps every log and cache for the PIN.
* `tests/remote-signer.sh` builds on a store with no key and signs on two
  signers, one on a Unix socket holding a SoftHSM2 key and one over SSH
  (a stand-in `ssh` that runs the command locally) holding a key file,
  uploads to a `file://` cache, and has real Nix verify and substitute
  both closures. It checks that paths whose NAR the signer cannot see are
  refused, batching, the rate limit across `--stdio` processes,
  `signer-allow`, the audit log, and that neither the PIN nor the key
  file's secret appears in any output, log or cache file.
* `tests/s3-cache.sh` starts MinIO (from nixpkgs) with the example keys of
  the AWS documentation, copies a closure to an `s3://` bucket in it, one
  NAR as a multipart upload, reads it back with `copy --from` and with
  `nix path-info`, `nix store verify` and `nix copy`, and archives a
  release's sources there. The `s3_cache` integration test runs the same
  round trip against a fake S3 service that checks every signature, and
  the signer is tested against the AWS signature version 4 test suite.
* `tests/registry-live.sh` runs the same round trip against real GitLab and
  GitHub projects named by `CRANIX_TEST_GITLAB` and `CRANIX_TEST_GITHUB`, with
  tokens from `CRANIX_TEST_GITLAB_TOKEN_FILE` and `CRANIX_TEST_GITHUB_TOKEN_FILE`.
* `cargo test` also builds it sandboxed, and builds the derivations of
  `tests/sandbox.nix` to show that a sandboxed builder can neither read a
  host file outside its closure nor reach the host's network, that a
  fixed-output derivation can, that `__noChroot` needs relaxed mode, and
  that `timeout` and `max-silent-time` kill a build with its background
  processes. The same probe runs through `cranix daemon` started with
  `--option sandbox true` and with `--no-sandbox`. On Linux these need
  unprivileged user namespaces.
* `tests/sandbox-linux.sh [SYSTEM...]` builds cranix with nixpkgs and runs
  those checks inside a Nix build, as the unprivileged build user, for
  `aarch64-linux` and `x86_64-linux` on this machine or its remote builders.
  Systems without a builder are skipped.
* `tests/remote-builder.sh` builds through a real remote builder over SSH,
  with `ssh-ng://` and with `ssh://`. It checks that the build log is
  streamed back, and that the output comes back with the builder's NAR hash
  and signatures, which real Nix reads from the builder. It also checks the
  fallback to a local build when the only builder is unreachable. Name any
  builder you can log in to with a key, as one line of a machines file, or
  `@FILE` to take the first entry of one:

  ```bash
  CRANIX_TEST_BUILDER='ssh-ng://builder@builder.example:2222 x86_64-linux /path/to/key' tests/remote-builder.sh
  ```

  The key must be readable by the user who runs the test; the
  `/etc/nix/builder_ed25519` of a nix-darwin `linux-builder` is readable
  only by root. Only small derivations are built there, nothing is deleted,
  and the builder's name is not printed. Without `CRANIX_TEST_BUILDER` only
  the fallback runs.
* `fuzz/` holds cargo-fuzz targets for the parsers of untrusted input: the
  worker protocol (daemon and client side), NAR unpacking, narinfo and
  `nix-cache-info`, `.drv` files, Nix expressions (parsing, and evaluation
  with a step and memory limit), lock files and flake references, the JSON,
  TOML and XML builtins and OCI registry answers. It is a workspace of its
  own on nightly Rust; [docs/fuzzing.md](docs/fuzzing.md) describes how to
  run it, and `.github/workflows/fuzz.yml` runs every target on pull
  requests and nightly.
* `tests/output-parity.py --cranix BIN --nixpkgs DIR` builds packages in many
  languages from source with Nix and with cranix, each in a store of its own,
  and compares the contents and references of their outputs. Their inputs come
  from cache.nixos.org. With `--system FILE` it compares the closure of a NixOS
  system, of which both build what the cache lacks. When contents differ, Nix
  builds them up to eight times more, and files that vary between its own builds
  too are listed as unreproducible and do not fail the run. `nixfmt` is built
  with one core, since GHC before 9.12 gives other results each time when it
  compiles modules in parallel.
  A build that fails is repeated once and listed as repeated. It runs nightly on
  both Linux systems in three parts each (`--part I/N`), with the systems
  `container` and `server` of `tests/parity`. `gh workflow run parity.yml -f
  packages=sqlite,jq` compares these packages only.
* `tests/release-parity.py --nixpkgs DIR` evaluates the jobs of a nixpkgs
  checkout's `pkgs/top-level/release.nix` for one system with cranix and
  with Nix, compares every job's `drvPath` and writes the differences to a
  JSON report.

### Continuous integration

`.github/workflows/ci.yml` runs on every pull request and push to `main`,
on x86_64 and aarch64 Linux and on aarch64 macOS, with the reference Nix
and
cached cargo builds and Nix stores: `cargo test`, the language tests with
both evaluators (`CRANIX_EVAL=vm`), the differential tests, the cache
scripts with their fake services, `nix build .#default` and
`nix flake check`, whose NixOS VM test runs on the x86_64 runner with KVM
(the aarch64 runner has none and builds the other checks). Its
`nixos-tests` jobs run, on the same runner, the NixOS tests of nixpkgs and
Nix that exercise Nix itself with cranix as `nix.package`
(`nix/nixpkgs-tests.nix`, `legacyPackages.x86_64-linux.nixosTests`,
not flake checks): the daemon
behind a firewall, the store database, `nix-copy-closure`, nix-serve,
harmonia, `file://` binary caches (zstd and xz), remote builders over
`ssh-ng://`, `nixos-rebuild switch` to a store path, and an installation of
NixOS with cranix alone, without network: cranix builds the system and one
package from source on top of what the installer's store has, installs it,
switches, reboots, rolls back and collects garbage.
`.github/workflows/nixos-tests.yml` runs the slower ones nightly: the
unprivileged daemon, `nix upgrade-nix` from Nix to cranix, nix-serve over
ssh, `nixos-rebuild` with specialisations and deploying to a
target host, and remote builders over `ssh://`, a documented gap: it
fails in PR CI and its cause is not yet found. nixpkgs has no GC or remote-builder tests of its own; GC is
covered by the nix-upgrade test and `checks.<system>.nixos-vm`. Unformatted code,
compiler warnings and `clippy` findings fail the workflow; `clippy.toml`
holds the few lints configured for this code base. `.github/dev CMD`
runs a command in the dev shell as the workflow does.

`.github/workflows/release.yml` runs on a `v*` tag: it builds the
installer bundle on each of the four systems, writes `SHA256SUMS` (signed
as `SHA256SUMS.sig` with `ssh-keygen -Y sign`, namespace
`cranix-release`, when the `RELEASE_SIGNING_KEY` secret holds an SSH key)
and creates the GitHub release with them, which `install.sh` downloads
from. The tag must match the workspace version.

`.github/workflows/parity.yml` runs `tests/release-parity.py` nightly on
the nixpkgs revision `flake.lock` pins, as one job per suite and system:
the `release` suite (every release.nix job) for x86_64-linux,
aarch64-linux, aarch64-darwin and x86_64-darwin, and the `nixos` suite
(tests/parity, nixos/release.nix closures and installers) for
x86_64-linux and aarch64-linux. Each job writes a job summary and uploads
its JSON report as the `parity-<suite>-<system>` artifact; it fails when a
drvPath differs or cranix cannot evaluate a job Nix evaluates.

The tests that need private hardware or hosts are run by hand:
`tests/remote-builder.sh` with `CRANIX_TEST_BUILDER` (CI runs only its
fallback), `tests/registry-live.sh` and the Nitrokey
([docs/nitrokey.md](docs/nitrokey.md)).

`scripts/coverage.sh DIR` runs the workspace tests and the scripts of `tests/`
that CI runs, and writes a report of the lines they reach to `DIR/html`.

## Profiling

The `cranix` binary uses mimalloc. On macOS its C sources are compiled and
linked with clang (`.cargo/config.toml`), since GCC there emulates
thread-local storage. A heap-profiling build swaps in dhat:

```bash
cargo build --release --features dhat-heap --target-dir target/dhat
```

Running it writes `dhat-heap.json` to the current directory, viewable with
dhat's `dh_view.html`. Profiling slows evaluation by about 200×.

Memory is compared with Nix by the peak memory footprint that macOS
`/usr/bin/time -l` reports; the maximum resident set size varies by up to
0.8 GB between runs there, since macOS compresses memory.
`scripts/bench-parity.sh NIXPKGS [NAME=NIX_INSTANTIATE]...` runs cranix as
`nix-instantiate` beside other tools with `--eval --strict
--readonly-mode` and prints a row for each tool. The table has the best of ten runs (two for
haskellPackages) after one that fills the parse cache, on an aarch64-darwin
machine with nixpkgs 26.11pre, Nix 2.35.6 and Lix 2.95.4. The results of
the tools are identical.

- *hello*, *python3*, *git*: the `drvPath` of the package.
- *NixOS*: the `drvPath` of the top level of a minimal `x86_64-linux` system.
- *release.nix*: the number of top-level jobs of
  `pkgs/top-level/release.nix` with `supportedSystems = [ "x86_64-linux" ]`
  (25,660).
- *haskellPackages*: whether each attribute of `haskellPackages` (for
  aarch64-darwin) has a `drvPath`, counted with `tryEval` (7929).

| Workload        | cranix            | Nix               | Lix               |
|-----------------|------------------:|------------------:|------------------:|
| hello           |   60 MiB, 0.14 s  |  106 MiB, 0.23 s  |  135 MiB, 0.19 s  |
| python3         |   61 MiB, 0.15 s  |  107 MiB, 0.24 s  |  137 MiB, 0.20 s  |
| git             |   84 MiB, 0.22 s  |  147 MiB, 0.31 s  |  190 MiB, 0.27 s  |
| NixOS           |  439 MiB, 1.20 s  |  566 MiB, 1.35 s  |  611 MiB, 1.24 s  |
| release.nix     |   43 MiB, 0.06 s  |   66 MiB, 0.12 s  |   81 MiB, 0.10 s  |
| haskellPackages | 1921 MiB, 8.15 s  | 2075 MiB, 10.21 s | 2984 MiB, 10.09 s |

The `//` layering thresholds in `crates/cranix-eval/src/value.rs` are the
values with the smallest footprint for haskellPackages. Single release.nix
jobs need more than one evaluation of the nightly parity run may use
(`tests` takes 6.7 GB in cranix and 6.4 GB in Nix), so that run splits its
jobs for both tools.

See [docs/comparison.md](docs/comparison.md) for how this relates to Nix,
Lix and Snix.