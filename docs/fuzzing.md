# Fuzzing

The parsers that read untrusted or external input are fuzzed with
[cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) (libFuzzer). The
targets live in the `fuzz/` crate, which is its own workspace: `cargo
build` and `cargo test` at the top level do not see it, and it is the only
place that needs nightly Rust.

## Targets

| Target | Input | Checks beyond "no panic, no hang" |
| --- | --- | --- |
| `daemon_server` | a client's byte stream to the daemon (worker protocol), with a valid handshake prepended unless the first byte is ≥ 0x80 | none; runs as an untrusted client against a scratch store |
| `daemon_client` | four bytes choosing client requests, then the daemon's answers | none |
| `nar_unpack` | a NAR, unpacked into a scratch directory | nothing appears outside the destination; unpacked files are no larger than the input; `copy_nar` accepts what `restore` accepts; an accepted NAR dumps back to the bytes read |
| `narinfo` | a `.narinfo` or `nix-cache-info` | an accepted narinfo prints and parses back to itself |
| `derivation` | an ATerm `.drv` | an accepted derivation prints and parses back to itself |
| `expr_parse` | a Nix expression | none |
| `expr_eval` | a Nix expression, parsed and evaluated strictly | evaluation stops at 200 000 steps or 512 MiB of heap |
| `lockfile` | a `flake.lock` | an accepted lock file prints and parses back to itself |
| `flakeref` | a flake reference, URL or registry file | a printed flake reference parses again |
| `formats` | JSON or TOML (`fromJSON`, `fromTOML`), then `toJSON` and `toXML` of the result | `toJSON` output parses back to the same value |
| `oci_manifest` | an OCI manifest, token answer or error body, and registry cache file names | none |

## Isolation

The targets never touch the real store, daemon socket or network:

- `fuzz/src/lib.rs` points `HOME`, the XDG directories and
  `NIX_CONF_DIR` into a fresh temporary directory, sets `PATH` to an empty
  directory (so `curl`, `git` and `ssh` cannot start) and the proxy
  variables to a closed local port. No `nix.conf`, registry or
  substituter of the user is read.
- Stores are scratch stores below that directory (`Store::open_at`).
- `daemon_server` serves an untrusted client and refuses (with
  `DaemonConfig::refused_ops`) the operations that build or substitute.
- `expr_eval` evaluates the input inside a scope without the builtins
  that build, fetch, import or read files (`derivation`, `fetch*`,
  `import`, `read*`, `path`, …), bounds `genList`, and skips sources
  containing `/`, which every path literal needs. It sets a step limit
  and a heap budget with `Eval::limit`. The evaluator keeps the code and
  thunk cycles of every run, so `fuzz/run.sh` runs this target in fork
  mode (`-fork=1`), where each job is a new process.

## Running

The fuzz shell has nixpkgs' Rust with nightly features unlocked
(`RUSTC_BOOTSTRAP=1`), cargo-fuzz and clang:

```bash
nix-shell fuzz/shell.nix
```

Inside it, seed the corpora once and run a target for a number of seconds:

```bash
python3 fuzz/seed.py --nixpkgs "$(nix eval --raw nixpkgs#path)"
```

```bash
fuzz/run.sh expr_parse 600
```

Extra arguments go to libFuzzer, for example `-fork=4 -ignore_crashes=1`
to keep going after a finding, or `-jobs=8`. Findings land in
`fuzz/artifacts/<target>/`; reproduce one with

```bash
RUSTC_BOOTSTRAP=1 cargo fuzz run -s none -O expr_parse fuzz/artifacts/expr_parse/crash-…
```

and minimise it with `cargo fuzz tmin -s none -O <target> <file>`.

nixpkgs ships no sanitizer runtimes for Rust, so the local runs use
`-s none` (Rust's own checks still catch overflows in debug assertions
and out-of-bounds accesses). With a rustup nightly, set
`FUZZ_SANITIZER=address` for `run.sh`. On macOS, build libFuzzer with
clang (as the shell does): with another compiler the link fails on
`___emutls_get_address`.

`fuzz/seed.py` writes the seeds: this repository's Nix, JSON, TOML and
lock files, nixpkgs' `lib/` with `--nixpkgs`, the language test suites
fetched by `tests/langtest.py --fetch` if present, and NARs, narinfos,
derivations and worker protocol streams it builds itself. Corpora and
findings are not committed.

## CI

`.github/workflows/fuzz.yml` runs every target with AddressSanitizer on
rustup nightly: two minutes each on pull requests, an hour each nightly
(or as long as given when started by hand). The corpus is kept between
runs in the Actions cache, and findings are uploaded as artifacts.

## Findings

Every finding is fixed in its own commit with the minimised input as a
regression test in `cargo test`:

- `fromJSON` parsed long numbers to a float one unit in the last place
  off (serde_json without `float_roundtrip`), so `toJSON` output did not
  survive a round trip (`formats`; `print::tests`).
- Deeply nested expressions (100 000 parentheses, lists, negations,
  lambdas, …) overflowed the parser's stack and crashed cranix; nesting
  is bounded at 10 000 levels like the Bison stack of Nix's parser
  (`expr_parse`; `tests/nesting.rs`). The expression targets parse and
  evaluate on a thread with cranix's 1 GiB stack.
- `fromJSON` stopped at serde_json's default of 128 nesting levels, so
  it rejected what `toJSON` writes for deeper values; it accepts 2048 now
  (`formats`; `print::tests`).
- A flake reference with a bad `rev` or `narHash` (such as
  `https://example.org/a?narHash=x`) parsed, then printed as JSON
  attributes that are no flake reference; both are checked when parsing,
  as Nix's `fixupInput` does (`flakeref`; `input::tests` in
  cranix-fetchers).
- narinfo values ending in several carriage returns kept all but one, so
  a narinfo printed differently after a round trip (`narinfo`;
  `narinfo::tests`).
- `AddPermRoot` let untrusted clients create or replace a symlink at any
  path the daemon can write; Nix allows it only for trusted clients. This
  came up while choosing what `daemon_server` may run
  (`tests/daemon.rs`).

## Local runs

On an Apple M-series machine (12 cores, `-s none`, `-fork=1` unless
noted), after the fixes above, each target ran without findings:

| Target | Time | Executions |
| --- | ---: | ---: |
| `daemon_server` | 15 min | 3.6 M |
| `daemon_client` | 15 min | 24.7 M |
| `nar_unpack` | 15 min | 1.1 M |
| `narinfo` | 15 min | 29.1 M |
| `derivation` | 15 min | 24.4 M |
| `expr_parse` | 15 min (`-fork=4`) | 21.6 M |
| `expr_eval` | 15 min (`-fork=4`) | 23.7 M |
| `lockfile` | 15 min | 21.0 M |
| `flakeref` | 15 min | 5.4 M |
| `formats` | 15 min | 7.4 M |
| `oci_manifest` | 15 min | 26.8 M |

The issue's acceptance of one hour per target is left to the nightly job.
