# Compiled source files

Much of a package is often never compiled: the drivers that a kernel
configuration leaves out, the optional parts of a library, the files for
another system. cranix records which source files the compilers of a build
read, so that a vulnerability in a file that no compiler read can be told
from one in the product.

## Recording

With the setting `record-sources = true`, or `--option record-sources true`,
every build on Linux is recorded. The derivation and its output paths stay the
same. The kernel stops each system call of the build that opens a file (a
seccomp user notification, since Linux 5.6) until cranix has noted the path
and the program. This works on x86_64, aarch64 and riscv64, with and without
the sandbox. A build that cannot be recorded runs as usual, with a warning.
Only when cranix runs out of file descriptors as the build starts, the build
fails.

While a build is recorded, `io_uring` looks as if the kernel had none, since it
opens files in a way that cannot be watched. A build that installs a notifying
seccomp filter itself, as the tests of container tools may, is refused that.

```console
$ cranix compiled-sources .#app                  # what builds here have recorded
$ cranix compiled-sources .#app --rebuild        # build again and record it
$ cranix compiled-sources .#app --sign --to s3://cache
$ cranix compiled-sources verify --from s3://cache /nix/store/...-app-1.0
$ cranix compiled-sources --debug-info $(cranix build .#app.debug)
```

`--rebuild` is for paths that came from a cache: it fetches them, builds the
derivation again and compares the outputs. The record says whether they are
identical. When they differ, it is evidence for the rebuild, and for the paths
in the store only as far as the difference allows. A record of the build that
made the outputs is kept over one of a rebuild that differs.

`--debug-info` needs no build. It reads the source files that the debug
information (DWARF) of ELF files names, which nixpkgs puts in the output
`debug` of packages with `separateDebugInfo = true`. It works on macOS too.

Records are kept in `sources` in cranix's state directory
(`/nix/var/cranix/sources`), one file per derivation. A build on a remote
machine is recorded there, if that machine runs cranix with the setting.

## Dismissing CVEs

```console
$ cranix vuln-db update --cve-list
$ cranix sbom .#system -o system.cdx.json
$ cranix vuln-scan system.cdx.json --sources /nix/var/cranix/sources --fetch-fixes --write-vex not-compiled.vex.json
```

`--sources` takes a file with statements of `cranix compiled-sources`, or a
directory with records, and can be given more than once. `vuln-scan` believes
them, so check a signed statement with `cranix compiled-sources verify` first.
Evidence counts for the component that the same derivation built, or that has
one of its outputs. A scan does not see the store, so it cannot tell when such a
path came from a cache after it was built here with other contents;
`cranix compiled-sources` compares the hashes.

The affected code of a finding is known from one of these:

* **CVE records** that name files, such as those of the kernel. `vuln-db update
  --cve-list` downloads the CVE List for them (700 MB), and `vuln-db import
  --cve-list` reads a copy.
* **Go's advisories**, which name packages. They also count for the advisories
  of GitHub on the same vulnerability.
* **The commits and pull requests that fix the vulnerability**, where the record
  names no files. `--fetch-fixes` downloads their patches from GitHub, GitLab,
  cgit and gitweb, and keeps the names of the files beside the database. When
  one of the references that a record marks as a patch leads to none, the files
  are not known. The
  report marks these files as derived (`fixing-commits`): a fix may touch other
  files than the vulnerable ones.

A finding is dismissed when the evidence lists every affected file under
`notCompiled`. Documentation among the files is left out, and so are the tests
of a fix that the evidence does not have. The finding stays when

* a compiler or another program read one of the files, headers included,
* one of the files is not in the evidence, as when it was renamed or is a script,
* the affected files are not known,
* another advisory on the same vulnerability stays, or
* a person assessed it as `affected` or `under_investigation` with `--vex`.

A Go package was not compiled when no compiler read a file in its directory,
while files of the standard library and of the same module were read. A module in
the source tree has its packages by their path in the module. Findings
in crates and other packages nested in a component stay.

A package can hold the outputs of another in a new arrangement, as the kernel
modules of a NixOS system do. The SBOM names the other one in the property
`cranix:repackages`, and its record counts for both. That takes the same name
and version, and no inputs but the tools that arrange the modules. With a module
from outside the kernel, such as ZFS, or with nixpkgs before 26.11, whose
modules have a compiler among their inputs, the findings stay with the modules.

A build that copies its whole source dismisses nothing, since what it copies could
be compiled in another form. The kernel of nixpkgs before 26.11 is one: it copies
the source to its output `dev`, and all of it is in `readByOthers`.

On a small NixOS system for aarch64-linux with Linux 6.18.70 (nixpkgs of
2026-12-23, database of 2026-12-31), the record of the kernel's build lists
25,776 files that nothing read. Of 335 findings in the kernel it dismisses 42:
drivers that the kernel leaves out and code for other processors. The scan of
the whole system goes from 364 findings to 322. The kernel of NixOS builds most
drivers as modules, so a kernel with fewer of them gains more.

Debug information does not tell which files were left out, and neither does the
record of a rebuild with other outputs, so they dismiss nothing.

`--write-vex` writes the dismissed findings as OpenVEX with the status
`not_affected`, the justification `vulnerable_code_not_present`, and the files
and the derivation in `impact_statement`. The products are the `bom-ref`s of the
SBOM, which name the derivation: another build of the same version may compile
more. The package URL is given as well for other tools, which do not know
the `bom-ref`, unless another component of the SBOM has the same one and keeps
the finding. Use the document with other tools only for the SBOM that it was made
for. cranix goes by the `bom-ref`. In the report they are under `notCompiled`, and `withoutFiles` counts the
findings whose affected files are not known.

## What counts

A program that opens a file is one of these:

* a **compiler** or assembler: those of GCC, LLVM, Rust, Go, OCaml, Haskell, D,
  Swift, Zig, Nim, Vala, Ada, Fortran and Pascal, `as`, `nasm`, `yasm`, `dtc`
  and `iasl`. The files that it reads are compiled. Files that a compiler made
  itself, such as the assembler code that GCC hands to `as`, do not count, and
  neither do binary files.
* a **tool** that writes none of what it reads, such as `find`, `wc`,
  `sha256sum`, or `grep` with `-l` or `-q`. What it reads does not count.
* **any other program**, such as `cat`, `sed`, `patch` or `python`. It may hand
  what it reads to a compiler in another form, so these files are listed apart
  as `readByOthers`.

Compiled is meant widely: files compiled for a test or for a program that runs
only during the build count too, as do headers that a compiler opened.

The record is evidence of what an honest build does. A build that sets out to
hide what it reads can do so.

## Format

The statement is an [in-toto Statement v1](https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md)
with the predicate type `https://cranix.cc/compiled-sources/v1`. With a record,
its subjects are the outputs of the derivation, each with the SHA-256 of its NAR
serialisation, as in [provenance](provenance.md). With debug information, they
are the ELF files, with the SHA-256 of their contents.

| Field | Value |
|---|---|
| `version` | `1` |
| `evidence` | `opened-files` for a record of a build, `debug-information` for ELF files |
| `derivation` | The store path of the `.drv` file. |
| `system` | The derivation's `system`. |
| `outputs` | The store path (`path`) and NAR digest (`narSha256`) of each output. |
| `rebuild` | Only for a rebuild of outputs that were there: `identical`, and the names of the outputs in `differing`. |
| `compiled` | The compiled files: `path`; `sha256` of the contents the first time a compiler read them; `by`, the compilers. A file that no compiler read under this name, but that is a link to or a copy of one that was, has the path of that one in `sameAs`. |
| `readByOthers` | Files of compiled languages that only other programs read: `path`, and the programs in `by`. |
| `notCompiled` | The paths of the files of compiled languages that no program but a tool read: those in the build directory at the end of the build, and those that `tar`, `bsdtar`, `cpio`, `unzip` or `7z` unpacked anywhere, by the path where they put them, also when the build deleted them later. |

Paths in the build directory are relative to it, such as
`linux-6.18.7/drivers/pci/pci.c`. Paths elsewhere, such as headers of
dependencies, are absolute. The lists are sorted.

Debug information has `version`, `evidence` and the paths in `compiled` alone.
It names the files that left code or types in the binary, so a file that is
missing there may still have been compiled.

`readByOthers` and `notCompiled` have only files whose names have an ending of a
compiled language, such as `.c`, `.h`, `.rs` or `.go`. Scripts are installed as
they are, so no compiler reading them says nothing. A file in none of the lists,
such as one that the build made and deleted, is unknown.

A signed statement is a DSSE envelope, as for provenance. In a binary cache it
lives at `<hash>.sources.json.zst`, compressed with zstd, where `<hash>` is the
hash part of the derivation.
