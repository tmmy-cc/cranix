# SBOMs of cranix in other tools

The weekly workflow
[`example-sbom.yml`](../.github/workflows/example-sbom.yml) has the SBOM of a
small environment read by other scanners and compares what they find with
`cranix vuln-scan`. The environment is [`examples/tools`](../examples/tools):
curl, Git LFS, jq, OpenSSL, ripgrep, unzip and Python with Jinja2 and requests,
of the last revision of nixos-23.11, which has many known vulnerabilities.

| Tool | CycloneDX 1.6 | SPDX 2.3 | SPDX 3.0.1 |
|---|---|---|---|
| [grype](https://github.com/anchore/grype) 0.122.1 | yes | yes | yes |
| [sbom-cve-check](https://github.com/bootlin/sbom-cve-check) 1.5.0.dev0 | no | only as Yocto writes it | yes |

grype reads SPDX 3 with syft 1.46 or later as its library, and 0.112.0 does not
read it. The workflow has sbom-cve-check at the commit in
[`requirements.txt`](../tests/sbom-tools/requirements.txt). The released 1.4.0
reads the SBOM too and finds 304 CVEs where that one finds 311, but it takes no
package URL from an OpenVEX document, so the assessments below do not count
there.

Dependency-Track reads CycloneDX. The workflow does not check it, since it is a
server.

## Results

On 1 January 2027 on x86_64 Linux, with databases of that day:

| Tool | Components | CVEs | Also in cranix | Only in the tool | Only in cranix |
|---|---:|---:|---:|---:|---:|
| cranix vuln-scan | 114 | 233 | | | |
| grype, each of the three formats | 115 | 268 | 176 | 92 | 57 |
| sbom-cve-check, SPDX 3 | 49 | 311 | 175 | 136 | 58 |

sbom-cve-check counts builds, and not the crates and modules in them.

What only the tools find:

* **The NVD has not analysed the CVE**, and OSV does not list it for a package
  of PyPI, crates.io, npm or Go: 66 CVEs of grype and 102 of sbom-cve-check.
  Both take the product from the CVE record. cranix does so for the kernel only.
* **A patch of nixpkgs fixes it**: 16 CVEs, 12 of them in unzip. cranix lists
  them under `fixedByPatch`. Neither tool takes account of the patches in the
  SBOM.
* **The version** is not among the affected ones by the data of the NVD, or the
  NVD names none: 10 CVEs of grype, 6 of them in glibc. sbom-cve-check has 18,
  among them those of other products of the same name, such as Babel for
  JavaScript, and 6 of Git LFS, which OSV lists for its Go module only.

Only cranix finds the 32 CVEs of Expat and the 19 of Python. The tools look for
products named `expat` and `python3`, which the NVD has as `libexpat` and
`python`.

## Assessments

`--write-vex` of `cranix vuln-scan` and `cranix sbom` writes OpenVEX. Both tools
find the product by its package URL, and a statement `not_affected` removes the
finding:

```console
$ grype sbom:app.cdx.json --vex not-compiled.vex.json
$ sbom-cve-check --sbom-path app.spdx.json --add-db openvex-file not-compiled.vex.json
```

## Kernel

sbom-cve-check dismisses CVEs of the kernel whose files are not among the
compiled ones. Yocto takes that list from the debug information of `vmlinux`.
cranix has the files that the build opened, which
`cranix sbom --format spdx3 --sources` writes into the SBOM. The comparison is a
kernel 6.18.70 of nixos-26.11 for x86_64 with the default configuration, where
all modules but one are built in:

| Source files from | Files | CVEs that are dismissed |
|---|---:|---:|
| sbom-cve-check with debug information | 6,018 | 257 |
| sbom-cve-check with the files that were opened | 29,569 | 229 |
| cranix vuln-scan with the record of the build | 29,569 | 200 |

`cranix vuln-scan` has 135 other findings in this kernel, and 114 CVEs that the
stable series has fixed.

* **28 CVEs are dismissed by debug information only.** The source files of 27
  were not compiled, but headers that the CVE names were read: the build keeps
  them for modules made later, and `bash` and `strip` go through them. cranix
  counts a file that any program read as one that may be in use. It has no
  finding for the other CVE.
* **29 CVEs are dismissed by sbom-cve-check only.** For 20 of them, the files
  that the CVE names are not in this version of the kernel, such as
  `kernel/sched/ext/ext.c`. The code may have had another name, so cranix leaves
  them to a person. It has no finding for the other 9.

cranix dismisses nothing that sbom-cve-check keeps.

## Images

The example system of [`examples/nixos`](../examples/nixos) with its disk image,
on a runner of GitHub:

| Document | Seconds | MB | Components |
|---|---:|---:|---:|
| CycloneDX | 12 | below 1 | 297 |
| CycloneDX, `--profile bsi` | 7 | 33 | 297 |
| SPDX 3 | 3 | 1 | 544 packages |
| SPDX 3, `--profile bsi` | 6 | 23 | 571 packages |

The first one includes the evaluation, which the others take from the cache.
`cranix cra find` leads from the image to the release that it belongs to, and so
to its SBOM, and `cranix cra verify --artifact` checks it.

## Running the comparison

```console
$ export SBOM_CVE_CHECK_DATABASES_DIR=$HOME/.cache/sbom-cve-check
$ tests/sbom-tools/databases.sh
$ cranix vuln-db update
$ nix build ./examples/tools
$ tests/sbom-tools/scan.sh ./examples/tools#default out tests/sbom-tools/expected.json
```

The databases of sbom-cve-check are pinned in `tests/sbom-tools/databases.toml`
and need about 10 GB. Those of grype and cranix are current ones, so the
workflow expects only some findings that do not change, and a least number of
components. `tests/sbom-tools/kernel.sh` compares the kernel, and
`tests/sbom-tools/image.sh` goes from a disk image back to its SBOM.
