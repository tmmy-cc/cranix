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

On 1 January 2027, with databases of that day:

| Tool | Components | CVEs | Also in cranix | Only in the tool | Only in cranix |
|---|---:|---:|---:|---:|---:|
| cranix vuln-scan | 112 | 233 | | | |
| grype, each of the three formats | 113 | 268 | 176 | 92 | 57 |
| sbom-cve-check, SPDX 3 | 47 | 311 | 175 | 136 | 58 |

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

KERNEL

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
