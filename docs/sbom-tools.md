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
| [sbom-cve-check](https://github.com/bootlin/sbom-cve-check) 1.4.0 | no | only as Yocto writes it | yes |

Dependency-Track reads CycloneDX. The workflow does not check it, since it is a
server.

## Results

RESULTS

## Assessments

`--write-vex` of `cranix vuln-scan` and `cranix sbom` writes OpenVEX. Both tools
find the product by its package URL, and a statement `not_affected` removes the
finding:

```console
$ grype sbom:app.cdx.json --vex not-compiled.vex.json
$ sbom-cve-check --sbom-path app.spdx.json --add-db openvex-file not-compiled.vex.json
```

## Code that is not compiled

KERNEL

## Running the comparison

```console
$ export SBOM_CVE_CHECK_DATABASES_DIR=$HOME/.cache/sbom-cve-check
$ tests/sbom-tools/databases.sh
$ cranix vuln-db update
$ nix build ./examples/tools
$ tests/sbom-tools/scan.sh ./examples/tools out tests/sbom-tools/expected.json
```

The databases of sbom-cve-check are pinned in `tests/sbom-tools/databases.toml`
and need about 10 GB. Those of grype and cranix are current ones, so the
workflow expects only some findings that do not change, and a least number of
components. `tests/sbom-tools/kernel.sh` compares the kernel, and
`tests/sbom-tools/image.sh` goes from a disk image back to its SBOM.
