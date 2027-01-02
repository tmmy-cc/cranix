# The EU Cyber Resilience Act

[Regulation (EU) 2024/2847](https://eur-lex.europa.eu/eli/reg/2024/2847/oj)
gives duties to the manufacturers of products with digital elements. The duty
to report (Article 14) applies since 11 September 2026, also to products that
were on the market before. The rest applies from 11 December 2027.

`cranix cra` gives evidence and drafts for some of these duties. Its output is
no statement of conformity and no legal advice, and it submits nothing.

## Keeping a release

```console
$ cranix vuln-db update --cve-list
$ cranix cra release .#app -o releases --support-until 2031-12-31 --vex release.vex.json --sign
kept app 1.4 in 'releases/app-1.4': 0 open findings, 12 dismissed since their code was not compiled
```

The directory of a release has:

| File | Content |
|---|---|
| `sbom.cdx.json` | The SBOM in CycloneDX format, as of `cranix sbom` |
| `provenance.json` | What each output was built from, as of `cranix provenance` |
| `compiled-sources.json` | Which source files the compilers read, if the builds were [recorded](compiled-sources.md) |
| `vex/01.json`, … | The assessments given with `--vex` |
| `scan.json` | The report of the scan |
| `not-compiled.vex.json` | The vulnerabilities in code that was not compiled, as OpenVEX |
| `sources.tar.gz` | The sources, with `--source-archive` |
| `parts/01.provenance.json`, … | The same for each `--part` |
| `release.json` | An in-toto statement with the hash of each file, the product, its version, the end of support, the open findings and the shipped files |
| `release.dsse.json` | The same statement, signed with the keys of `secret-key-files`, with `--sign` |

* The name and the version come from the package. `--product` and
  `--product-version` give others.
* Nothing is kept and the exit status is 2 while a finding that nobody has
  assessed reaches `--fail-on`, by default any. An assessment is an OpenVEX or
  CSAF statement given with `--vex`.
* The records of builds come from the local store. `--sources` names a file or
  a directory with others. A record of a build whose output differs from the
  one in the store is left out.
* A release is kept as it was: a second one of the same name is refused.
* `cranix cra verify releases/app-1.4 --public-key KEY` checks the signature
  and the files. The other commands check the hashes of the files that they
  read against `release.json`, and do not check the signature.

### The files that are shipped

```console
$ cranix cra release .#nixosConfigurations.gateway -o releases --artifact .#image --artifact manual.pdf --part .#uboot --sign
$ cranix cra find disk.raw releases
gateway 26.11: disk.raw (releases/gateway-26.11)
$ cranix cra verify releases/gateway-26.11 --artifact disk.raw --public-key KEY
```

`release.json` gives the size, the SHA-256 and the SHA-512 of the files of each
`--artifact`.

* **A package**, such as an image, is built, and refused unless the derivation
  of the released system is among the inputs of its build. `builtFromRelease`
  notes that. It does not tell that the system is in the image, or what else is.
* **Links** in a package count as what they lead to in the store. One that leads
  to nothing or out of the store is refused.
* **A file** is taken as it is, and `builtFromRelease` is `null`. So is an image
  that another tool has signed or compressed after the build.
* **`--part`** adds the runtime closure of a package that the system does not
  refer to, such as U-Boot, to the SBOM and the scan. Its provenance and sources
  go to `parts/`. **`--merge`** adds the components of a CycloneDX document, for
  firmware that Nix does not build.
* **A warning** names boot loaders and firmware that an image takes in and the
  SBOM lacks, unless a statement of `--vex` names them. It goes by the names of
  the packages that the scripts of the image take as inputs, so it can miss some.

### An SBOM by BSI TR-03183-2

With `--profile bsi --creator security@example.org`, `cra release` keeps an SBOM
with the data fields of the guideline
[BSI TR-03183-2](https://www.bsi.bund.de/dok/TR-03183-en), version 2.1.0. The
guideline is no law. `cranix sbom check releases/app-1.4/sbom.cdx.json` names
the required fields that are still missing. These cannot always be filled:

* **Licence and creator** come from `meta`, which cranix finds only for packages
  that the evaluated value leads to through its build inputs. Packages of the
  standard environment often lack them. Without a homepage, the creator is the
  page of the project on GitHub, GitLab or Codeberg that the source is from.
* **Licences of crates, Go modules and npm packages** are not in the lock files.
  Their creator is the page at the registry.
* **Several licences** of a package are joined with `AND`, since nixpkgs does not
  say whether they are a choice. Names without an SPDX identifier become
  `LicenseRef-nixpkgs-…`.
* **Files of no package**, such as generated scripts, belong to the product and
  have its version, creator and licence.
* **Merged documents** (`--merge` of `cranix sbom`) give what they have. A
  component without a creator gets its website as one, and the completeness of
  its dependencies is `unknown`. Fixed CVEs that are not in the name of their
  patch are lost, with a warning. `--write-vex` of `cranix sbom` has them, apart
  from those of partial patches, which a person has to assess.

Files count as executable or as archives by their first bytes, mode and ending.
The modules of Cargo, Go, npm, pnpm, Yarn, Bun, NuGet, Maven, Gradle, Composer,
Mix and Zig are listed from what the package manager downloaded. The lists of pnpm,
Yarn, Bun, NuGet, Maven, Gradle, Mix and Zig also have what only the build needs. A
package with vendored dependencies that cannot be listed, or only in part because a
download has no name and version, counts as `incomplete`. The property
`cranix:incomplete` of a component gives each reason; in SPDX 3 the comment of the
package has them. A NixOS system is often incomplete because its security
wrappers have a C library linked in. Libraries that were copied into the source of
a package are not found, so `complete` means that no other dependency is known.
The document is much larger than without the profile: 10 MB instead of 160 kB for Git with 5,680 files.

## Watching the releases

```console
$ cranix vuln-db update --cve-list
$ cranix cra watch releases --max-db-age 1d --report news.json
new: CVE-2026-1234 critical 9.8 openssl 3.0.13 (unassessed, cpe:2.3:a:openssl:openssl, known to be exploited since 2026-12-29)
  app 1.4: openssl 3.0.13
  'cranix cra report CVE-2026-1234 releases' drafts the notifications
```

Each release is scanned with its own evidence and assessments, and with those
of `--vex`. `cra watch` names a finding when

* a component has it for the first time,
* it becomes known to be exploited, or
* it becomes more severe, or is open again after an assessment or a scan that
  did not find it.

`watch.json` in the directory notes what was seen; `--dry-run` leaves it as it
is. The exit status is 2 when news reaches `--fail-on`, and also for each
exploited vulnerability, even one that is assessed as `affected`. A daily job
can alert on it once: the next run has no news.

After the end of support only exploited vulnerabilities are named, unless
`--all` is given: Article 14 does not limit the duty to report them to the
support period. Use `--fetch-fixes` here if the release was made with it, or
the findings that it dismissed come back.

"Known to be exploited" means that CISA's catalogue lists it. The duty to
report begins when the manufacturer becomes aware of an exploitation in any
way, for example from a customer.

## Comparing two releases

```console
$ cranix cra diff releases/app-1.4 releases/app-1.5 -o changes.md
3 vulnerabilities fixed, 1 gone for another reason, 0 new, 7 open in both
```

Both releases are scanned with the same current database, each with its own
evidence and assessments, so that a difference comes from the releases and not
from the time of their scans. `--vex` adds assessments to both. The report, which
`--json` gives for other programs, has

* the vulnerabilities that the new release **fixes**, by a new version, a patch
  or the removal of the component,
* those that are **no longer open for another reason**: an assessment, code that
  is not compiled, or a product that the scan tells apart,
* **new** ones, and whether the component is new, or why the older release did
  not have them,
* those that the releases **assess differently**, and
* the components that were added, removed or changed, also by patches alone.

Those known to be exploited come first. "Fixed" means that the database does not
match the new version, or that a patch names the CVE. With `--fail-on`, the exit
status is 2 when a new vulnerability reaches it.

## Drafting the notifications

```console
$ cranix cra report CVE-2026-1234 releases --aware 2026-12-30T14:05:00+01:00 -o CVE-2026-1234.md
CVE-2026-1234 affects 1 of 2 kept releases; a person has to check and submit the drafts
```

The draft has the affected releases, for each product the first later release
without the finding, the severity and the description, a section for each
notification, and marks what a person has to fill in. It names each release by
the SHA-256 digest of its `release.json`, which has the digests of all its files,
so that the draft tells later which SBOM and scan it was made from. `--json`
gives the facts for another program.

| Notification | Due | Counts from |
|---|---|---|
| Early warning | 24 hours | becoming aware of the exploitation, `--aware` |
| Vulnerability notification | 72 hours | becoming aware of the exploitation, `--aware` |
| Final report | 14 days | a corrective or mitigating measure being available, `--fix-available` |

Without `--aware` or a record, the time is when `cra release` or `cra watch` first noted the
exploitation. Without `--fix-available` or a record, it is that of the first kept release
after the affected ones in which the scan does not find the vulnerability. The
draft says so in both cases: check them. Release lines that are maintained at
the same time are not told apart. All of these are latest times, since each
notification is due without undue delay.

### Recording what was known and decided

```console
$ cranix cra record CVE-2026-1234 releases aware --at 2026-12-30T14:05:00+01:00 --note 'mail of a customer'
$ cranix cra record CVE-2026-1234 releases decided --notify yes --by 'A. Example' --reason 'the service listens by default'
$ cranix cra record CVE-2026-1234 releases submitted --notification early-warning --reference 2026-00123 --file early-warning.pdf
$ cranix cra record CVE-2026-1234 releases fix-available
$ cranix cra verify releases --public-key KEY
```

Each record is an in-toto statement in `releases/records/`, signed with the keys
of `secret-key-files`. It has the time of the event and that of the recording,
the digests of the submitted files, and those of the `release.json` of the
affected releases: the ones that the scan finds, or those of `--release`.

* `cra report` takes its times from the last records of `aware` and
  `fix-available`, so that a later record corrects an earlier one, and lists all
  records. `--aware` and `--fix-available` count more.
* Each record names the digest of the file with the one before. `cra verify`
  with the directory of the releases checks the signatures, this chain, and that
  the files of the named releases are as they were. `--artifact` checks that a
  file belongs to one of the releases, and warns of others with it that are not
  signed or have changed. It cannot tell when the **last** records
  are missing: compare the number and the digest that it prints with a copy kept
  elsewhere.
* **The signature does not prove the time to others**, since you hold the key and
  can sign any time. A time stamp of a third party (RFC 3161) proves that a record
  existed at its time, and the chain covers those before it. It can lie beside
  the record:

  ```console
  $ openssl ts -query -data releases/records/0001.dsse.json -sha256 -cert -out query.tsq
  $ curl -H 'Content-Type: application/timestamp-query' --data-binary @query.tsq https://tsa.example.org -o releases/records/0001.dsse.json.tsr
  $ openssl ts -verify -data releases/records/0001.dsse.json -in releases/records/0001.dsse.json.tsr -CAfile tsa-ca.pem
  ```

The regulation does not ask for such a record. It helps to show that the
deadlines were met.

"Not found by the scan" says only that the database does not match the
vulnerability to the release. It is no proof of a fix. A vulnerability in your
own code is in no database, so that a person has to name the products.

The notifications go to the CSIRT designated as coordinator and to ENISA,
through the single reporting platform.

## An advisory for users

```console
$ cat publisher.json
{"name": "Example", "namespace": "https://example.org", "contact_details": "security@example.org"}
$ cranix cra advisory CVE-2026-1234 releases --publisher publisher.json -o draft.json
wrote the draft 'draft.json', in which 2 texts are for a person to write
$ cranix cra advisory CVE-2026-1234 releases --revise draft.json --final -o advisories/
wrote 'advisories/cve-2026-1234.json'
```

`cra advisory` writes a security advisory in the format
[CSAF 2.0](https://docs.oasis-open.org/csaf/csaf/v2.0/csaf-v2.0.html), which the
tools of users can read:

* **Products** are the kept releases, each with its package URL and the digests
  of `release.json` and of the files that are shipped.
* **The status** comes from the scans and assessments:

  | Status | When |
  |---|---|
  | affected | The scan finds it, and nobody assessed it or the assessment is `affected` |
  | fixed | The release has a later version of the component, a patch that names the CVE, or the assessment is `fixed` |
  | not affected | It lacks the component, the code is not compiled, the assessment is `not_affected`, or its version is older than the vulnerable ones |
  | under investigation | The assessment says so, or the scan does not find it and cranix cannot tell why |

* **Remediation** is the first release after all affected ones of a product.
* **The CVSS score** is given if the database has the vector, as those made or
  updated with cranix 0.6.0 or later do.

It is a draft until `--final` is given. Texts for a person to write start with
`[TO FILL IN:`, and `--final` refuses a document that has any. `--revise` takes
over from an earlier document what people wrote, its identifier and its history.
Which release is affected follows from the scans and the assessments of `--vex`,
and a status that somebody changed in the document itself does not stay:
`cra advisory` names each one that differs from the earlier document.
After the first final one, a new version is a major one when products or
affected products change, as CSAF has it. Check the status of each release before
you publish: a scan can be wrong in both directions.

`--vex` of `cranix vuln-scan` and `cranix cra` reads the CSAF documents of
suppliers as well, by the package URLs of their products. One without a version
gets that of its `product_version` branch, and products in a
`product_version_range` are left out. Drafts are refused, and
so are documents whose products have none.

cranix publishes nothing. `provider-metadata.json`, ROLIE feeds and OpenPGP
signatures, which CSAF asks of a provider, are left to other tools.

## What supports which requirement

| Requirement | Support | Left to the manufacturer |
|---|---|---|
| Art. 13(5), due diligence for components of third parties | SBOM, scan and provenance of each release | Choosing and judging the components |
| Art. 13(6), reporting and remediating vulnerabilities of components | `cra watch` names the component | Telling its maintainers and sharing the fix |
| Art. 13(7), documenting vulnerabilities | Kept scans and assessments, `watch.json` | The risk assessment and its updates |
| Art. 13(8), handling vulnerabilities in the support period | `cra watch`, with `--support-until` | Determining the support period, at least five years unless the product is in use for less |
| Art. 13(9), keeping security updates available for 10 years or the support period, whichever is longer | `--source-archive`, binary caches | Keeping them available |
| Art. 13(13), keeping the technical documentation as long | One signed directory per release | Archiving it |
| Art. 14(1) and (2), notifying exploited vulnerabilities | `cra report` drafts them with their deadlines, and `cra record` signs what was decided and when | Deciding, completing and submitting |
| Art. 14(3) and (4), notifying severe incidents | None | All |
| Art. 14(8), informing the impacted users, and all users where appropriate | A section of the draft, and `cra advisory` writes a CSAF document | Informing them, where appropriate in a structured, machine-readable format |
| Annex I Part I (2)(a), no known exploitable vulnerabilities | `cra release` stops at findings that nobody assessed | The assessments, and vulnerabilities that no database has |
| Annex I Part I, the other requirements | None | All |
| Annex I Part II (1), identifying components and vulnerabilities, SBOM | SBOM and scan | Components that Nix does not build, such as firmware blobs without a version |
| Annex I Part II (2) to (8), remediation, tests, disclosure, a policy, a contact address and updates | `cra diff` tells which vulnerabilities an update fixes, and `cra advisory` writes the information about them | All else |
| Annex VII 2(b) and 8, SBOM in the technical documentation | `sbom.cdx.json` | The policy, the contact address and the distribution of updates |
| Annex VII 2(c), production and monitoring | Provenance, compiled source files, `watch.json` | Describing and validating the processes |
| Annex VII, the other parts | None | All, among them the risk assessment, test reports and the EU declaration of conformity |
