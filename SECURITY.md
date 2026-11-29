# Security policy

## Reporting a vulnerability

Please do not open a public issue for a security problem. Report it
privately through GitHub's security advisories:
<https://github.com/tmmy-cc/cranix/security/advisories/new>.

Include the affected version or commit, the platform and the steps to
reproduce. We acknowledge reports as soon as we can, fix the problem in a
private fork, agree on a disclosure date with you, publish an advisory
(with a CVE where one applies) and credit you unless you prefer otherwise.

## Supported versions

| Version        | Security fixes |
|----------------|----------------|
| Latest release | yes            |
| `main`         | yes            |
| Older releases | no; upgrade    |

## Scope

Anything that lets a build, a daemon client or a substituter do more than
Nix 2.24 would let it: escaping the build sandbox, a build tampering with
another build or the store, an untrusted daemon client gaining trusted
rights, accepting an unsigned or wrongly signed path from a cache, or the
installer weakening a system. [docs/security-review.md](docs/security-review.md)
describes how builds are isolated and lists the known differences from Nix.
