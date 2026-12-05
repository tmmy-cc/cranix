# Security policy

## Reporting a vulnerability

Please do not open a public issue for a security problem. Report it
privately through GitHub's security advisories:
<https://github.com/tmmy-cc/cranix/security/advisories/new>.

Include the affected version or commit, the platform and the steps to
reproduce. You will get an answer within seven days. We fix the problem in
a private fork, agree on a disclosure date with you, publish an advisory
(with a CVE where one applies) and a CHANGELOG.md entry, and credit you
unless you prefer otherwise.

A vulnerability in Nix's own design that cranix shares is still worth
reporting here; it will be coordinated with the Nix security team.

## Supported versions

| Version        | Security fixes |
|----------------|----------------|
| Latest release | yes            |
| `main`         | yes            |
| Older releases | no; upgrade    |

There are no maintenance branches before 1.0. See the support policy in
[README.md](README.md#support).

## Scope

Anything that lets a build, a daemon client or a substituter do more than
Nix 2.35.6 would let it: escaping the build sandbox, a build tampering with
another build or the store, an untrusted daemon client gaining trusted
rights, accepting an unsigned or wrongly signed path from a cache, or the
installer weakening a system. [docs/security-review.md](docs/security-review.md)
describes how builds are isolated and lists the known differences from Nix.

## Verifying a release

Each release's `SHA256SUMS` is signed with Sigstore cosign by the release
workflow, and `install.sh` checks it when cosign is installed:

```bash
cosign verify-blob --bundle SHA256SUMS.cosign.bundle \
  --certificate-identity-regexp '^https://github\.com/tmmy-cc/cranix/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
```

[RELEASING.md](RELEASING.md) lists every asset and signature.
