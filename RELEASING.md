# Releasing cranix

A release is a `vX.Y.Z` tag on `main`. Pushing it runs
[`.github/workflows/release.yml`](.github/workflows/release.yml), which
builds, signs and publishes the release; nothing is uploaded by hand.

## What a release contains

For each of `x86_64-linux`, `aarch64-linux`, `aarch64-darwin` and
`x86_64-darwin`:

| Asset | Contents |
|-------|----------|
| `cranix-X.Y.Z-SYSTEM.tar.xz` | the installer bundle: the cranix closure, its registration and a standalone `install` |
| `cranix-X.Y.Z-SYSTEM.cdx.json` | CycloneDX SBOM of the cranix package, from `cranix sbom` |
| `cranix-X.Y.Z-SYSTEM.spdx.json` | SPDX SBOM of the same |
| `cranix-X.Y.Z-SYSTEM.provenance.json` | SLSA provenance of the package, from `cranix provenance` |

and once for the release:

| Asset | Contents |
|-------|----------|
| `SHA256SUMS` | SHA-256 of every asset above |
| `SHA256SUMS.cosign.bundle` | Sigstore cosign signature, keyless, by the release workflow's GitHub identity |
| `SHA256SUMS.minisig` | minisign signature, when `MINISIGN_SECRET_KEY` is set |
| `SHA256SUMS.sig` | SSH signature (namespace `cranix-release`), when `RELEASE_SIGNING_KEY` is set |

GitHub's build provenance attestation covers every asset as well
(`gh attestation verify FILE --repo tmmy-cc/cranix`). The release notes
are the version's section of [CHANGELOG.md](CHANGELOG.md).

## Steps

1. Choose the version: cranix follows Semantic Versioning; before 1.0 a
   minor release may change behaviour, a patch release only fixes.
2. On a branch off `main`:
   - set `version` in `[workspace.package]` of `Cargo.toml`, and run
     `nix develop -c cargo update --workspace` there and in `fuzz/`, so that
     both `Cargo.lock` files follow;
   - in `CHANGELOG.md`, rename `## [Unreleased]` to
     `## [X.Y.Z] - YYYY-MM-DD` (today's date), add a new empty
     `## [Unreleased]` above it, and update the links at the bottom;
   - if the Nix release cranix is compatible with changed, update
     `NIX_VERSION` in `crates/cranix-daemon/src/proto.rs` and the support
     policy in `README.md`;
   - regenerate the site's manual pages and release notes:
     `nix develop -c cargo build --release --bin cranix`, then
     `nix develop -c python3 scripts/site-build.py target/release/cranix`;
   - update the reference SBOMs, which name the version:
     `UPDATE_GOLDEN=1 nix develop -c cargo test -p cranix-sbom --test golden`;
   - check: `scripts/check-version.sh vX.Y.Z` prints the version.
3. Commit as `chore(release): X.Y.Z` and open a pull request. Merging it
   deploys the website, whose release notes then name a version that
   `install.sh` cannot download yet, so merge only when the dry run has
   passed and the tag can follow at once.
4. Dry run on the branch: Actions → Release → Run workflow (dry run is
   preselected), or `gh workflow run release.yml --ref BRANCH`. It builds
   and signs everything and uploads the assets as the artifact
   `release-dry-run`. Download it and try the installer against it:

   ```bash
   gh run download RUN_ID -n release-dry-run -D /tmp/dry/download/vX.Y.Z
   CRANIX_RELEASE_URL=file:///tmp/dry CRANIX_VERSION=X.Y.Z \
     CRANIX_COSIGN_IDENTITY='^https://github\.com/tmmy-cc/cranix/\.github/workflows/release\.yml@refs/heads/BRANCH$' \
     sh site/install.sh install --dry-run
   ```

5. Merge when CI is green, tag the merged commit and push the tag:

   ```bash
   git tag -s vX.Y.Z -m "cranix X.Y.Z"
   git push origin vX.Y.Z
   ```

   A tag with a suffix, such as `v0.2.0-rc.1`, makes a pre-release.
6. When the workflow is done, check the release page, then
   `curl -sSfL https://cranix.cc/install.sh | sh -s -- install --dry-run`
   on a machine with cosign installed reports that it checked the
   signature.
7. Move the release that the tests upgrade from to the new one: `release`
   and its hashes in `nix/installer-vm-test.nix` and
   `tests/macos-install.sh`, and the version in `docs/install.md`,
   `docs/nixos.md` and `docs/security-review.md`.

If the workflow fails after the tag is pushed, fix the cause on `main`,
delete the tag (`git push origin :vX.Y.Z`; there is no release yet) and
tag again. A published release is never replaced: release a new patch
version instead.

## Repository settings

Nothing is needed for the cosign signatures. The rest is optional, under
Settings → Secrets and variables → Actions:

| Secret | Effect |
|--------|--------|
| `MINISIGN_SECRET_KEY` | the contents of a minisign secret key without a password (`minisign -G -W`); signs `SHA256SUMS.minisig`. Put its public key into `MINISIGN_KEY` in `site/install.sh` |
| `RELEASE_SIGNING_KEY` | an SSH private key; signs `SHA256SUMS.sig` |
| `CACHE_URL` | the public binary cache for cranix's builds, any URL `cranix copy --to` takes (`s3://bucket?region=…`, `gitlab://…`, `github://…`); without it the upload is skipped |
| `CACHE_SIGNING_KEY` | the cache's Nix secret key (`cranix key generate-secret --key-name cranix-1`); needed with `CACHE_URL` |
| `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` | credentials for an S3 cache |
| `CACHE_TOKEN` | a token for a registry cache |

Once the cache exists, publish its URL and public key in `README.md` and
`docs/install.md`, so users can add them to `extra-substituters` and
`extra-trusted-public-keys`.
