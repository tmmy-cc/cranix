# Contributing to cranix

Issues and pull requests are welcome. Everyone taking part follows the
[code of conduct](CODE_OF_CONDUCT.md). Security problems go through the
[security policy](SECURITY.md), not public issues.

## Reporting bugs

cranix aims to behave like Nix 2.35.6, so a difference from Nix is a bug.
Open an issue with the command, what Nix 2.35.6 does and what cranix does.

## Finding work

The roadmap ([#13](https://github.com/tmmy-cc/cranix/issues/13)) and
production readiness ([#37](https://github.com/tmmy-cc/cranix/issues/37))
issues track what is planned. Comment on an issue before larger work.

## Making a change

* Use the toolchain from the flake: `nix develop -c cargo test`.
* Keep `cargo fmt --check` and `cargo clippy --all-targets -- -D warnings`
  clean on Linux and macOS.
* Add a test for the change, ideally one that compares with Nix's output;
  the [README](README.md#testing) describes the test suites.
* Write commit messages as [Conventional Commits](https://www.conventionalcommits.org/),
  for example `fix(store): …`.
* CI skips draft pull requests and starts when one is marked as ready for
  review. Keep a pull request a draft until it is about to be merged.
* Changes to the website in `site/` should keep working without
  JavaScript and pass `tests/site-links.py`.
* The manual pages in `site/man/`, and the manual and release notes
  sections of `site/index.html`, are generated from `cranix man` and
  `CHANGELOG.md`: after changing either, run
  `nix develop -c python3 scripts/site-build.py target/release/cranix`
  with a fresh release build and commit the result. CI fails when they
  are out of date.

cranix is licensed under LGPL-2.1-or-later; contributions are accepted
under the same license.
