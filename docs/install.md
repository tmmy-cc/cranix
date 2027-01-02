# Installing cranix as the system's Nix

`cranix-installer` sets cranix up the way Nix's multi-user installer sets
up Nix: a store at `/nix`, a daemon, build users and a shell hook. It can
also switch an existing Nix or Lix install to cranix in place, and remove
either again. On NixOS and nix-darwin, use the modules instead
([nixos.md](nixos.md)).

| Command | Does |
|---------|------|
| `cranix-installer install` | sets up cranix on a machine without Nix |
| `cranix-installer upgrade` | switches a multi-user Nix or Lix install, or an older cranix, to this version |
| `cranix-installer uninstall` | reverts what `install` or `upgrade` changed |

Each takes `--dry-run`, which prints the plan, every file, user, service
and command, and changes nothing. Without `--yes` it asks before it
starts. `cranix-installer --help` and `man cranix-installer` list the
options.

## Install

The install script downloads the bundle for the machine from the latest
GitHub release, checks the signature of the release's `SHA256SUMS` when
cosign or minisign is installed, checks the bundle against it, unpacks it
into a temporary directory and runs its `install` with the script's
arguments:

```bash
curl -sSfL https://cranix.cc/install.sh | sh -s -- install --dry-run
```

```bash
curl -sSfL https://cranix.cc/install.sh | sh -s -- install
```

Read [the script](../site/install.sh) first if you like; it is short.
It runs the installer through sudo, saying so before, unless it runs as
root. The installer's question goes to the terminal, so it still asks
before it changes anything; `--yes` skips the question. Other commands
work the same way, for example `sh -s -- upgrade`. `CRANIX_VERSION=0.1.0`
installs that release instead of the latest one, and `CRANIX_RELEASE_URL`
points the script at another place with the same layout
(`URL/download/vVERSION/FILE`, `URL/latest/download/FILE`). It needs
`curl` or `wget`, `tar`, `xz` on Linux and `sha256sum` or `shasum`.

| System | Bundle |
|--------|--------|
| Linux x86_64, aarch64 | `cranix-VERSION-x86_64-linux.tar.xz`, `…-aarch64-linux.tar.xz`; runs on any distribution with systemd. Without systemd, `install` fails at the daemon step and reverts what it did |
| macOS aarch64, x86_64 | `cranix-VERSION-aarch64-darwin.tar.xz`, `…-x86_64-darwin.tar.xz` |

Nothing has to be installed first: the bundle's `cranix-installer` is
linked statically on Linux and against the system's libraries alone on
macOS, and everything else runs from `/nix/store` once it is there.

Each release also has `SHA256SUMS`, signed with Sigstore cosign by the
release workflow (`SHA256SUMS.cosign.bundle`), and with minisign
(`SHA256SUMS.minisig`) or an SSH key (`SHA256SUMS.sig`,
`ssh-keygen -Y verify -n cranix-release`) when those keys are set up, a
CycloneDX and an SPDX SBOM and SLSA provenance of each system's cranix
package. The cosign signature needs cosign 2.6.5 or newer; older
releases may not read the bundle format. With cosign installed, the
script stops if the signature does not verify; without cosign or minisign it prints the command to check it
by hand. `CRANIX_REQUIRE_SIGNATURE=1` makes it stop unless it checked a
signature. [RELEASING.md](../RELEASING.md) lists every asset.

### From the bundle by hand

The release bundle `packages.<system>.installer-bundle` holds the closure
of cranix, Nix's registration of it and an `install` script, as a
directory and as `cranix-VERSION-SYSTEM.tar.xz`. On the machine:

```bash
tar -xJf cranix-0.1.0-x86_64-linux.tar.xz
```

```bash
sudo ./cranix-0.1.0-x86_64-linux/install install --dry-run
```

```bash
sudo ./cranix-0.1.0-x86_64-linux/install install
```

Then open a new shell; `nix --version` prints
`nix (cranix, compatible with Nix 2.35) 2.35.6`.

What `install` changes:

| | Linux | macOS |
|---|---|---|
| `/nix` | directories, `/nix/store` mode 1775 owned by `root:nixbld` | an APFS volume `Nix Store` at `/nix` (`/etc/synthetic.conf`, `/etc/fstab`), then the same directories |
| Build users | group `nixbld` (gid 30000), `nixbld1` … `nixbld32` (uid 30001 …) | group `nixbld` (gid 350), `_nixbld1` … `_nixbld32` (uid 351 …) |
| Store | the closure copied to `/nix/store` and registered | the same |
| Default profile | `/nix/var/nix/profiles/default` → the cranix package, which has the `nix`, `nix-*` names | the same |
| `nix.conf` | `/etc/nix/nix.conf` with `build-users-group = nixbld` and flakes enabled | the same |
| Daemon | `nix-daemon.socket` and `.service` linked into `/etc/systemd/system` from the default profile, tmpfiles rule, socket enabled | `/Library/LaunchDaemons/org.nixos.nix-daemon.plist`, bootstrapped |
| Shell | `/etc/profile.d/cranix.sh` | `/etc/cranix-shell-hook.sh`, sourced from `/etc/zshrc` and `/etc/bashrc` |

The shell hook puts `~/.nix-profile/bin` and the default profile on
`PATH`, as Nix's `nix-daemon.sh` does. The daemon runs each build as one of
the `nixbld` users, as Nix does. The store and its database are Nix's, so
Nix can take over the same `/nix`.

`--systemd-unit-dir DIR` links the units elsewhere. Units in `/run`, for
systems whose `/etc/systemd` is read-only, are enabled until the next
boot. `--build-users N` sets the number of build users and
`--apfs-container DISK` the container of the volume.

## Upgrade from Nix or Lix

On a machine with a multi-user Nix or Lix install, run the installer from
the cranix package, for example with the flake app:

```bash
sudo nix run github:tmmy-cc/cranix#installer -- upgrade --dry-run
```

```bash
sudo nix run github:tmmy-cc/cranix#installer -- upgrade
```

The bundle's `./install upgrade` works too.

What stays: the store and Nix's SQLite database, which cranix uses in
place; every profile and its generations; the GC roots in
`/nix/var/nix/gcroots`; the build users; `/etc/nix/nix.conf`; the shell
hooks of the Nix install.

What changes: the default profile gets a new generation that points at
cranix, so everything that runs `nix` from it runs cranix. The daemon's
units (Linux) or launchd plist (macOS) are replaced by cranix's, the old
ones kept beside them as `*.before-cranix`, and the daemon is restarted.
If `nix.conf` is missing, one is written.

`install` refuses on a machine that has a Nix database, and `upgrade` on
one that has none.

## Upgrade to a newer cranix

Unpack the bundle of the new release and check it as described under
[From the bundle by hand](#from-the-bundle-by-hand), then run its installer:

```bash
sudo ./cranix-*/install upgrade --dry-run
```

```bash
sudo ./cranix-*/install upgrade
```

The install script does the same with the latest release:

```bash
curl -sSfL https://cranix.cc/install.sh | sh -s -- upgrade
```

The default profile gets a new generation with the new version, and the
daemon is restarted from it. The restart ends builds that are running. The
store, the profiles, the GC roots, the build users and `nix.conf` stay. The
launchd plist and the shell hook get their new contents, unless you changed
them. When a step fails, the version before runs again. An upgrade that was
cut off, by a power failure say, is completed by running it again.

The installers of 0.4.0 and before refuse to upgrade cranix. Use the one of
the new release, which knows their receipts. Do not uninstall first:
after an `install` that deletes the store.

To go back to the version before, switch the profile and restart the
daemon, on Linux:

```bash
sudo /nix/var/nix/profiles/default/bin/nix-env -p /nix/var/nix/profiles/default --rollback
```

```bash
sudo systemctl daemon-reload
```

```bash
sudo systemctl restart nix-daemon.service
```

On macOS, after the rollback:

```bash
sudo launchctl kickstart -k system/org.nixos.nix-daemon
```

`uninstall` goes back to what was there before the first cranix: to nothing
after an `install`, to Nix after an `upgrade` of Nix. For that the generation
of Nix in the default profile has to exist. `nix-collect-garbage -d` as root
deletes it, and `uninstall` then refuses and names the link that is missing.

## Uninstall

```bash
sudo cranix-installer uninstall --dry-run
```

```bash
sudo cranix-installer uninstall
```

Every change is recorded with what undoing it needs in
`/nix/var/cranix/receipt.json`, step by step as it is made. `uninstall`
reverts the steps in reverse order: a replaced file comes back, a profile
points at the generation it pointed at before, a line added to a file
goes, users and groups are deleted, the daemon is stopped. After an
`install`, `/nix` goes with everything in it; on macOS the volume is
deleted and the `/nix` mount point disappears at the next reboot. After
an `upgrade`, the previous Nix runs again, with the store, its database
and profiles as they are then; cranix's store paths stay until the next
garbage collection.

When a step of `install` or `upgrade` fails, the steps before it are
reverted at once. A step that fails to revert stays in the receipt, so
`uninstall` can try it again.

## Switching from Nix and back

cranix uses Nix's store, SQLite database and profile layout as they are, so
a switch in either direction converts nothing. cranix writes the formats
of Nix 2.35.6, and a store Nix wrote keeps working, since cranix reads the
data Nix 2.35.6 itself still reads:

* the database `/nix/var/nix/db/db.sqlite` keeps Nix's schema: the same
  `schema` file and the same `ValidPaths`, `Refs` and
  `DerivationOutputs` tables that Nix writes. Like Nix without the
  `ca-derivations` feature, cranix creates the `Realisations` tables and
  `ca-schema` only with the first realisation, in the form Nix 2.35.6
  uses;
* profiles and their generations are `NAME-N-link` symlinks in the same
  places, and `nix-env --rollback`, `--switch-generation` and
  `--delete-generations` of either tool see those of the other;
* GC roots are Nix's: links in `/nix/var/nix/gcroots`, indirect roots in
  `gcroots/auto`, and temporary roots in `/nix/var/nix/temproots`. Each
  collector keeps what the other's roots keep.

On NixOS, switch with `nixos-rebuild` ([nixos.md](nixos.md#switching-a-system-over)):

```bash
sudo nixos-rebuild switch --flake .#host
```

after enabling `services.cranix` (which sets `nix.package`). To go back,
disable it and switch again, or roll back to the generation before:

```bash
sudo nixos-rebuild switch --rollback
```

On another Linux or on macOS with a multi-user Nix, use
`cranix-installer upgrade` and `cranix-installer uninstall` as described
above. The default profile's generation for cranix stays after uninstall
and its paths stay until a garbage collection.

The switch is tested both ways by the `nixos-upgrade` and `installer-vm`
checks: on the reference Nix they create user and system generations, a
direct and an indirect GC root, switch to cranix, check that generations,
roots, schema and valid paths are unchanged, build, collect garbage
(keeping every root and deleting an unrooted path), roll a profile back,
verify the store with `--check-contents`, and do the same again after
switching back to Nix.

## Testing without changing the machine

`--root DIR` runs against a fake root: every path is below `DIR`, the
commands that would change the host (`useradd`, `dscl`, `systemctl`,
`launchctl`, `diskutil`, `chown`) are written to
`DIR/cranix-installer-commands.log`, and build users go to
`DIR/etc/passwd` and `DIR/etc/group`. `--platform linux|macos` plans for
either platform.

```bash
mkdir -p /tmp/root/etc
```

```bash
cranix-installer install --root /tmp/root --platform macos --package /nix/store/...-cranix-0.1.0
```

The tests use this: `cargo test -p cranix-installer` installs, upgrades a
fake Nix install and uninstalls in fake roots and compares every file
with the state before; the flake check `installer` does the same with the
release bundle; and on Linux `installer-vm` installs from the bundle in a
NixOS VM without Nix, builds as a user through the daemon and uninstalls.
It also upgrades cranix 0.5.0 to this version, goes back to it and forward
again, and takes a Nix install to 0.5.0, to this version and back to Nix.
On macOS (aarch64) the CI job `macos-installer` runs
`tests/macos-install.sh` on a machine of its own per run: it installs from
the bundle, builds through the launchd daemon and uninstalls, in a second
run it upgrades a Nix install made by the installer of 2.35.6 and uninstalls
back to it, and in a third it upgrades cranix 0.5.0. All of them compare
users, groups, APFS volumes, launchd jobs and `/etc` with the state before.
The CI job `nix-darwin` (`tests/darwin-switch.sh`) installs from the
bundle and switches a real nix-darwin configuration with
`darwin-rebuild`, which runs cranix under the Nix names: two
generations, a `--rollback` to the first, then nix-darwin's uninstaller
and cranix's, compared with the state before in the same way.
