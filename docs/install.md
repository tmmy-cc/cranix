# Installing cranix as the system's Nix

`cranix-installer` sets cranix up the way Nix's multi-user installer sets
up Nix: a store at `/nix`, a daemon, build users and a shell hook. It can
also switch an existing Nix or Lix install to cranix in place, and remove
either again. On NixOS and nix-darwin, use the modules instead
([nixos.md](nixos.md)).

| Command | Does |
|---------|------|
| `cranix-installer install` | sets up cranix on a machine without Nix |
| `cranix-installer upgrade` | switches a multi-user Nix or Lix install to cranix |
| `cranix-installer uninstall` | reverts what `install` or `upgrade` changed |

Each takes `--dry-run`, which prints the plan, every file, user, service
and command, and changes nothing. Without `--yes` it asks before it
starts. `cranix-installer --help` and `man cranix-installer` list the
options.

## Install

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
`nix (cranix, compatible with Nix 2.24) 2.24.10`.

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
`PATH`, as Nix's `nix-daemon.sh` does. The daemon builds as root in its
sandbox; the build users are there for Nix's sake, so that the system can
go back to Nix.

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
