# cranix as the Nix of a system

The flake in this repository builds cranix for `x86_64-linux`,
`aarch64-linux`, `x86_64-darwin` and `aarch64-darwin`, and has NixOS and
nix-darwin modules that make it the system's Nix: the `nix`, `nix-*`
commands and the daemon.

## Trying it

Nothing on the system changes:

```bash
nix run github:tmmy-cc/cranix -- eval nixpkgs#hello.drvPath
```

```bash
nix shell github:tmmy-cc/cranix
```

`nix shell` puts `cranix` and the `nix`, `nix-build`, `nix-instantiate`,
… names on `PATH` in front of the installed Nix. Run as a user, they
evaluate and build in a store in `~/.local/share/cranix` whose paths are
real `/nix/store` paths, or, when a daemon is listening on
`/nix/var/nix/daemon-socket/socket`, build through that daemon.
`CRANIX_STORE` or `--store` choose another store. `store gc` collects the
garbage of the daemon; `store gc --store "local?root=$HOME/.local/share/cranix"`
that of the store in the home directory.

## The packages

| Output | Contents |
|--------|----------|
| `packages.<system>.cranix` | `bin/cranix` and `bin/cranix-installer`, with `brotli`, `bzip2`, `curl`, `git`, `ssh`, `gzip`, `tar`, `unzip`, `xz` and `zstd` on its `PATH`; the `nix-*` names; on Linux the `nix-daemon` systemd units |
| `packages.<system>.installer-bundle` | the cranix closure, its registration and an `install` script, as a directory and a `.tar.xz` ([install.md](install.md)) |
| `apps.<system>.installer` | `cranix-installer`, for `nix run .#installer -- upgrade` |
| `packages.<system>.default` | the same, versioned `2.35.6` after the Nix release whose protocol and settings cranix follows; the version matches a Nix package's own, so `nix upgrade-nix` and `nix-env -i` replace an installed Nix in a profile. NixOS and nix-darwin choose `nix.conf` syntax and commands by `nix.package.version` |
| `overlays.default` | `pkgs.cranix` |
| `nixosModules.default`, `darwinModules.default` | `services.cranix` |

`nix/package.nix` is a `callPackage` function in the style of nixpkgs.
mimalloc, liblzma and libbz2 are built from the crates' bundled sources in
the sandbox.

## The `nix-*` commands

The names are links to the cranix binary, which looks at the name it is
called by and maps Nix's command line onto its own:

| Name | Does |
|------|------|
| `nix` | `cranix`, including `nix profile`, `nix print-dev-env`, `nix show-config` and `nix config show --no-net`; `nix derivation show` and `nix derivation add` are `derivation show` and `derivation add`, `nix store roots-daemon` serves runtime roots on `/nix/var/nix/gc-roots-socket/socket` (or `nix-roots-daemon.socket`) to a collector with `use-roots-daemon`, `nix path-info` is `store path-info`, `nix upgrade-nix` points to `cranix-installer upgrade`; `nix repl` reads expressions, with `x = …`, `:l`, `:lf`, `:p`, `:t` and `:b` |
| `nix-daemon` | `cranix --store /nix daemon` on Nix's socket, or on the socket systemd passes (`nix-daemon.socket`); `NIX_REMOTE=local?...` selects the local store with its settings |
| `nix-instantiate` | `instantiate`; `--eval [--strict]` is `eval`; `--find-file NAME` prints the search path entry; `--parse` checks the syntax (it prints nothing) |
| `nix-build` | `build`, with `--no-out-link` as `--no-link`; a file given as `<nixpkgs/nixos>` is looked up in the search path |
| `nix-store` | `--load-db`, `--dump-db`, `--add`, `--verify`, `--dump`, `--restore`, `--serve`, `-q -R`, and `--realise` of valid paths and of derivations (`DRV`, `DRV!OUT`, `DRV^OUT`), which builds them, with `--add-root` |
| `nix-env` | `cranix nix-env`; `-p PROFILE --set PATH`, which `nixos-rebuild`, `darwin-rebuild` and home-manager use to switch a profile, adds a generation |
| `nix-channel` | `--list`, `--add URL [NAME]`, `--remove NAME` and `--update [NAME...]` with `~/.nix-channels` and the channels profile, as Nix keeps them |
| `nix-collect-garbage`, `nix-store --gc` | `store gc`, which on the system store also keeps what Nix's roots in `/nix/var/nix/gcroots` keep; `-d` and `--delete-older-than` first delete old generations of the user's profiles, and as root of all profiles |
| `nix-shell` | `-p PKG... [--run CMD]` is `shell nixpkgs#PKG...`; with a file (`shell.nix`, else `default.nix`), `-A`, `--arg`, `--argstr` or `-E`, the derivation's build environment as `develop` sets it up, with `--run CMD` |
| `nix-hash` | `hash path`, or `hash file` with `--flat` |
| `nix-prefetch-url URL` | fetches the URL and prints its sha256 |

`--version` prints `nix (cranix, compatible with Nix 2.35) 2.35.6`, in
the form Lix uses: tools that read the first version in the line, such as
nix-direnv, or its last word see the Nix release cranix follows.
`cranix --version` prints cranix's own version.

As root they use the store at `/nix` directly; as other users the daemon.
Every command that is not implemented exits with an error that says so.
The mapping is in `crates/cranix/src/multicall.rs`, the names in
`compatNames` in `nix/package.nix`. `tests/dropin.sh` runs them as
home-manager, direnv's `use flake` (with nix-direnv when installed) and
`nixos-rebuild` call them; the dev shell has direnv and nix-direnv for it.

## The modules

```nix
{
  inputs.cranix.url = "github:tmmy-cc/cranix";

  outputs = { nixpkgs, cranix, ... }: {
    nixosConfigurations.host = nixpkgs.lib.nixosSystem {
      modules = [
        cranix.nixosModules.default
        {
          services.cranix.enable = true;
          services.cranix.settings = {
            upload-to = "s3://example-cache?region=eu-central-1";
          };
        }
        ./configuration.nix
      ];
    };
  };
}
```

`services.cranix.enable` sets `nix.package` to cranix, which brings the
daemon, `nix.settings` and the rest of the Nix module with it.
`services.cranix.settings` holds the settings only cranix knows; they go to
`/etc/nix/cranix.conf`, which `nix.conf` includes with `!include`, so Nix
never reads them after switching back. `services.cranix.package` chooses the
package. On NixOS the module turns channels off. It refuses
`nix.gc.options` with `-d` or `--delete-older-than`, and
`nix.optimise.automatic`.

For nix-darwin, `cranix.darwinModules.default` takes the same options.

## Switching a system over

cranix and Nix share the store and Nix's SQLite database in
`/nix/var/nix/db`, so the switch needs no export in either direction.
Build the new system with the running Nix and activate it:

```bash
nixos-rebuild build --flake .#host
```

```bash
sudo result/bin/switch-to-configuration boot && sudo reboot
```

`switch` instead of `boot` works too; it restarts `nix-daemon` as cranix.
From then on `nixos-rebuild switch --flake .#host` runs on cranix. On
macOS, run `sudo darwin-rebuild switch --flake .#host` instead.

## Switching back

Disable `services.cranix` in the configuration, then build and activate it
with cranix; the paths cranix built are already in Nix's database:

```bash
nixos-rebuild build --flake .#host
```

```bash
sudo result/bin/switch-to-configuration boot && sudo reboot
```

The previous generations stay in the boot menu, so a generation from before
the switch to cranix is also a way back.

## Checks

`nix flake check` builds the package and runs:

* `unit-tests`: `cargo test --workspace`. On macOS it leaves out the six
  sandbox tests, which cannot enter the macOS sandbox from inside Nix's. On
  Linux it runs the library and binary tests, as the integration tests run
  builders that use host tools such as `/bin/mkdir`;
* `difftest`: `tests/difftest.py` against the reference Nix;
* `langtest`: the language tests of the reference Nix through
  `tests/langtest.py`;
* `compat`: the `nix-*` names, their `--version` and `builtins.nixVersion`;
* `nix-version`: the version of the package against
  `tests/reference-nix-version`;
* `installer`: `cranix-installer` in a fake root with the release bundle
  ([install.md](install.md));
* on Linux, `nixos-config` (the `nix.conf` NixOS writes passes cranix's
  check) and `nixos-vm`: a NixOS VM with cranix as its Nix builds a
  derivation for an unprivileged user through the daemon and copies a path
  from a `file://` cache, and `installer-vm`: `cranix-installer` installs
  from the release bundle on a NixOS VM without Nix, a user builds through
  the daemon, and `uninstall` leaves no users, files or units behind; it
  also upgrades a Nix multi-user install made by the installer for the
  reference release and uninstalls back to it
  ([install.md](install.md#switching-from-nix-and-back));
  `nixos-upgrade`: a NixOS machine on the reference Nix switches to cranix
  and back
  with generations, roots and database intact; `nixos-soak`: the soak test
  (`tests/soak.sh`) for three minutes against the system daemon;
  `nixos-soak-fleet`: for five minutes, NixOS clients sharing an HTTP
  binary cache and an `ssh-ng://` remote builder build, substitute, switch
  their system and collect garbage at once, with a report per period of
  each daemon's RSS, open fds, GC and database lock waits and `store verify
  --check-contents`; the `soak-fleet` workflow runs it for days on a
  self-hosted KVM runner;
  `nixos-home-manager`: a user switches a real home-manager configuration
  with home-manager's activation script, to a second generation and back,
  with the Nix names of cranix. They need
  a builder with the `kvm` and `nixos-test` features.

On x86_64 Linux, `soak-runner` checks that `nixosModules.soak-runner`
evaluates with the labels and features below.

### The fleet soak runner

The fleet soak (`.github/workflows/soak-fleet.yml`) runs for days on a
self-hosted runner labelled `self-hosted`, `linux`, `x64` and `kvm`.
`nixosModules.soak-runner` makes an x86_64 NixOS machine with KVM such a
runner: it registers a repository runner with the `kvm` label, gives its
user `/dev/kvm` and trusts it in the daemon, and adds the `kvm` and
`nixos-test` system features.

1. On GitHub, create a registration token under Settings, Actions,
   Runners, New self-hosted runner (it lasts an hour), or a fine-grained
   personal access token with the Administration (write) permission on the
   repository, which keeps working when the runner registers again.
2. Put it in a file on the machine readable only by root, for instance
   `/run/secrets/cranix-runner-token`.
3. Add the module to the machine's flake and switch:

   ```nix
   {
     imports = [
       cranix.nixosModules.default
       cranix.nixosModules.soak-runner
     ];
     services.cranix.enable = true;
     cranix.soakRunner = {
       enable = true;
       tokenFile = "/run/secrets/cranix-runner-token";
     };
   }
   ```

4. Check that the runner shows as idle under Settings, Actions, Runners,
   then dispatch the soak with `gh workflow run soak-fleet`.

## Garbage collection

On the store at `/nix/store`, cranix's collector honours its own roots in
`/nix/var/gcroots` and, when the directory exists, Nix's in
`/nix/var/nix/gcroots`, read as Nix reads them: directories recursively, a
symlink into the store as a root, and a symlink elsewhere followed once.
So `profiles` keeps every generation in `/nix/var/nix/profiles`, and
`current-system`, `booted-system` and the `auto/` links of `result`
symlinks keep their paths. cranix never changes Nix's root directory;
stale links there stay for Nix to remove. As in Nix, paths that running
processes use (their executables, working directories, open and mapped
files and environment, read from `/proc`) are runtime roots, and so are
the temporary roots of daemon clients.

With `nix.daemonUser` other than root, the nixpkgs module runs the daemon
as that user through `libexec/nix-nswrapper`, as root of a user namespace
in which the user's subordinate uids and gids map to themselves; builds
take their uids from that range (`auto-allocate-uids`). Since that user
cannot read other users' `/proc`, the collector asks `nix store
roots-daemon`, which runs as root on
`/nix/var/nix/gc-roots-socket/socket`, for runtime roots
(`NIX_REMOTE=local?use-roots-daemon=true`, with the experimental feature
`local-overlay-store`).

## Differences from Nix on a system

* `nix-instantiate --parse` checks the syntax without printing the parsed
  expression.
