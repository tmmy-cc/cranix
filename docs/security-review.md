# Security review

This review covers how cranix isolates builds, what its daemon lets
clients do, and how it treats data from other machines, compared with
Nix 2.35.6 (`linux-derivation-builder.cc`,
`daemon.cc`). It lists what was checked, what was changed, and the
remaining differences as a checklist.

## Build users

A cranix process running as root with `build-users-group` set (as
NixOS and the installer configure it) runs every build as one member of
that group, as Nix does:

* A free member is taken with an exclusive `flock` on
  `<state>/userpool/<uid>` (`/nix/var/nix/userpool` on a system store).
  When every member is busy, the build waits for one. A group without
  members, a missing group, and a member whose uid is the daemon's own are
  errors.
* Before and after each build, every process of that user is killed
  (`kill(-1, SIGKILL)` from a child running as the user), so nothing a
  previous build left behind can tamper with the next one.
* The build directory (mode 0700) and, on Linux, the chroot belong to
  the build user. The builder runs with the user's uid and the group's
  gid, and without supplementary groups. In the Linux sandbox, root
  creates the namespaces, a helper left in the host's user namespace maps
  uid 1000 and gid 100 inside to the build user and the group, and the
  builder then takes that identity, as in Nix. Hosts that restrict
  unprivileged user namespaces (`kernel.unprivileged_userns_clone = 0`,
  Ubuntu's AppArmor `restrict_unprivileged_userns`) therefore sandbox
  builds as a build user. Unsandboxed, `std::process::Command` drops root
  before `exec`.
* Outputs are given back to root before they are canonicalised (mode
  0444/0555, mtime 1). As in Nix, an output containing a file owned
  neither by the build user nor by root with read-only permissions
  fails the build with `invalid ownership on file`. A builder can only
  create such a file by hard-linking it in, and canonicalising it would
  change the file it links to.
* A failed build's directory kept with `keep-failed` is given to the
  daemon's user after the build user's processes are killed, so it stays
  readable once the build user is released, including entries of any uid
  of a `uid-range` build. Entries owned by none of the build user's uids,
  which it can only have hard-linked in, keep their owner.
* `build-users-group` defaults to `nixbld` for root, as in Nix; NixOS
  relies on that default and leaves the setting out of `nix.conf`.
* With an empty `build-users-group`, or when not running as root (single-user
  stores, the tests), builds run as the calling user.
* An unsandboxed build fails while `/homeless-shelter`, the builder's
  `HOME`, exists, as in Nix.
* With `auto-allocate-uids = true` and the `auto-allocate-uids`
  experimental feature, a build takes a free slot of uids from `start-id`
  and `id-count` instead, locked with `flock` on
  `<state>/userpool2/slot-<n>`, as in Nix: 65536 uids per slot on Linux,
  one on macOS. The build runs as the slot's first uid, with the same gid
  in the Linux sandbox and the gid of `build-users-group` without it. A
  first uid that belongs to an existing account is an error. The processes,
  the build directory and the outputs are handled as for a build user.

The NixOS VM tests run on a KVM runner in CI. `nixos-vm` checks that a
build for an untrusted user runs as a `nixbld*` user in the `nixbld`
group, that its output belongs to `root:root` with mode 0444 and that no
process of a build user is left. `installer-vm` makes the same checks on
a host set up by `cranix-installer`: a NixOS machine without Nix after
`install`, and a machine with a multi-user install of Nix 2.35.6 after
`upgrade`. NixOS with Nix removed is the closest emulation of another
distribution the NixOS test driver offers, so no other distribution's
image is used.

## Linux sandbox

| Aspect | Nix 2.35.6 | cranix |
|---|---|---|
| Namespaces | user, mount, PID, IPC, UTS; network except for fixed-output and impure derivations | the same |
| Identity inside | uid 1000, gid 100 (`nixbld`), mapped to the build user | the same |
| Root | chroot of bind mounts next to the derivation, `pivot_root`, host root detached | the same; inputs are remounted read-only with the flags the kernel locks |
| `/proc` | a new procfs of the PID namespace | the same |
| `/dev` | `full`, `null`, `random`, `tty`, `urandom`, `zero`, `fd` links, tmpfs `/dev/shm` (`sandbox-dev-shm-size`), private devpts, `/dev/kvm` with the `kvm` feature | the same |
| Network | loopback only; fixed-output builds share the host's and see `resolv.conf`, `services`, `hosts` | the same |
| `/etc` | generated `passwd`, `group`, `hosts` | the same |
| seccomp (`filter-syscalls`) | setuid/setgid `chmod` → `EPERM`, `setxattr` family → `ENOTSUP`, `no_new_privs` unless `allow-new-privileges` | the same on x86_64, aarch64, riscv64, powerpc64le, powerpc64, s390x, mips64, mips64el and loongarch64, and on 32-bit x86, ARM, PowerPC and MIPS hosts, for the native ABI and the other ABIs the kernel accepts (i386 on x86_64, ARM on aarch64, RV32 on riscv64, 32-bit PowerPC on powerpc64 and powerpc64le, s390 on s390x, n32 and o32 on mips64), with the `setxattr`, `getxattr` and `listxattr` families failing as in Nix 2.35.6; arguments are read in the byte order of the kernel; x32 system calls fail with `ENOSYS`; added in this review; other architectures run without the filter |
| Host name | `localhost`, domain `(none)` | the same |
| Builder death | `PR_SET_PDEATHSIG`; the PID namespace dies with its init | the same |
| cgroups (`use-cgroups` with the `cgroups` feature) | cgroup v2 per build below the daemon's, `nix-build-uid-<uid>` with build users; killed through `cgroup.kill` and removed when the build ends; `cpu.stat` user and system time in the `BuildResult` (to clients from protocol 1.37) | the same; without build users the cgroup is `nix-build-pid-<pid>-<n>`, one per concurrent build; killing falls back to signalling `cgroup.procs` until it is empty; without cgroup v2 or write access, builds run as before after one warning |
| `uid-range` | a range of 65536 uids from `auto-allocate-uids`, root inside mapped to them, setgroups allowed, and the builder manages its own cgroup; needs the sandbox, `auto-allocate-uids` and `use-cgroups` | the same: the cgroup and its `cgroup.procs`, `cgroup.threads` and `cgroup.subtree_control` belong to the first uid, the builder has a cgroup namespace with it mounted at `/sys/fs/cgroup`, and the cgroups it creates are removed with it; outputs may contain files of any uid of the range |

The seccomp filter also applies to unsandboxed Linux builds, as in Nix.

With `use-cgroups`, the builder moves itself into its cgroup first thing
after `fork`, through a `cgroup.procs` descriptor the daemon opened, so
the kernel checks the daemon's credentials and the build user needs no
access to the hierarchy (Linux 5.16 or later; older kernels check the
writer and the build fails to start). Processes the builder leaves
behind, even in a session of their own, die with the cgroup at the end
of the build and on `timeout` or `max-silent-time`. The NixOS module sets
`Delegate=yes` on `nix-daemon.service`.

## macOS sandbox

The profile is generated from the same pieces as Nix's
(`sandbox-defaults.sb`, `sandbox-network.sb`, `sandbox-minimal.sb`):
everything is denied except the input closure, the outputs, the build
directory and a fixed set of system services. `file-write-setugid` is
denied. `__sandboxProfile` is accepted only with `sandbox = relaxed`,
`__impureHostDeps` must lie under `allowed-impure-host-deps`, and
fixed-output builds get the network profile. No gaps were found in the
profile itself. Build users on macOS (`_nixbld*`) use the same code as on
Linux. The CI job `macos-installer` (`tests/macos-install.sh`) sets up a
multi-user install with `cranix-installer` on a fresh macOS machine, as a
new install, as an upgrade of Nix 2.35.6 and as one of cranix 0.5.0, and checks that the daemon started
by launchd builds for an untrusted user as a `_nixbld*` user, that the
output belongs to root and that the store is owned by `root:nixbld` with
mode 1775.

## Data from other machines

| Code | What was checked | Result |
|---|---|---|
| Signatures | `narinfo` and daemon paths are signed over path, NAR hash, size and references; keys are compared by name and key | as in Nix |
| Content addresses | a path with one needs no signature, so its contents have to match it | checked when a client or a file adds the path; for downloads and repairs since 0.5.0, and when `store verify`, `nix-store --verify --check-contents` and `--verify-path` look at it, since 0.5.1 |
| Downloads | URLs, headers and tokens reach curl without a shell, and names cannot become options | as in Nix |
| NAR unpacking | names with `/`, `.` or `..`, unsorted or repeated names, files made through links, sizes | refused; directories nested more than 512 deep are refused in listings |
| tar unpacking | members outside of the archive or below links, hard links, sizes and records of headers | refused; headers are limited to 1 MiB |
| Git | trees with `..`, repeated names or files that are also directories; names of branches; submodules below links | refused |
| Local Git repositories | their configuration can name programs | git gets a directory of its own with the objects, refs and index of the repository but none of its hooks and other files, where only a few settings with plain values are kept; `--commit-lock-file` commits as the user would, with hooks and filters, as in Nix |
| Git LFS | addresses and headers come from the server | headers are restricted to tokens, those of the connection are left out, contents are compared with size and hash |
| Mercurial | URLs and revisions as options; the configuration of a local repository can name hooks and extensions | separated by `--` or given as values; the configuration of the repository is not read |
| Forge archives | an archive does not prove the revision it is for | cached per host; Nix caches them by the revision alone |

As in Nix, a `submodules = true` input can name any address that Git takes
for a submodule, also one on this machine, whose files then end up in the
store.

## Daemon privileges

Clients are trusted when they match `trusted-users` (or connect as the
daemon's own user). The settings, path import, build, signature and
root checks have tests in `crates/cranix-daemon/tests/daemon.rs`:

| Request from an untrusted client | Nix 2.35.6 | cranix |
|---|---|---|
| Settings other than `timeout`, `max-silent-time`, the build limits and empty `builders` (for example `sandbox`, `trusted-public-keys`, `require-sigs`, `build-users-group`) | ignored with a warning | ignored with Nix's warning (the warning is new) |
| `substituters` | entries in the daemon's `substituters` or `trusted-substituters` are used, the others ignored with a warning | the same, with Nix's warning |
| `extra-substituters` | ignored with a warning | ignored with Nix's warning |
| Adding an input-addressed path without a signature by a trusted key | refused | refused; a false content address is caught too |
| Registering a realisation without a trusted signature | refused | refused |
| `BuildDerivation` of an input-addressed derivation | refused | refused, whatever `sandbox` the client asked for |
| `AddSignatures` | accepted, whatever the client: the daemon stores the signatures | refused |
| Repairing paths | refused (`AddToStore`, `AddToStoreNar` and `VerifyStore` with repair) | refused |
| Permanent GC roots outside the store | refused | refused |
| Collecting garbage while ignoring liveness | refused for everyone | refused for everyone |

cranix is stricter than Nix for trusted clients: the daemon's own
`sandbox` and build-user settings apply to everyone, and only the build
limits, the experimental features the builder uses, the substituters and
the signature settings come from a trusted client. A trusted client's
`substituters` and `extra-substituters` apply as in Nix, whatever caches
they name: in the order of the setting names, starting from the daemon's
`substituters`. Its `trusted-public-keys`, `extra-trusted-public-keys` and
`require-sigs` apply to the paths it substitutes, on top of the daemon's
settings in the same order.
