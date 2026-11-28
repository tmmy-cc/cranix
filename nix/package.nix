{
  lib,
  stdenv,
  rustPlatform,
  makeWrapper,
  installShellFiles,
  busybox-sandbox-shell,
  curl,
  git,
  gnutar,
  gzip,
  openssh,
  unzip,
  xz,
  runtimeShell,
  symlinkJoin,
}:

let
  cargoToml = lib.importTOML ../Cargo.toml;

  # The Nix release whose daemon protocol and settings cranix follows
  # (NIX_VERSION in crates/cranix-daemon/src/proto.rs). NixOS and nix-darwin
  # pick nix.conf syntax and commands by `nix.package.version`.
  nixVersion = "2.24.10";

  runtimeTools = [
    curl
    git
    gnutar
    gzip
    openssh
    unzip
    xz
  ];

  # The `nix-*` names that nix/compat.sh dispatches on.
  compatNames = [
    "nix"
    "nix-build"
    "nix-channel"
    "nix-collect-garbage"
    "nix-daemon"
    "nix-env"
    "nix-instantiate"
    "nix-prefetch-url"
    "nix-shell"
    "nix-store"
  ];
in
rustPlatform.buildRustPackage (finalAttrs: {
  pname = "cranix";
  inherit (cargoToml.workspace.package) version;

  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../Cargo.toml
      ../Cargo.lock
      ../crates
      ../tests
      ./compat.sh
    ];
  };

  cargoLock.lockFile = ../Cargo.lock;

  nativeBuildInputs = [
    makeWrapper
    installShellFiles
  ];

  # Builders get a static /bin/sh in the Linux sandbox, as with Nix.
  env = lib.optionalAttrs stdenv.hostPlatform.isLinux {
    CRANIX_SANDBOX_SHELL = "${busybox-sandbox-shell}/bin/busybox";
  };

  cargoBuildFlags = [
    "--package"
    "cranix"
  ];

  # The unit tests run in the flake's checks, which build the workspace
  # with its dev dependencies; many need a writable home and real Nix.
  doCheck = false;

  # Man pages and completions come from `cranix man` and `cranix completion`;
  # each step is skipped when the subcommand does not exist. `--help` is no
  # test for that, as it is a global flag that always succeeds.
  postInstall =
    lib.optionalString (stdenv.buildPlatform.canExecute stdenv.hostPlatform) ''
      if $out/bin/cranix man --out "$TMPDIR/man" >/dev/null 2>&1; then
        installManPage "$TMPDIR"/man/*.[1-8]
      fi
      if $out/bin/cranix completion bash >/dev/null 2>&1; then
        installShellCompletion --cmd cranix \
          --bash <($out/bin/cranix completion bash) \
          --zsh <($out/bin/cranix completion zsh) \
          --fish <($out/bin/cranix completion fish)
      fi
    ''
    + ''
      wrapProgram $out/bin/cranix --prefix PATH : ${lib.makeBinPath runtimeTools}

      mkdir -p $out/libexec/cranix
      substitute nix/compat.sh $out/libexec/cranix/nix-compat \
        --subst-var-by shell ${runtimeShell} \
        --subst-var-by cranix $out/bin/cranix
      chmod +x $out/libexec/cranix/nix-compat
      for name in ${lib.concatStringsSep " " compatNames}; do
        ln -s $out/libexec/cranix/nix-compat $out/bin/$name
      done
    ''
    + lib.optionalString stdenv.hostPlatform.isLinux ''
      mkdir -p $out/lib/systemd/system $out/lib/tmpfiles.d
      cat > $out/lib/systemd/system/nix-daemon.socket <<EOF
      [Unit]
      Description=cranix daemon socket
      Before=multi-user.target
      RequiresMountsFor=/nix/store
      ConditionPathIsReadWrite=/nix/var/nix/daemon-socket

      [Socket]
      ListenStream=/nix/var/nix/daemon-socket/socket

      [Install]
      WantedBy=sockets.target
      EOF
      cat > $out/lib/systemd/system/nix-daemon.service <<EOF
      [Unit]
      Description=cranix daemon
      Documentation=https://github.com/tmmy-cc/cranix
      RequiresMountsFor=/nix/store /nix/var
      ConditionPathIsReadWrite=/nix/var/nix/daemon-socket

      [Service]
      ExecStart=@$out/bin/nix-daemon nix-daemon --daemon
      KillMode=process
      LimitNOFILE=1048576
      TasksMax=1048576

      [Install]
      WantedBy=multi-user.target
      EOF
      echo 'd /nix/var/nix/daemon-socket 0755 root root - -' > $out/lib/tmpfiles.d/nix-daemon.conf
    '';

  passthru = {
    inherit nixVersion compatNames;
    # cranix under the Nix version it speaks, for `nix.package`: NixOS and
    # nix-darwin choose nix.conf syntax and commands by that version.
    nix = symlinkJoin {
      pname = "cranix-nix";
      version = nixVersion;
      paths = [ finalAttrs.finalPackage ];
      meta = finalAttrs.meta;
    };
  };

  meta = {
    description = "Reimplementation of Nix in Rust";
    homepage = "https://github.com/tmmy-cc/cranix";
    license = lib.licenses.lgpl21Plus;
    mainProgram = "cranix";
    platforms = lib.platforms.linux ++ lib.platforms.darwin;
  };
})
