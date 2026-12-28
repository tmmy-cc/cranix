{
  lib,
  stdenv,
  rustPlatform,
  makeWrapper,
  installShellFiles,
  brotli,
  busybox-sandbox-shell,
  bzip2,
  curl,
  git,
  gnutar,
  gzip,
  openssh,
  unzip,
  xz,
  zstd,
  symlinkJoin,
  rustc,
  path,
  # Whether to optimise for what a first build does with nixpkgs. It takes
  # three times as long, and no two builds are the same to the last bit.
  profiled ? false,
}:

let
  cargoToml = lib.importTOML ../Cargo.toml;

  target = stdenv.hostPlatform.rust.rustcTarget;

  # The Nix release whose daemon protocol and settings cranix follows
  # (NIX_VERSION in crates/cranix-core/src/version.rs), which names and
  # versions the package as Nix does. NixOS and nix-darwin pick nix.conf
  # syntax and commands by `nix.package.version`. `checks.nix` holds the
  # two versions to each other.
  nixVersion = "2.35.6";

  runtimeTools = [
    brotli
    bzip2
    curl
    git
    gnutar
    gzip
    openssh
    unzip
    xz
    zstd
  ];

  # The Nix names of the cranix binary, which dispatches on the name it is
  # called by (crates/cranix/src/multicall.rs).
  compatNames = [
    "nix"
    "nix-build"
    "nix-channel"
    "nix-collect-garbage"
    "nix-copy-closure"
    "nix-daemon"
    "nix-env"
    "nix-hash"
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

  # The profile of a few evaluations tells the compiler which code is hot. It
  # names the functions, whose names depend on the target and the packages.
  preBuild = lib.optionalString profiled ''
    profile=$TMPDIR/profile
    RUSTFLAGS="''${RUSTFLAGS:-} -Cprofile-generate=$profile" \
      cargo build --release --offline --package cranix --package cranix-installer \
      --target ${target} --target-dir "$TMPDIR/profiling"
    ln -s "$TMPDIR/profiling/${target}/release/cranix" "$TMPDIR/nix-instantiate"
    evaluate() {
      HOME=$TMPDIR/profile-home NIX_CONF_DIR=$TMPDIR NIX_REMOTE= CRANIX_STORE=$TMPDIR/profile-store \
        "$TMPDIR/nix-instantiate" --readonly-mode --option substituters "" ${path} "$@" >/dev/null
    }
    mkdir "$TMPDIR/profile-home"
    # The first run parses the files, and the second finds them parsed.
    for run in 1 2; do
      evaluate -A hello -A git -A python3 -A stdenv --argstr system x86_64-linux
    done
    evaluate -A hello -A firefox-unwrapped --argstr system aarch64-linux
    ${rustc.llvm}/bin/llvm-profdata merge -o "$TMPDIR/cranix.profdata" "$profile"
    export RUSTFLAGS="''${RUSTFLAGS:-} -Cprofile-use=$TMPDIR/cranix.profdata"
  '';

  cargoBuildFlags = [
    "--package"
    "cranix"
    "--package"
    "cranix-installer"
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
        installManPage "$TMPDIR"/man/man*/*
      fi
      if $out/bin/cranix completion bash >/dev/null 2>&1; then
        installShellCompletion --cmd cranix \
          --bash <($out/bin/cranix completion bash) \
          --zsh <($out/bin/cranix completion zsh) \
          --fish <($out/bin/cranix completion fish)
        # bash and fish look for a file named after the command.
        for name in cx nix; do
          ln -s cranix.bash $out/share/bash-completion/completions/$name.bash
          ln -s cranix.fish $out/share/fish/vendor_completions.d/$name.fish
        done
      fi
    ''
    + ''
      # The wrapper keeps the name it is called by (`exec -a "$0"`).
      wrapProgram $out/bin/cranix --prefix PATH : ${lib.makeBinPath runtimeTools}
      # cx is short for cranix.
      for name in cx ${lib.concatStringsSep " " compatNames}; do
        ln -s cranix $out/bin/$name
      done
      # The hooks a Nix install's /etc/bashrc, /etc/zshrc or
      # /etc/profile.d source from the default profile: after
      # `cranix-installer upgrade` that profile is cranix, and they must
      # still put the profiles on PATH.
      mkdir -p $out/etc/profile.d
      cat > $out/etc/profile.d/nix-daemon.sh <<'EOF'
      # cranix: put the Nix profiles on PATH (as Nix's nix-daemon.sh).
      if [ -n "''${__ETC_PROFILE_NIX_SOURCED:-}" ]; then return; fi
      export __ETC_PROFILE_NIX_SOURCED=1
      export NIX_PROFILES="/nix/var/nix/profiles/default $HOME/.nix-profile"
      export PATH="$HOME/.nix-profile/bin:/nix/var/nix/profiles/default/bin:$PATH"
      if [ -z "''${NIX_SSL_CERT_FILE:-}" ]; then
        for f in /etc/ssl/certs/ca-certificates.crt /etc/ssl/cert.pem /etc/pki/tls/certs/ca-bundle.crt; do
          if [ -e "$f" ]; then export NIX_SSL_CERT_FILE="$f"; break; fi
        done
      fi
      EOF
      cp $out/etc/profile.d/nix-daemon.sh $out/etc/profile.d/nix.sh
      # fish has its own script; it puts the first profile on PATH through
      # $NIX_LINK, as Nix 2.35's does.
      cat > $out/etc/profile.d/nix.fish <<'FISH'
      # cranix: put the Nix profiles on PATH (as Nix's nix.fish).
      if test -z "$HOME"; or set -q __ETC_PROFILE_NIX_SOURCED
          exit
      end
      set --global --export __ETC_PROFILE_NIX_SOURCED 1
      set --local NIX_LINK "$HOME/.nix-profile"
      set --export NIX_PROFILES "/nix/var/nix/profiles/default $NIX_LINK"
      if test -z "$XDG_DATA_DIRS"
          set --export XDG_DATA_DIRS "/usr/local/share:/usr/share:$NIX_LINK/share:/nix/var/nix/profiles/default/share"
      else
          set --export XDG_DATA_DIRS "$XDG_DATA_DIRS:$NIX_LINK/share:/nix/var/nix/profiles/default/share"
      end
      if test -z "$NIX_SSL_CERT_FILE"
          for f in /etc/ssl/certs/ca-certificates.crt /etc/ssl/ca-bundle.pem /etc/ssl/certs/ca-bundle.crt /etc/pki/tls/certs/ca-bundle.crt "$NIX_LINK/etc/ssl/certs/ca-bundle.crt"
              if test -e "$f"
                  set --export NIX_SSL_CERT_FILE "$f"
                  break
              end
          end
      end
      if set --query MANPATH
          set --export --prepend --path MANPATH "$NIX_LINK/share/man"
      end
      if type -q fish_add_path
          fish_add_path --prepend --global "/nix/var/nix/profiles/default/bin"
          fish_add_path --prepend --global "$NIX_LINK/bin"
      else
          set --global fish_user_paths "$NIX_LINK/bin" "/nix/var/nix/profiles/default/bin" $fish_user_paths
      end
      FISH
    ''
    + lib.optionalString stdenv.hostPlatform.isLinux ''
      # Where the nixpkgs module runs an unprivileged daemon from, as
      # Nix's nix-nswrapper.
      mkdir -p $out/libexec
      ln -s ../bin/cranix $out/libexec/nix-nswrapper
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
    # nix-darwin choose nix.conf syntax and commands by that version. It is
    # named `nix` as Nix's package is, so that `nix upgrade-nix` and
    # `nix-env -i` replace an installed Nix in a profile instead of adding
    # a second one whose files conflict.
    nix = symlinkJoin {
      pname = "nix";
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
