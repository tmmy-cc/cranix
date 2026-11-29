# The release bundle of cranix-installer: the closure of the cranix
# package, its registration, an installer that needs nothing from /nix and
# an `install` script, for machines without Nix. `./install` runs
# `cranix-installer install`; `./install upgrade` and `./install uninstall`
# work the same way.
{
  lib,
  stdenv,
  pkgsStatic,
  rustPlatform,
  runCommand,
  closureInfo,
  cranix,
  darwin,
  gnutar,
  xz,
}:

let
  info = closureInfo { rootPaths = [ cranix ]; };

  # The installer runs before /nix exists, so it must not load anything
  # from a store: on Linux it is linked statically against musl; on macOS,
  # where only libSystem can be linked and only dynamically, it is linked
  # against the system's libraries alone. Everything else runs from
  # /nix/store once the installer has copied the closure there.
  bootstrap =
    (if stdenv.hostPlatform.isLinux then pkgsStatic.rustPlatform else rustPlatform).buildRustPackage
      {
        pname = "cranix-installer-bootstrap";
        inherit (cranix) version src cargoDeps;
        cargoBuildFlags = [
          "--package"
          "cranix-installer"
        ];
        doCheck = false;
        nativeBuildInputs = lib.optionals stdenv.hostPlatform.isDarwin [ darwin.cctools ];
        postFixup =
          if stdenv.hostPlatform.isDarwin then
            ''
              bin=$out/bin/cranix-installer
              for lib in $(otool -L $bin | awk 'NR > 1 && $1 ~ "^/nix/store/" { print $1 }'); do
                case $lib in
                  */libiconv.2.dylib) install_name_tool -change $lib /usr/lib/libiconv.2.dylib $bin ;;
                  *) echo "$bin links $lib, which macOS does not have" >&2; exit 1 ;;
                esac
              done
              # install_name_tool invalidates the ad-hoc signature that arm64 needs.
              /usr/bin/codesign -f -s - $bin 2>/dev/null || ${darwin.sigtool}/bin/codesign -f -s - $bin
              if otool -L $bin | tail -n +2 | grep -v -e '^\s*/usr/lib/' -e '^\s*/System/'; then
                echo "$bin still links libraries outside the system" >&2; exit 1
              fi
            ''
          else
            ''
              if grep -q /nix/store/ <(${stdenv.cc.bintools.bintools}/bin/readelf -l $out/bin/cranix-installer); then
                echo "cranix-installer is not static" >&2; exit 1
              fi
            '';
      };
in
runCommand "cranix-installer-bundle-${cranix.version}"
  {
    nativeBuildInputs = [
      gnutar
      xz
    ];
    passthru = { inherit info bootstrap; };
  }
  ''
    dir=cranix-${cranix.version}-${stdenv.hostPlatform.system}
    mkdir -p $dir/store $out
    while read -r p; do
      cp -a "$p" $dir/store/
    done < ${info}/store-paths
    cp ${info}/registration $dir/registration
    cp ${bootstrap}/bin/cranix-installer $dir/cranix-installer
    cat > $dir/install <<'SCRIPT'
    #!/bin/sh
    # Installs cranix from this bundle; see `install --help`.
    set -eu
    here=$(cd "$(dirname "$0")" && pwd)
    cmd=''${1:-install}
    [ $# -gt 0 ] && shift
    exec "$here/cranix-installer" "$cmd" --package ${cranix} --closure "$here" --cranix ${cranix}/bin/cranix "$@"
    SCRIPT
    chmod +x $dir/install
    cp -a $dir $out/
    tar -cJf $out/$dir.tar.xz $dir
  ''
