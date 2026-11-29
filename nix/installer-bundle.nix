# The release bundle of cranix-installer: the closure of the cranix
# package, its registration and an `install` script, for machines without
# Nix. `./install` runs `cranix-installer install`; `./install upgrade`
# and `./install uninstall` work the same way.
{
  lib,
  stdenv,
  runCommand,
  closureInfo,
  cranix,
  gnutar,
  xz,
}:

let
  info = closureInfo { rootPaths = [ cranix ]; };
  # Before /nix exists, the installer runs with the dynamic loader and the
  # libraries of the bundle's own store.
  loader = lib.optionalString stdenv.hostPlatform.isLinux "${stdenv.cc.libc}/lib/${baseNameOf stdenv.cc.bintools.dynamicLinker}";
in
runCommand "cranix-installer-bundle-${cranix.version}"
  {
    nativeBuildInputs = [
      gnutar
      xz
    ];
    passthru = { inherit info; };
  }
  ''
    dir=cranix-${cranix.version}-${stdenv.hostPlatform.system}
    mkdir -p $dir/store $out
    while read -r p; do
      cp -a "$p" $dir/store/
    done < ${info}/store-paths
    cp ${info}/registration $dir/registration
    cat > $dir/install <<'SCRIPT'
    #!/bin/sh
    # Installs cranix from this bundle; see `install --help`.
    set -eu
    here=$(cd "$(dirname "$0")" && pwd)
    cmd=''${1:-install}
    [ $# -gt 0 ] && shift
    bin=$here/store/${baseNameOf cranix}/bin/cranix-installer
    loader=${loader}
    if [ -n "$loader" ] && [ ! -e "$loader" ]; then
      libs=$(for d in "$here"/store/*/lib; do printf '%s:' "$d"; done)
      exec "$here/store/''${loader#/nix/store/}" --library-path "$libs" "$bin" "$cmd" \
        --package ${cranix} --closure "$here" --cranix ${cranix}/bin/cranix "$@"
    fi
    exec "$bin" "$cmd" --package ${cranix} --closure "$here" --cranix ${cranix}/bin/cranix "$@"
    SCRIPT
    chmod +x $dir/install
    cp -a $dir $out/
    tar -cJf $out/$dir.tar.xz $dir
  ''
