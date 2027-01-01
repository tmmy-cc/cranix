# A kernel with the default configuration of its architecture and all modules
# built in, so that the debug information of `vmlinux` names every source file
# that Yocto would find, to compare it with the files that the compilers open.
{ nixpkgs }:
let
  pkgs = nixpkgs.legacyPackages.x86_64-linux;
  inherit (pkgs.linux) src version;
in
pkgs.linuxManualConfig {
  inherit src version;
  config = {
    CONFIG_MODULES = "y";
    CONFIG_FW_LOADER = "y";
  };
  configfile =
    pkgs.runCommand "linux-config"
      {
        nativeBuildInputs = with pkgs.buildPackages; [
          bison
          flex
          stdenv.cc
        ];
      }
      ''
        tar xf ${src} --strip-components=1
        patchShebangs scripts
        make ARCH=x86_64 defconfig mod2yesconfig
        scripts/config -d DEBUG_INFO_NONE -e DEBUG_INFO_DWARF5
        make ARCH=x86_64 olddefconfig
        grep -q CONFIG_DEBUG_INFO_DWARF5=y .config
        if grep =m$ .config; then exit 1; fi
        cp .config $out
      '';
}
