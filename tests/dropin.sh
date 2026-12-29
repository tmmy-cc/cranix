#!/bin/sh
# Checks cranix under the Nix names, as the tools that call Nix use them:
# home-manager's activation, direnv's `use flake` and what nixos-rebuild
# and the NixOS module run. Everything happens in a temporary HOME with a
# store below it, offline.
#
#   tests/dropin.sh
#
# direnv itself is used when it is on PATH, as in the dev shell, with
# nix-direnv when NIX_DIRENV_RC names its direnvrc; its stdlib's commands
# are run directly otherwise.
set -eu

cargo build --release --quiet --bin cranix
cranix=$PWD/target/release/cranix
tmp=$(mktemp -d /tmp/cxdrop.XXXXXX)
trap 'chmod -R u+w "$tmp"; rm -rf "$tmp"' EXIT
tmp=$(cd "$tmp" && pwd -P)
bash=$(readlink -f "$(command -v bash)")
fail() { echo "drop-in: $*" >&2; exit 1; }

mkdir -p "$tmp/bin" "$tmp/home" "$tmp/etc"
for n in nix nix-build nix-channel nix-collect-garbage nix-env nix-hash nix-instantiate nix-prefetch-url nix-shell nix-store; do
  ln -s "$cranix" "$tmp/bin/$n"
done
# The dev shell below is built with this bash, from the store of the system.
printf 'sandbox = false\nsubstituters =\nexperimental-features = nix-command flakes\n' > "$tmp/etc/nix.conf"
export PATH="$tmp/bin:$PATH" HOME=$tmp/home CRANIX_STORE=$tmp/store
export NIX_CONF_DIR=$tmp/etc NIX_USER_CONF_FILES=$tmp/etc/nix.conf
export XDG_DATA_HOME=$tmp/home/.local/share XDG_CONFIG_HOME=$tmp/home/.config XDG_STATE_HOME=$tmp/home/.local/state
unset NIX_CONFIG CRANIX_CONFIG NIX_PATH || true
NONCE=$(od -An -N4 -tu4 /dev/urandom | tr -d ' ')
export NONCE

echo "== versions"
v=$(nix --version)
[ "$v" = "nix (cranix, compatible with Nix 2.35) 2.35.6" ] || fail "nix --version: $v"
nix-build --version | grep -q '^nix-build (cranix, ' || fail "nix-build --version"

# A nixpkgs stand-in: what nixos-rebuild and home-manager evaluate.
mkdir -p "$tmp/nixpkgs/nixos"
cat > "$tmp/nixpkgs/default.nix" <<'NIX'
{ ... }: {
  mk = name: derivation {
    inherit name;
    nonce = builtins.getEnv "NONCE";
    system = builtins.currentSystem or (import ./system.nix);
    builder = "/bin/sh";
    args = [ "-c" "/bin/mkdir -p $out/bin; echo '#!/bin/sh' > $out/bin/activate; /bin/chmod +x $out/bin/activate" ];
  };
}
NIX
cat > "$tmp/nixpkgs/nixos/default.nix" <<'NIX'
{ ... }: { system = (import ../. { }).mk "nixos-system"; config.system.build.toplevel = (import ../. { }).mk "nixos-system"; }
NIX

echo "== nixos-rebuild"
export NIX_PATH="nixpkgs=$tmp/nixpkgs"
[ "$(nix-instantiate --find-file nixpkgs)" = "$tmp/nixpkgs" ] || fail "--find-file"
sys=$(nix-build '<nixpkgs/nixos>' -A system -k --no-out-link | tail -1)
[ -x "$sys/bin/activate" ] || nix-store -q -R "$sys" > /dev/null || fail "nix-build <nixpkgs/nixos>"
mkdir -p "$tmp/profiles"
nix-env -p "$tmp/profiles/system" --set "$sys"
[ "$(readlink "$tmp/profiles/system")" = system-1-link ] || fail "nix-env --set"
nix-env -p "$tmp/profiles/system" --list-generations | grep -q current || fail "--list-generations"
nix-instantiate --eval --strict --json -E '{ a = 1; }' | grep -q '"a":1' || fail "--eval --json"
nix-store -q -R "$sys" | grep -q nixos-system || fail "nix-store -q -R"
nix-store --realise "$sys" > /dev/null || fail "nix-store --realise"
unset NIX_PATH

echo "== flake-based nixos-rebuild and home-manager"
# Flakes evaluate purely: the nixpkgs stand-in is part of the flake and
# the system is spelt out.
system=$(nix eval --impure --raw --expr builtins.currentSystem)
mkdir -p "$tmp/flake"
cp -R "$tmp/nixpkgs" "$tmp/flake/nixpkgs"
echo "\"$system\"" > "$tmp/flake/nixpkgs/system.nix"
cat > "$tmp/flake/flake.nix" <<NIX
{
  outputs = { self }: let
    pkgs = import ./nixpkgs { };
    system = "$system";
  in {
    nixosConfigurations.vm.config.system.build.toplevel = pkgs.mk "flake-system";
    homeConfigurations.alice.activationPackage = pkgs.mk "home-manager-generation";
    devShells.\${system}.default = derivation {
      name = "dev-shell";
      inherit system;
      builder = "$bash";
      outputs = [ "out" ];
      args = [ "-c" "echo > \$out" ];
      GREETING = "hello from the dev shell";
    };
  };
}
NIX
cd "$tmp/flake"
nix --extra-experimental-features 'nix-command flakes' build --out-link "$tmp/result" '.#nixosConfigurations.vm.config.system.build.toplevel'
[ -x "$tmp/result/bin/activate" ] || [ -L "$tmp/result" ] || fail "nix build --out-link"
gen=$(nix build --no-link --print-out-paths '.#homeConfigurations.alice.activationPackage' | tail -1)
case $gen in /*-home-manager-generation) ;; *) fail "home-manager generation '$gen'" ;; esac
# home-manager keeps its generations in a profile of the user.
hm=$XDG_STATE_HOME/nix/profiles/home-manager
mkdir -p "${hm%/*}"
nix-env --profile "$hm" --set "$gen"
[ "$(readlink "$hm")" = home-manager-1-link ] || fail "home-manager profile"
nix-env -q > /dev/null || fail "nix-env -q"
nix profile list > /dev/null || fail "nix profile list"

echo "== direnv use flake"
mkdir -p .direnv
if command -v direnv > /dev/null; then
  # nix-direnv's use flake when the dev shell names its direnvrc.
  if [ -n "${NIX_DIRENV_RC:-}" ]; then
    mkdir -p "$XDG_CONFIG_HOME/direnv"
    echo "source $NIX_DIRENV_RC" > "$XDG_CONFIG_HOME/direnv/direnvrc"
  fi
  echo 'use flake' > .envrc
  # A clean environment: direnv exec keeps what it does not set, so the
  # variables of an outer `nix develop` would hide the flake's.
  clean() {
    env -i PATH="$tmp/bin:$(dirname "$(command -v direnv)"):$(dirname "$(command -v bash)"):/usr/bin:/bin" \
      HOME="$HOME" CRANIX_STORE="$CRANIX_STORE" NIX_CONF_DIR="$NIX_CONF_DIR" \
      NIX_USER_CONF_FILES="$NIX_USER_CONF_FILES" XDG_DATA_HOME="$XDG_DATA_HOME" \
      XDG_CONFIG_HOME="$XDG_CONFIG_HOME" XDG_STATE_HOME="$XDG_STATE_HOME" "$@"
  }
  clean direnv allow .
  out=$(clean direnv exec . sh -c 'echo "$GREETING"')
  # A second time from the cache: a TMPDIR it sets must exist then.
  out2=$(clean direnv exec . sh -c '[ -z "${TMPDIR:-}" ] || [ -d "$TMPDIR" ] && echo "$GREETING"')
  echo "$out2" | grep -q 'hello from the dev shell' || fail "use flake from the cache: $out2"
  if [ -n "${NIX_DIRENV_RC:-}" ]; then
    [ -L .direnv/flake-profile ] || ls .direnv/flake-profile-* > /dev/null 2>&1 || fail "nix-direnv profile"
  fi
else
  env=$(nix --extra-experimental-features 'nix-command flakes' print-dev-env --profile "$PWD/.direnv/flake-profile")
  out=$(bash -c "$env"'
echo "$GREETING"')
  nix --extra-experimental-features 'nix-command flakes' profile wipe-history --profile "$PWD/.direnv/flake-profile"
fi
echo "$out" | grep -q 'hello from the dev shell' || fail "use flake: $out"
cd "$tmp"

echo "== channels and garbage"
nix-channel --add https://example.invalid/nixpkgs-unstable
[ "$(nix-channel --list)" = "nixpkgs https://example.invalid/nixpkgs-unstable" ] || fail "nix-channel --list"
nix-channel --remove nixpkgs
nix-env -p "$tmp/profiles/system" --set "$gen"
XDG_STATE_HOME=$tmp/state nix-collect-garbage -d > /dev/null 2>&1 || fail "nix-collect-garbage -d"
nix-collect-garbage --dry-run > /dev/null 2>&1 || fail "nix-collect-garbage --dry-run"
cat > "$tmp/shell.nix" <<'NIX'
derivation { name = "shell"; system = builtins.currentSystem; builder = "/bin/sh"; args = [ "-c" "echo > $out" ]; GREETING = "hello from shell.nix"; }
NIX
# The bash of nixpkgs would have to be downloaded.
out=$(cd "$tmp" && NIX_BUILD_SHELL=$bash nix-shell --run 'echo "$GREETING"')
echo "$out" | grep -q 'hello from shell.nix' || fail "nix-shell FILE: $out"
drv=$(nix-instantiate "$tmp/shell.nix")
p=$(nix-store --realise "$drv")
[ -e "$p" ] || nix-store -q -R "$p" > /dev/null || fail "nix-store --realise DRV"
# With a root, its link is what is printed.
[ "$(nix-store --realise "$drv" --add-root "$tmp/shell-root")" = "$tmp/shell-root" ] || fail "nix-store --realise --add-root"
[ "$(readlink "$tmp/shell-root")" = "$p" ] || fail "nix-store --add-root links to the output"
nix-store --realise "$p" --add-root "$tmp/gcroots/new/root" > /dev/null || fail "nix-store --realise --add-root DIR/ROOT"
[ "$(readlink "$tmp/gcroots/new/root")" = "$p" ] || fail "nix-store --add-root in a new directory"
# As in Nix, results are coloured and followed by an empty line.
r=$(printf 'x = 20\nx + 22\n:t x\n' | nix repl | sed "s/$(printf '\033')\[[0-9;]*m//g" | grep .)
[ "$r" = "$(printf '42\nan integer')" ] || fail "nix repl: $r"
h=$(echo hi > "$tmp/f" && nix-hash --flat --type sha256 --base32 "$tmp/f")
[ -n "$h" ] || fail "nix-hash"

echo "drop-in: all passed"
