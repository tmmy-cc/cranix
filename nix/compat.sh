#!@shell@
# The Nix command names over cranix, dispatched on the name this script is
# called by. A command cranix does not implement fails with a clear message.
set -eu

cranix=@cranix@
self=${0##*/}

unsupported() {
  echo "error: '$self${1:+ $1}' is not implemented by cranix yet${2:+; $2}" >&2
  exit 1
}

# The store: $CRANIX_STORE, else the system store for root and the daemon
# for other users when one is listening. An explicit --store wins.
store=
[ "$self" = nix-daemon ] && store=given
for a in "$@"; do
  [ "$a" = --store ] && store=given
done
if [ -z "$store" ]; then
  socket=${NIX_DAEMON_SOCKET_PATH:-/nix/var/nix/daemon-socket/socket}
  if [ -n "${CRANIX_STORE:-}" ]; then
    set -- --store "$CRANIX_STORE" "$@"
  elif [ "$(id -u)" = 0 ]; then
    set -- --store /nix "$@"
  elif [ -S "$socket" ]; then
    set -- --store daemon "$@"
  fi
fi

has() {
  want=$1
  shift
  for a in "$@"; do
    [ "$a" = "$want" ] && return 0
  done
  return 1
}


case $self in
  nix)
    for a in "$@"; do
      case $a in
        --store | daemon | /* | unix://* | ssh://* | ssh-ng://*) ;;
        upgrade-nix | registry | repl | bundle | search | why-depends | edit | log)
          unsupported "$a" ;;
        derivation) unsupported "$a" "use 'cranix show-derivation DRV'" ;;
        -*) ;;
        *) break ;;
      esac
    done
    exec "$cranix" "$@"
    ;;
  nix-daemon)
    # Serves the store at /nix on Nix's socket; under systemd the socket is
    # passed by nix-daemon.socket instead.
    exec "$cranix" --store /nix daemon --socket "${NIX_DAEMON_SOCKET_PATH:-/nix/var/nix/daemon-socket/socket}" "$@"
    ;;
  nix-instantiate)
    if has --eval "$@"; then
      for a in "$@"; do
        shift
        case $a in
          --eval | --strict) ;;
          *) set -- "$@" "$a" ;;
        esac
      done
      exec "$cranix" eval "$@"
    fi
    exec "$cranix" instantiate "$@"
    ;;
  nix-build)
    for a in "$@"; do
      shift
      case $a in
        --no-out-link) set -- "$@" --no-link ;;
        *) set -- "$@" "$a" ;;
      esac
    done
    exec "$cranix" build "$@"
    ;;
  nix-store)
    pre=
    while [ $# -gt 0 ]; do
      case $1 in
        --store) pre="$pre --store $2"; shift 2 ;;
        *) break ;;
      esac
    done
    # shellcheck disable=SC2086 # $pre holds whole words.
    case ${1:-} in
      --load-db) exec "$cranix" $pre store load-db ;;
      --dump-db) shift; exec "$cranix" $pre store dump-db "$@" ;;
      --add) shift; exec "$cranix" $pre store add "$@" ;;
      --verify) exec "$cranix" $pre store verify ;;
      --gc) shift; exec "$cranix" $pre store gc "$@" ;;
      --dump) shift; exec "$cranix" $pre nar dump "$@" ;;
      --restore) shift; exec "$cranix" $pre nar restore "$@" ;;
      --serve) shift; exec "$cranix" $pre --serve "$@" ;;
      -q | --query)
        case ${2:-} in
          -R | --requisites) shift 2; exec "$cranix" $pre store closure "$@" ;;
          *) unsupported "$1 ${2:-}" "only '--query --requisites' is" ;;
        esac
        ;;
      *) unsupported "${1:-}" ;;
    esac
    ;;
  nix-collect-garbage)
    for a in "$@"; do
      shift
      case $a in
        -d | --delete-old | --delete-older-than)
          unsupported "$a" "delete old generations with 'nix-env -p PROFILE --delete-generations' first" ;;
        *) set -- "$@" "$a" ;;
      esac
    done
    exec "$cranix" store gc "$@"
    ;;
  nix-prefetch-url)
    url=
    pre=
    while [ $# -gt 0 ]; do
      case $1 in
        --store) pre="$pre --store $2"; shift ;;
        -*) unsupported "$1" ;;
        *) [ -z "$url" ] && url=$1 ;;
      esac
      shift
    done
    [ -n "$url" ] || { echo "usage: nix-prefetch-url URL" >&2; exit 1; }
    # shellcheck disable=SC2086 # $pre holds whole words.
    path=$("$cranix" $pre eval --raw --argstr url "$url" --expr '{ url }: builtins.fetchurl url')
    exec "$cranix" hash file --type sha256 --base32 "$path"
    ;;
  nix-shell) unsupported "" "use 'nix shell INSTALLABLE' or 'nix develop'" ;;
  nix-env)
    # cranix nix-env has no --set; nixos-rebuild and darwin-rebuild switch
    # the system profile with `nix-env -p PROFILE --set PATH`, so that form
    # is done here: a new generation link PROFILE-N-link and PROFILE
    # pointing at it, as Nix lays them out.
    if ! has --set "$@"; then
      exec "$cranix" nix-env "$@"
    fi
    profile=
    target=
    while [ $# -gt 0 ]; do
      case $1 in
        --store) shift ;;
        -p | --profile) profile=$2; shift ;;
        --set) target=$2; shift ;;
        *) unsupported "--set with $1" ;;
      esac
      shift
    done
    [ -n "$profile" ] && [ -n "$target" ] || unsupported "--set" "it needs -p PROFILE and a path"
    n=0
    for link in "$profile"-*-link; do
      [ -L "$link" ] || continue
      g=${link#"$profile"-}
      g=${g%-link}
      [ "$g" -gt "$n" ] 2>/dev/null && n=$g
    done
    n=$((n + 1))
    ln -s "$target" "$profile-$n-link"
    ln -sfn "${profile##*/}-$n-link" "$profile"
    ;;
  nix-channel) unsupported "" "use flakes or NIX_PATH" ;;
  *) unsupported ;;
esac
