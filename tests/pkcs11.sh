#!/bin/sh
# Signs with an Ed25519 key in SoftHSM2 through a PKCS#11 URI: `copy --to`,
# `store sign --key` and `cache serve --sign`, each checked by real Nix.
# Also checks that a wrong PIN fails cleanly and that the PIN never shows
# up in output, logs or the caches.
#
#   tests/pkcs11.sh  (from the repository root, Nix on PATH)
set -eu

cargo build --release --quiet --bin cranix
cranix=$PWD/target/release/cranix
tmp=$(cd "$(mktemp -d)" && pwd -P)
pids=
trap 'kill $pids 2>/dev/null || true; chmod -R u+w "$tmp"; rm -rf "$tmp"' EXIT
export XDG_DATA_HOME=$tmp/data XDG_CONFIG_HOME=$tmp/config XDG_CACHE_HOME=$tmp/cache
mkdir -p "$tmp/etc"
printf 'experimental-features = nix-command flakes\n' > "$tmp/etc/nix.conf"
export NIX_CONF_DIR=$tmp/etc NIX_USER_CONF_FILES=$tmp/etc/nix.conf
unset NIX_CONFIG CRANIX_CONFIG || true
nixx() { nix --extra-experimental-features nix-command "$@"; }
wait_for() { while [ ! -s "$1" ]; do sleep 0.1; done; }
fail() { echo "pkcs11: $*" >&2; exit 1; }

hsm=$(nix build --no-link --print-out-paths --inputs-from . nixpkgs#softhsm)
mkdir -p "$tmp/tokens"
printf 'directories.tokendir = %s\nobjectstore.backend = file\n' "$tmp/tokens" > "$tmp/softhsm2.conf"
export SOFTHSM2_CONF=$tmp/softhsm2.conf
pin="pin$(od -An -N4 -tu4 /dev/urandom | tr -d ' ')"
printf '%s\n' "$pin" > "$tmp/pin"
"$hsm/bin/softhsm2-util" --init-token --free --label cranix --pin "$pin" --so-pin "so$pin" > /dev/null
uri='pkcs11:token=cranix;object=cache-key?x-key-name=hsm-test-1'
export CRANIX_CONFIG="pkcs11-module = $hsm/lib/softhsm/libsofthsm2.so
pkcs11-pin-file = $tmp/pin"

[ "$("$cranix" key generate-secret --pkcs11 "$uri" 2> "$tmp/generate.log")" = "$uri" ] || fail "generate-secret"
if "$cranix" key generate-secret --pkcs11 "$uri" 2> "$tmp/again.log"; then fail "a second key with the same label"; fi
grep -q 'already exists' "$tmp/again.log" || fail "unexpected error: $(cat "$tmp/again.log")"
pk=$("$cranix" key convert-secret-to-public --pkcs11 "$uri")
[ "$(printf '%s' "$uri" | "$cranix" key convert-secret-to-public)" = "$pk" ] || fail "public key from stdin"
case $pk in hsm-test-1:*) ;; *) fail "unexpected public key '$pk'" ;; esac

top=$("$cranix" --store "$tmp/s" eval --raw --expr 'builtins.toFile "top" "${builtins.toFile "leaf" "x"}"')

# copy --to with the URI in secret-key-files.
"$cranix" --store "$tmp/s" --secret-key-files "$uri" copy --to "file://$tmp/cache" "$top" 2> "$tmp/copy.log"
cache="file://$tmp/cache?store=$tmp/s/store"
nixx store verify --store "$cache" --trusted-public-keys "$pk" --sigs-needed 1 -r "$top"

# store sign --key, then a copy without keys carries the signatures.
"$cranix" --store "$tmp/s" store sign --key "$uri" -r "$top" 2> "$tmp/sign.log"
grep -q 'added 2 signatures' "$tmp/sign.log" || fail "store sign: $(cat "$tmp/sign.log")"
"$cranix" --store "$tmp/s" copy --to "file://$tmp/cache2" "$top" 2> "$tmp/copy2.log"
nixx store verify --store "file://$tmp/cache2?store=$tmp/s/store" --trusted-public-keys "$pk" --sigs-needed 1 -r "$top"

# cache serve --sign adds the token's signature to an unsigned cache.
"$cranix" --store "$tmp/s" copy --to "file://$tmp/plain" "$top" 2> /dev/null
mkdir -p "$tmp/plain-copy"
cp -R "$tmp/plain/." "$tmp/plain-copy/"
"$cranix" --store "$tmp/s" --secret-key-files "$uri" cache serve --sign --listen 127.0.0.1:0 "file://$tmp/plain-copy" > "$tmp/addr" 2> "$tmp/serve.log" &
pids="$pids $!"
wait_for "$tmp/addr"
nixx store verify --store "$(cat "$tmp/addr")?store=$tmp/s/store" --trusted-public-keys "$pk" --sigs-needed 1 -r "$top"

# A wrong PIN fails without echoing either PIN.
printf 'wrong%s\n' "$pin" > "$tmp/badpin"
if CRANIX_CONFIG="pkcs11-module = $hsm/lib/softhsm/libsofthsm2.so
pkcs11-pin-file = $tmp/badpin" "$cranix" key convert-secret-to-public --pkcs11 "$uri" 2> "$tmp/badpin.log"; then
    fail "a wrong PIN was accepted"
fi
grep -q 'logging in to' "$tmp/badpin.log" || fail "unexpected error: $(cat "$tmp/badpin.log")"

"$cranix" config show > "$tmp/config.log" 2>&1
for f in "$tmp"/*.log; do
    if grep -qF "$pin" "$f"; then fail "the PIN is in $f"; fi
done
if grep -rqF "$pin" "$tmp/cache" "$tmp/cache2" "$tmp/plain-copy"; then fail "the PIN is in a cache"; fi
echo "pkcs11: ok"
