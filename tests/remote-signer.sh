#!/bin/sh
# Builds on a host without keys and signs on a second "host": a signer on
# a Unix socket holding a PKCS#11 key in SoftHSM2, and a signer reached
# over SSH (a stand-in ssh that runs the command locally) holding a key
# file. The outputs go to a file:// cache, which real Nix verifies and
# substitutes from. Also checks the signer's policy, its rate limit and
# audit log, and that neither the PIN nor the key file's secret shows up
# in any output, log or cache file.
#
#   tests/remote-signer.sh  (from the repository root, Nix on PATH)
set -eu

cargo build --release --quiet --bin cranix
cranix=$PWD/target/release/cranix
tmp=$(cd "$(mktemp -d)" && pwd -P)
pids=
trap 'kill $pids 2>/dev/null || true; chmod -R u+w "$tmp"; rm -rf "$tmp"' EXIT
export XDG_DATA_HOME=$tmp/data XDG_CONFIG_HOME=$tmp/config XDG_CACHE_HOME=$tmp/cache
# Only this test's settings: no substituters or keys of the machine.
mkdir -p "$tmp/etc"
printf 'experimental-features = nix-command flakes\n' > "$tmp/etc/nix.conf"
export NIX_CONF_DIR=$tmp/etc NIX_USER_CONF_FILES=$tmp/etc/nix.conf
unset NIX_CONFIG CRANIX_CONFIG || true
nixx() { nix --extra-experimental-features nix-command "$@"; }
wait_for_socket() { i=0; while [ ! -S "$1" ]; do i=$((i + 1)); [ $i -lt 100 ] || { cat "$2"; exit 1; }; sleep 0.1; done; }
fail() { echo "remote signer: $*" >&2; exit 1; }

hsm=$(nix build --no-link --print-out-paths --inputs-from . nixpkgs#softhsm)
mkdir -p "$tmp/tokens"
printf 'directories.tokendir = %s\nobjectstore.backend = file\n' "$tmp/tokens" > "$tmp/softhsm2.conf"
export SOFTHSM2_CONF=$tmp/softhsm2.conf
pin=$(od -An -N4 -tu4 /dev/urandom | tr -d ' ')
pin="pin$pin"
printf '%s\n' "$pin" > "$tmp/pin"
"$hsm/bin/softhsm2-util" --init-token --free --label cranix --pin "$pin" --so-pin "so$pin" > /dev/null
uri='pkcs11:token=cranix;object=cache-key?x-key-name=signer-hsm-1'

cat > "$tmp/chain.nix" <<'NIX'
{ tag ? "a" }:
let
  sh = name: script: derivation { inherit name; system = builtins.currentSystem; builder = "/bin/sh"; args = [ "-c" script ]; };
  a = sh "a-${tag}" "echo ${tag} > $out";
  b = sh "b-${tag}" "echo ${a} > $out";
in sh "c-${tag}" "echo ${b} > $out"
NIX

# The signer host: a PKCS#11 key behind a Unix socket.
cat > "$tmp/signer-hsm.conf" <<EOF
pkcs11-module = $hsm/lib/softhsm/libsofthsm2.so
pkcs11-pin-file = $tmp/pin
secret-key-files = $uri
signer-verify-from = file://$tmp/cache
signer-audit-log = $tmp/audit-hsm.jsonl
EOF
CRANIX_CONFIG="$(cat $tmp/signer-hsm.conf)" "$cranix" key generate-secret --pkcs11 "$uri" > /dev/null 2> "$tmp/generate.log"
pk_hsm=$(CRANIX_CONFIG="$(cat $tmp/signer-hsm.conf)" "$cranix" key convert-secret-to-public --pkcs11 "$uri")
CRANIX_CONFIG="$(cat $tmp/signer-hsm.conf)" "$cranix" signer serve --socket "$tmp/signer.sock" 2> "$tmp/signer-hsm.log" &
pids="$pids $!"
wait_for_socket "$tmp/signer.sock" "$tmp/signer-hsm.log"

# The build host has no key at all.
out=$("$cranix" --store "$tmp/s" --option substituters "" --signer "unix://$tmp/signer.sock" \
    build --no-link --upload-to "file://$tmp/cache" --argstr tag unix "$tmp/chain.nix" 2> "$tmp/build-unix.log")
cat "$tmp/build-unix.log" "$tmp/audit-hsm.jsonl" "$tmp/signer-hsm.log" >&2; [ "$(grep -c '"decision":"signed"' "$tmp/audit-hsm.jsonl")" = 3 ] || fail "expected 3 signatures in the audit log"

# The second signer host, over SSH, with a key file.
"$cranix" key generate-secret --key-name signer-file-1 > "$tmp/sk"
pk_file=$("$cranix" key convert-secret-to-public < "$tmp/sk")
cat > "$tmp/signer-file.conf" <<EOF
secret-key-files = $tmp/sk
signer-verify-from = file://$tmp/cache
signer-audit-log = $tmp/audit-file.jsonl
EOF
mkdir -p "$tmp/bin"
cat > "$tmp/bin/ssh" <<EOF
#!/bin/sh
# Runs the remote command here, with the signer host's settings.
for a; do cmd=\$a; done
echo "\$@" > "$tmp/ssh-args"
CRANIX_CONFIG="\$(cat $tmp/signer-file.conf)" exec /bin/sh -c "\$cmd"
EOF
chmod +x "$tmp/bin/ssh"
out_ssh=$(PATH=$tmp/bin:$PATH "$cranix" --store "$tmp/s" --option substituters "" \
    --signer "ssh://signer.example?key=signer-file-1&remote-program=$cranix" \
    build --no-link --upload-to "file://$tmp/cache" --argstr tag ssh "$tmp/chain.nix" 2> "$tmp/build-ssh.log")
grep -q 'signer.example' "$tmp/ssh-args" || fail "ssh was not used"
[ "$(grep -c '"decision":"signed"' "$tmp/audit-file.jsonl")" = 3 ] || fail "expected 3 signatures over ssh"

# Real Nix checks both signatures and substitutes the closures.
cache="file://$tmp/cache?store=$tmp/s/store"
nixx store verify --store "$cache" --trusted-public-keys "$pk_hsm" --sigs-needed 1 -r "$out"
nixx store verify --store "$cache" --trusted-public-keys "$pk_file" --sigs-needed 1 -r "$out_ssh"
if nixx store verify --store "$cache" --trusted-public-keys "$pk_file" --sigs-needed 1 -r "$out" 2> /dev/null; then
    fail "a path verified with the wrong key"
fi
nix_store="local?store=$tmp/s/store&state=$tmp/n/state&real=$tmp/n/real"
nixx copy --from "$cache" --to "$nix_store" --trusted-public-keys "$pk_hsm $pk_file" "$out" "$out_ssh"
nixx path-info --store "$nix_store" -r "$out" "$out_ssh" > /dev/null
[ "$(nixx path-info --store "$nix_store" --sigs "$out" | grep -c signer-hsm-1)" = 1 ] || fail "substituted path lacks the token signature"

# Policy: a path whose NAR the signer cannot see is not signed.
other=$("$cranix" --store "$tmp/s" --option substituters "" build --no-link --argstr tag local "$tmp/chain.nix" 2> /dev/null)
if "$cranix" --store "$tmp/s" store sign --signer "unix://$tmp/signer.sock" "$other" 2> "$tmp/refused.log"; then
    fail "the signer signed a path it could not check"
fi
grep -q 'has no NAR of the path' "$tmp/refused.log" || { cat "$tmp/refused.log"; fail "unexpected refusal"; }
grep -q '"decision":"refused"' "$tmp/audit-hsm.jsonl" || fail "the refusal is not in the audit log"

# Paths already in the cache are found by their narinfo, in one batch.
"$cranix" --store "$tmp/s" store sign --signer "unix://$tmp/signer.sock" -r "$out" 2> "$tmp/batch.log"
grep -q 'added 3 signatures' "$tmp/batch.log" || { cat "$tmp/batch.log"; fail "batch signing"; }

# Rate limit: one signature a minute, counted across --stdio processes.
cat > "$tmp/signer-slow.conf" <<EOF
secret-key-files = $tmp/sk
signer-verify-from = file://$tmp/cache
signer-audit-log = $tmp/audit-slow.jsonl
signer-rate-limit = 1
EOF
sed "s|signer-file.conf|signer-slow.conf|" "$tmp/bin/ssh" > "$tmp/bin/ssh.slow"
mv "$tmp/bin/ssh.slow" "$tmp/bin/ssh"
chmod +x "$tmp/bin/ssh"
a=$(grep -o "$tmp/s/store/[a-z0-9]*-a-ssh" "$tmp/audit-file.jsonl" | head -n 1)
b=$(grep -o "$tmp/s/store/[a-z0-9]*-b-ssh" "$tmp/audit-file.jsonl" | head -n 1)
PATH=$tmp/bin:$PATH "$cranix" --store "$tmp/s" store sign --signer "ssh://h?remote-program=$cranix" "$a" 2> /dev/null
if PATH=$tmp/bin:$PATH "$cranix" --store "$tmp/s" store sign --signer "ssh://h?remote-program=$cranix" "$b" 2> "$tmp/rate.log"; then
    fail "the rate limit did not hold"
fi
grep -q 'rate limit' "$tmp/rate.log" || { cat "$tmp/rate.log"; fail "unexpected error"; }

# Kinds other than store paths need signer-allow.
if "$cranix" --store "$tmp/s" --option substituters "" --signer "unix://$tmp/signer.sock" \
    provenance --sign --argstr tag unix "$tmp/chain.nix" > /dev/null 2> "$tmp/dsse.log"; then
    fail "the signer signed DSSE without signer-allow"
fi
grep -q "does not sign 'dsse'" "$tmp/dsse.log" || { cat "$tmp/dsse.log"; fail "unexpected DSSE error"; }

# The audit log only grows.
lines=$(wc -l < "$tmp/audit-hsm.jsonl")
"$cranix" --store "$tmp/s" store sign --signer "unix://$tmp/signer.sock" "$out" 2> /dev/null
[ "$(wc -l < "$tmp/audit-hsm.jsonl")" -gt "$lines" ] || fail "the audit log did not grow"

# Neither the PIN nor the secret of the key file leaks anywhere.
secret=$(cut -d: -f2 "$tmp/sk")
CRANIX_CONFIG="$(cat $tmp/signer-hsm.conf)" "$cranix" config show > "$tmp/config-show.log" 2>&1
for f in "$tmp"/*.log "$tmp"/*.jsonl "$tmp/ssh-args"; do
    if grep -qF -e "$pin" -e "$secret" "$f"; then fail "secret material in $f"; fi
done
if grep -rqF -e "$pin" -e "$secret" "$tmp/cache"; then fail "secret material in the cache"; fi
echo "remote signer: ok"
