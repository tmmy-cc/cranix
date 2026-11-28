# Signing

cranix signs store paths, realisations, provenance envelopes and OCI
manifests with Ed25519 keys, as Nix does for narinfos. A key can be a file,
a key on a PKCS#11 token whose secret never leaves the token, or a key on
another host behind `cranix signer serve`. Every place that signs takes
all three:

| Signs | What | Keys |
|---|---|---|
| `store sign` | signatures of local paths | `--key`, `--signer` |
| `copy --to` | narinfos and realisations | `secret-key-files`, the cache's `secret-key`, `signer` |
| `build --upload-to` | narinfos and realisations | same |
| `cache serve --sign` | narinfos as they are served | same |
| `provenance --sign` / `--to` | DSSE envelopes | `secret-key-files`, `signer` |
| registry caches with `sign-manifests=true` | cosign signatures of OCI manifests | `secret-key-files`, the cache's `secret-key`, `signer` |
| the store | realisations of content-addressed builds | `secret-key-files`, `signer` |

## Key references

`secret-key-files`, a cache's `secret-key` parameter and `store sign --key`
take a key file (`name:base64`, as `nix key generate-secret` writes it) or an
[RFC 7512](https://www.rfc-editor.org/rfc/rfc7512) PKCS#11 URI:

```
pkcs11:token=cranix;object=cache-key?x-key-name=cache.example.org-1
```

| Attribute | Meaning |
|---|---|
| `token`, `serial`, `manufacturer`, `model` | pick the token |
| `object`, `id` | pick the key pair by `CKA_LABEL` and `CKA_ID`; one of them is required |
| `type` | only `private` |
| `module-path` (query) | the PKCS#11 module, instead of `pkcs11-module` |
| `pin-source` (query) | a file holding the PIN, instead of `pkcs11-pin-file` |
| `x-key-name` (query) | the Nix key name, the part of a signature before the colon; the object label by default |

`pin-value` is refused, so a PIN never sits in a configuration file, a
command line or a shell history.

Nix reads `secret-key-files` as file names and knows none of the settings
below, so PKCS#11 URIs and the `pkcs11-*`, `signer` and `signer-*`
settings belong in `~/.config/cranix/cranix.conf` or `CRANIX_CONFIG`,
which Nix does not read, or on the command line. In `nix.conf` or
`NIX_CONFIG` a URI makes Nix fail whenever it signs, and the other settings
make it warn about unknown settings; cranix warns when it finds a URI in
`secret-key-files` there. Signatures, public keys and narinfos are Nix's
own formats, so caches signed either way are read by both.

| Setting | Meaning |
|---|---|
| `pkcs11-module` | the PKCS#11 library, for example `${pkgs.softhsm}/lib/softhsm/libsofthsm2.so` or OpenSC's `opensc-pkcs11.so` |
| `pkcs11-pin-file` | the file holding the user PIN; without it cranix asks on the terminal |

The module is loaded when a key is first used, so commands that never sign
neither load it nor ask for a PIN. The PIN is read from the file or the
terminal with echo off, handed to `C_Login`, and never printed: errors name
the token and the PKCS#11 return code only.

Nix signatures are Ed25519, so the token must implement `CKM_EDDSA` and
Edwards keys from PKCS#11 3.0 (Nitrokey 3, YubiKey 5.7 and later through
its PIV module, SoftHSM 2.6 and later). A token without `CKM_EDDSA`, or a
key on another curve, is refused with an error naming the token. When it
opens a key, cranix signs a probe and checks it against the public key on
the token, so a mismatched pair fails at once.

```sh
# A key generated on the token; the private half is sensitive and not extractable.
cranix --pkcs11-module /path/to/module.so key generate-secret --pkcs11 'pkcs11:token=cranix;object=cache-key?x-key-name=cache-1'
# Its public half, for trusted-public-keys.
cranix --pkcs11-module /path/to/module.so key convert-secret-to-public --pkcs11 'pkcs11:token=cranix;object=cache-key?x-key-name=cache-1'
```

`key generate-secret --pkcs11` prints the URI, which goes into
`secret-key-files` as is. `key convert-secret-to-public` also reads a URI
from standard input.

## Remote signer

`cranix signer serve` runs on the host that holds the key and signs for
build machines, which then hold no key at all. Clients name it with the
`signer` setting:

| URL | Connection |
|---|---|
| `ssh://[user@]host[:port]?key=NAME` | runs `cranix signer serve --stdio` on the host, like a remote builder; `ssh-key=` names an identity file, `remote-program=` another program |
| `unix:///run/cranix-signer.sock?key=NAME` | connects to `signer serve --socket` |

`key=` picks one of the signer's keys by its Nix name and may be left out
when the signer holds one. The signatures it returns are checked against
its public key before they are used.

Requests carry fingerprints (`1;<path>;<narHash>;<narSize>;<refs>`), never
NARs, in the worker protocol's framing, up to 4096 per request; `store sign`
sends all its paths in one request. Beside each fingerprint a client sends
where the NAR lies in the cache being written and, when the cache has one,
the path's provenance envelope.

The signer signs a path only when one of these holds:

* it found the path's NAR in one of `signer-verify-from`, at the URL the
  client gave or through the cache's narinfo, and the NAR has the hash and
  size of the fingerprint and contains every reference the fingerprint
  claims;
* the provenance envelope is signed by one of `signer-trusted-builders`
  and its subject is the path with the fingerprint's NAR hash.

A batch with one refused path is refused as a whole. Realisations, DSSE
envelopes and image signatures are not store paths and are signed only
when `signer-allow` lists their kind (`realisation`, `dsse`, `cosign`).

| Setting | Default | Meaning |
|---|---|---|
| `signer-verify-from` | | caches whose NARs the signer hashes itself |
| `signer-trusted-builders` | | public keys whose provenance the signer accepts |
| `signer-allow` | | other kinds the signer signs |
| `signer-rate-limit` | 600 | signatures per minute, 0 for no limit |
| `signer-audit-log` | `~/.local/share/cranix/var/cranix/signer-audit.jsonl` | the audit log |

The rate limit counts the signatures of the last minute in the audit log,
so it holds across the processes that SSH starts. The audit log gets one
JSON line per decision, signed or refused, with the time, the peer (the
SSH client address or the socket peer's uid), the key, the path and
fingerprint or the SHA-256 of the message, and the reason. It is opened
for appending only and synced before a signature goes out; on Linux,
`chattr +a` makes the file append-only for root as well.

Over SSH, a forced command in `authorized_keys` keeps a build machine to
signing:

```
command="cranix signer serve --stdio",no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding ssh-ed25519 AAAA... builder
```

The signer reads its keys from `secret-key-files` or `--key`, so it can
hold a PKCS#11 key and ask for the PIN once at start.

```
# signer host, cranix.conf
secret-key-files = pkcs11:token=cranix;object=cache-key?x-key-name=cache-1
pkcs11-module = /run/current-system/sw/lib/opensc-pkcs11.so
pkcs11-pin-file = /run/keys/cranix-pin
signer-verify-from = s3://cache-bucket?region=eu-central-1
signer-audit-log = /var/log/cranix/signer-audit.jsonl

# build machine
cranix --signer 'ssh://signer.example?key=cache-1' build --upload-to s3://cache-bucket?region=eu-central-1 .#app
```

## Image signatures

A `github://` cache with `sign-manifests=true` pushes, for each manifest
it writes, a [cosign](https://github.com/sigstore/cosign) signature: an OCI
manifest tagged `sha256-<hex>.sig` whose layer is the simple-signing
payload naming the manifest digest, with the signature in the
`dev.cosignproject.cosign/signature` annotation, one layer per key. The
signature is Ed25519 over the payload, which `cosign verify --key` checks
with the public key in PEM form:

```sh
cranix key convert-public-to-pem < cache-key.pub > cache-key.pem
cosign verify --key cache-key.pem --insecure-ignore-tlog ghcr.io/owner/repo/nix-ab:v1.ab…narinfo
```

The signatures go to the registry only, not to a transparency log, hence
`--insecure-ignore-tlog`.
