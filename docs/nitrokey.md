# Manual check with a Nitrokey 3

The test suite signs with SoftHSM2. This check repeats the important parts
with a real Nitrokey 3 (firmware 1.7 or later, which has PKCS#11 3.0 EdDSA
through its PIV application and OpenSC). It needs a Nitrokey 3 used for
nothing else, since it creates a key in a PIV slot.

## Setup

```sh
nix shell nixpkgs#opensc nixpkgs#pynitrokey
export MODULE=$(dirname "$(readlink -f "$(command -v pkcs11-tool)")")/../lib/opensc-pkcs11.so
nitropy nk3 list                                 # the key is found
pkcs11-tool --module "$MODULE" -M | grep -i eddsa  # EDDSA and EC-EDWARDS-KEY-PAIR-GEN are listed
```

Put the PIV user PIN in a file only you can read:

```sh
umask 077
printf '%s\n' 'YOUR-PIN' > ~/nk3.pin
export CRANIX_CONFIG="pkcs11-module = $MODULE
pkcs11-pin-file = $HOME/nk3.pin"
```

Take the token label from `pkcs11-tool --module "$MODULE" -L` (OpenSC
names it after the PIV card, for example `Nitrokey 3 (PIV)`), and percent
encode spaces in the URI.

## Checks

1. Generate a key on the token and read its public half:

   ```sh
   uri='pkcs11:token=Nitrokey%203%20%28PIV%29;object=SIGN%20key?x-key-name=nk3-test-1'
   cranix key generate-secret --pkcs11 "$uri"
   pk=$(cranix key convert-secret-to-public --pkcs11 "$uri")
   echo "$pk"
   ```

   PIV keys live in fixed slots; if generation is refused, generate the key
   with `pkcs11-tool --keypairgen --key-type EC:edwards25519 --label "SIGN key" --id 02`
   (slot 9c) and use that label. `convert-secret-to-public` must print
   `nk3-test-1:` and 44 base64 characters.

2. Sign a path into a cache and let real Nix check it:

   ```sh
   p=$(cranix eval --raw --expr 'builtins.toFile "nk3" "hello"')
   cranix --secret-key-files "$uri" copy --to file:///tmp/nk3-cache "$p"
   nix store verify --store file:///tmp/nk3-cache --trusted-public-keys "$pk" --sigs-needed 1 "$p"
   ```

   The Nitrokey blinks for each signature when touch confirmation is set.

3. Sign remotely through the token:

   ```sh
   CRANIX_CONFIG="$CRANIX_CONFIG
   secret-key-files = $uri
   signer-verify-from = file:///tmp/nk3-cache" cranix signer serve --socket /tmp/nk3.sock &
   cranix store sign --signer unix:///tmp/nk3.sock "$p"
   tail -n 1 ~/.local/share/cranix/var/cranix/signer-audit.jsonl
   ```

   The last audit line has `"decision":"signed"` and the key `nk3-test-1`.

4. Check that the PIN appears nowhere:

   ```sh
   grep -rF "$(cat ~/nk3.pin)" /tmp/nk3-cache ~/.local/share/cranix/var/cranix/ || echo clean
   ```

5. Unplug the key and sign again: `copy --to` fails with an error naming
   the token, without a PIN in it. A wrong PIN in `~/nk3.pin` fails with
   `logging in to …: … CKR_PIN_INCORRECT`; three wrong PINs lock the PIV
   application, so try it once.

6. Remove the test key with `pkcs11-tool --delete-object --type privkey --label "SIGN key"`
   (and `--type pubkey`), and `~/nk3.pin`.
