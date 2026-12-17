# tpm2sh

`tpm2sh` sends TPM 2.0 commands to a Linux device. It reads and writes TPMKey
files and can load sealed data into the kernel as a trusted key. The default
device is `/dev/tpmrm0`. Use `-d` before the command to select another device.

## Install

```sh
cargo install tpm2sh
```

To install the manual page as well, run `make install` at the root of the
repository. See [tpm2sh(1)](../../man/man1/tpm2sh.1) for the command forms
and options.

## Seal and unseal data

This example generates a 32-byte authorization value and seals three bytes
under the owner hierarchy. `load` recreates the storage primary and prints a
handle. `unseal` uses that handle and prints `aabbcc`.

```sh
(
    set -eu
    dir=$(mktemp -d)
    trap 'rm -rf -- "$dir"' EXIT
    export TPM2SH_VTPM="$dir/cache"
    auth=$(openssl rand -hex 32)
    tpm2sh seal 40000001 sha256 --data aabbcc --password "$auth" -O "$dir/key"
    handle=$(tpm2sh load 40000001 -I "$dir/key")
    tpm2sh -A "$handle:hmac:$auth" unseal "$handle"
)
```

The Linux resource manager flushes transient objects when the device is
closed. `TPM2SH_VTPM` names a directory where `tpm2sh` saves their contexts
between commands. The example removes both the cache and the TPMKey file on
exit. To keep the sealed data, save the key file outside that directory.

## Authorization

`--password` sets the new object's authorization value. `-A` authorizes an
existing handle. Use `handle:hex` for a password or `handle:hmac:hex` for an
HMAC session. Both take the same hex-encoded value, not a precomputed HMAC.
`TPM2SH_AUTH` accepts the same entries without putting them in the command's
argument list. An explicit `-A` takes precedence for that handle.

An unbound HMAC session authenticates the command and response but does not
protect the confidentiality of parameters, including the new authorization
value during `seal` or the data returned by `unseal`.
Use `unseal -O file` to write the original bytes instead of hexadecimal text.

## Read random bytes

`random` prints two hexadecimal digits per byte. Use `-O` to write the bytes
to a new file readable only by its owner. The command repeats short TPM reads
until it has the requested number of bytes.

```sh
tpm2sh random 32
tpm2sh random 32 -O seed.bin
```

By default, the bytes travel in cleartext between the TPM and the host.
Use `--bind` to authenticate and encrypt the response. For example, if `auth`
holds the owner hierarchy's existing nonzero authorization value in hex:

```sh
TPM2SH_AUTH="owner:hmac:$auth" tpm2sh random 32 --bind owner
```

Binding does not change the hierarchy's authorization value. Use a strong,
random value: an unsalted session does not protect a weak password against
offline guessing.

## Extend a PCR or an NV index

`extend` takes a precomputed digest for a single PCR bank. `pcr-event` takes
an event and lets the TPM hash it for each active bank. For an NV extend
index, `extend` takes the data itself. The TPM uses the index's Name algorithm.

These examples change TPM state. Use a test TPM. The second command assumes
that `01000001` is an existing extend index with index writes enabled and
that `auth` holds its hexadecimal authorization value.

```sh
tpm2sh extend sha256:16 -I digest.bin
tpm2sh -A "01000001:hmac:$auth" extend 01000001 --data aabbcc
```

Without `-I` or `--data`, `extend` reads standard input byte for byte.
For PCR authorization, use the eight-digit hexadecimal handle with `-A`;
PCR 16 is `00000010`.

## Load a trusted key from either of two boot images

The normal and recovery images can use one sealed volume key even if their
PCR values differ. This example requires a TPM that supports SHA-384 and a
kernel that reads `PolicyOR` branches from `TPMKey.authPolicy`. Regenerate
files that use inline `PolicyRestart` branches. Keep a separate recovery
method until you have tested both images.

Boot the trusted recovery image. At the point where it would unlock the disk,
record PCRs 7 and 11 from the SHA-256 bank. Hash their concatenated binary
values, not the text printed by sysfs:

```bash
set -eo pipefail
bank=/sys/class/tpm/tpm0/pcr-sha256
cat "$bank/7" "$bank/11" | xxd -r -p | sha384sum > recovery.sum
```

Transfer `recovery.sum` on trusted media. In the normal image, at the same
point in boot, seal the binary volume key in `volume.key`. The first branch
uses the current PCR values. The second uses the saved digest. Both digests
use the object's Name algorithm, SHA-384, independently of the PCR bank.

```sh
set -e
recovery=$(cut -d ' ' -f1 recovery.sum)
policy="pcr(sha256:7,11) or pcr(sha256:7,11:$recovery)"
tpm2sh seal 40000001 sha384 -I volume.key --policy "$policy" -O dual.pem
```

Install `dual.pem` in both images without changing the measurements used by
this policy. Do not include `volume.key`. At disk unlock, run the same command
in each image:

```sh
id=$(tpm2sh load 40000001 --kernel volume -I dual.pem)
```

The kernel tries the recovery branch if the normal PCR assertion fails.
On success, `id` is the serial number of the trusted key named `volume` in
the user's keyring. Both images can use the same dm-crypt table. If neither
branch matches, the kernel cannot unseal the key.

## License

`GPL-2.0-or-later`. See [LICENSE](LICENSE).
