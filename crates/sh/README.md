# tpm2sh

`tpm2sh` sends TPM 2.0 commands to a Linux device. It reads and writes TPMKey
files and can load sealed data into the kernel as a trusted key. The default
device is `/dev/tpmrm0`. Use `-d` before the command to select another device.

## Install

```sh
cargo install tpm2sh
```

To install the manual page as well, run `make install` at the root of the
repository. See [tpm2sh(1)](tpm2sh.1) for the command forms and options.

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

## License

`GPL-2.0-or-later`. See [LICENSE](LICENSE).
