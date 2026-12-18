# tpm2sh

`tpm2sh` creates keys, seals data, and reads measurements from a TPM 2.0 on
Linux and Windows. Each invocation runs one command. See [tpm2sh(1)] for the
command syntax, policy language, and Linux trusted key requirements.

## Installation

### Windows

Download `tpm2sh-win32-x64.zip` or `tpm2sh-win32-arm64.zip` and its `.sha256`
file from the same release. For example, in PowerShell on x64:

```powershell
$zip = 'tpm2sh-win32-x64.zip'
$expected = (Get-Content "$zip.sha256").Split(' ')[0]
if ((Get-FileHash $zip).Hash -ne $expected) { throw 'Checksum mismatch' }
Expand-Archive $zip -DestinationPath .
Set-Location tpm2sh
.\tpm2sh.exe return-code 0x101
.\tpm2sh.exe algorithm
.\tpm2sh.exe random 32 -O seed.bin
```

`return-code` runs offline and prints `TPM_RC_FAILURE`. The other commands
use Windows TPM Base Services (TBS). They require a TPM 2.0 and an available
TBS service. Windows policy may block individual TPM commands. There is no
`-d` option. `load --kernel`, `load --password`, `serve`, and `selftest` are
Linux-only.

Use a private directory on a volume with persistent access control lists
(ACLs), such as NTFS. On Windows, `random -O` and `unseal -O` create a new
file with an owner-only ACL. Neither command replaces an existing file.

### Linux

```sh
cargo install tpm2sh
```

To install the executable and manual page from source, run `make install`
at the repository root. The default device is `/dev/tpmrm0`. Use `-d` before
the command to select another device:

```sh
tpm2sh -d /dev/tpmrm0 algorithm
```

`algorithm` lists supported algorithms. `read` lists handles. Use `read handle`
to inspect an object or read the contents of an NV index.

## Serve a TPM to QEMU

On Linux, choose a separate state directory for each guest:

```sh
tpm2sh --vtpm ./guest-state serve --socket "$XDG_RUNTIME_DIR/tpm2sh.sock"
```

`serve` requires an explicit `--vtpm` and ignores `TPM2SH_VTPM`. It creates
and locks the directory before opening the socket. An existing directory must
belong to you and must not be writable by other users. The server updates
`emulator.state` atomically and refuses to start if the file is corrupt.
Protect this file and its backups: it contains unencrypted hierarchy keys.
Deleting the file gives the guest a new TPM identity on the next start.

In another terminal, add these options to the QEMU command line:

```sh
-chardev socket,id=chrtpm,path="$XDG_RUNTIME_DIR/tpm2sh.sock" \
-tpmdev emulator,id=tpm0,chardev=chrtpm \
-device tpm-crb,tpmdev=tpm0
```

The emulator serves one guest and exits when QEMU disconnects. It implements
Startup, Shutdown, SelfTest, GetCapability, GetRandom, PCR_Read, PCR_Extend,
PCR_Event, PCR_Reset, CreatePrimary, ReadPublic, EvictControl, FlushContext,
Create, Load, Unseal, StartAuthSession, PolicyPCR, PolicyGetDigest,
ContextSave, and ContextLoad.
The SHA-256 bank has 24 PCRs. At locality 0, PCRs 16 and 23 can be reset.

CreatePrimary accepts the `ecc-nist-p256:sha256` storage template with empty
sensitive data and authorization. Reusing the state directory preserves the
owner, endorsement and platform keys and up to seven persistent objects.
The null hierarchy, three transient slots, sessions and PCRs start fresh
with each server process.

`seal` and `load` support SHA-256 sealed data under a storage primary.
The parent encrypts and authenticates the private blob. To reload a TPMKey
file after a restart, use the same state directory and a non-null parent.
Use `-A <handle>:<hex>` for password-protected `unseal`. PCR writes,
CreatePrimary, EvictControl, Create, and Load require empty passwords.

The emulator supports three unsalted, unbound SHA-256 policy or trial
sessions. For a secret sealed with `--policy 'pcr(sha256:16)'`, use PolicyPCR
with the original PCR selection before Unseal. A PCR update invalidates an
outstanding assertion. Trial sessions compute digests but cannot authorize
Unseal. Successful authorization resets a continued session and flushes a
one-shot session. FlushContext and TPM restart also release sessions.

Inside the guest, `--vtpm` selects the shell's separate context cache.
ContextSave leaves the original handle loaded. ContextLoad restores a copy
in a free transient slot. The emulator encrypts and authenticates each
context. Contexts survive a state resume, but not Startup(CLEAR) or a new
server process. Unlike a TPMKey file, a cached context is not a backup.

Session contexts, HMAC sessions, and dictionary attack protection (`--lock`)
are not supported.

The emulator does not access the host TPM or support migration. It is not a
hardware trust anchor.

## Test the shell with the emulator

On Linux, build with the `selftest` feature to run seeded shell commands
against a fresh instance of the same emulator. No socket, QEMU process,
physical TPM, or kernel keyring is needed.

```sh
cargo run -p tpm2sh --features selftest -- selftest --seed 0x1234
```

Each case uses direct handles or a temporary cache. The test checks the
loaded objects, sealed data, and PCR policies, then verifies rollback.
If a case fails, the output includes the command to replay it.

## Seal and unseal data

This example seals three bytes under the owner hierarchy (`40000001`).
`load` recreates the storage primary and prints a handle. `unseal` uses that
handle and prints `aabbcc`.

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

The Linux resource manager flushes transient objects when the device closes.
`TPM2SH_VTPM` names the directory where `tpm2sh` saves their contexts between
commands. The example removes the cache and key file on exit. To retain the
object across resets, keep the TPMKey file and its authorization value.

Use `-I file` to seal up to 256 bytes verbatim. `unseal -O file` and
`random -O file` create a new file with mode `0600` on Unix or an owner-only
ACL on Windows. Neither command overwrites an existing file.

`pcr-event` accepts up to 1024 bytes. Private keys, signing keys and TPMKey
files are limited to 64 KiB each. For these inputs and `seal`, the shell trims
whitespace from valid UTF-8 on standard input. It accepts up to two extra
bytes before trimming to allow a final CRLF.

## Authorization

`--password` sets the new object's authorization value. The global `-A` option
supplies the value for an existing handle:

| Entry             | Authorization method          |
| ----------------- | ----------------------------- |
| `handle:hex`      | Password                      |
| `handle:hmac:hex` | Unsalted SHA-256 HMAC session |

Both forms take the authorization value in hexadecimal. The HMAC form requires
a nonzero value. Repeat `-A` for each handle, for example
`-A owner:abcd -A 80000000:hmac:1234`. `TPM2SH_AUTH` accepts one entry.
Command-line entries take precedence for the same handle. Other processes may
have access to command arguments and environment variables.

An unbound HMAC session authenticates both directions. Command and response
parameters travel in cleartext, including data returned by `unseal`.

## Policies

Repeat `--policy` to require several assertions in order. Each argument forms
one group. The following policy permits `TPM2_Unseal` when either PCR 7 or
PCR 11 still has its value at creation:

```sh
tpm2sh seal 40000001 sha256 -I secret.bin -O sealed.pem \
    --policy 'pcr(sha256:7) or pcr(sha256:11)' \
    --policy 'cc(unseal)'
```

A hexadecimal password normally provides a separate way to open the object.
To require both a PIN and a measured boot state, put `authvalue()` last.
This example uses a protected file containing a printable ASCII PIN and a
Linux kernel with embedded policy support. A final LF or CRLF in the PIN
file is ignored:

```sh
tpm2sh seal 40000001 sha256 -I volume.key -O vault.pem \
    --policy 'pcr(sha256:7,11)' --policy 'authvalue()' \
    --password file:/run/vault.pin --lock
tpm2sh load 40000001 --kernel vault -I vault.pem --password file:/run/vault.pin
```

### Approve another boot state offline

A signing key lets you authorize a new measurement after sealing. Protect the
private key as an authorization credential. In this example `signer.pem` holds
an RSA or EC private key. SHA-256 identifies the signer; SHA-384 computes the
object's policy digest.
On Windows, quote the entire policy argument, for example
`'sha256:C:\keys\signer.pem:pcr(sha256:7)'`.

```sh
tpm2sh seal 40000001 sha384 -I secret.bin -O signed.pem \
    --policy 'sha256:signer.pem:pcr(sha256:7)' --policy 'cc(unseal)'
```

Set `digest` to the hexadecimal SHA-384 hash of the approved binary PCR 7
value from the SHA-256 bank. On the signing host, append the new branch:

```sh
tpm2sh seal 40000001 sha384 --approve signed.pem -O approved.pem \
    --policy "sha256:signer.pem:pcr(sha256:7:$digest)"
```

`--approve` works offline and assumes 24 PCRs per bank. Both branches retain
the common `cc(unseal)` restriction. The original file remains usable under
its original policy.

## Read random bytes

`random` repeats short reads until the TPM supplies the requested count. It
prints two hexadecimal digits per byte. `-O` creates a new binary file. On
Linux the mode is 0600, subject to the umask.

```sh
tpm2sh random 32
tpm2sh random 32 -O seed.bin
```

By default, the bytes travel in cleartext. To authenticate and encrypt the
response, bind the session to a hierarchy. Set `auth` to its existing nonzero
authorization value in hex. Use a strong random value because an unsalted
session permits offline guessing of weak passwords.

```sh
TPM2SH_AUTH="owner:hmac:$auth" tpm2sh random 32 --bind owner
```

## Extend a PCR or an NV index

These commands change TPM state. Use a test device. The first command takes a
32-byte digest for PCR 16 in the SHA-256 bank. The second assumes an existing
NV extend index with index writes enabled and its authorization in `auth`.

```sh
tpm2sh extend sha256:16 -I digest.bin
tpm2sh -A "01000001:hmac:$auth" extend 01000001 --data aabbcc
```

`extend` reads standard input verbatim by default. For NV data, the TPM uses
the index's Name algorithm. For PCR authorization, give `-A` the eight-digit
hexadecimal handle (`00000010` for PCR 16). To have the TPM hash an event for
each active bank, use `pcr-event`.

## Use one Linux trusted key in two boot images

The normal and recovery images can share a sealed volume key. This procedure
requires a TPM with SHA-384 support and a kernel that reads `PolicyOR` branches
from `TPMKey.authPolicy`. Regenerate files with inline `PolicyRestart` branches.
Keep a separate recovery method until you have tested both images.

Boot the trusted recovery image. At the point where it would unlock the disk,
decode the hexadecimal values of PCRs 7 and 11 and hash their concatenation:

```bash
set -eo pipefail
bank=/sys/class/tpm/tpm0/pcr-sha256
cat "$bank/7" "$bank/11" | xxd -r -p | sha384sum > recovery.sum
```

Transfer `recovery.sum` on trusted media. In the normal image, at the same
point in boot, seal the binary volume key. The first branch uses the current
PCR values. The second uses the saved digest.

```sh
set -e
recovery=$(cut -d ' ' -f1 recovery.sum)
policy="pcr(sha256:7,11) or pcr(sha256:7,11:$recovery)"
tpm2sh seal 40000001 sha384 -I volume.key --policy "$policy" -O dual.pem
```

Install `dual.pem` in both images while preserving the measured boot state.
Keep `volume.key` out of both images. At disk unlock, run:

```sh
id=$(tpm2sh load 40000001 --kernel volume -I dual.pem)
```

The kernel tries the recovery branch if the normal PCR assertion fails. On
success, `id` holds the serial number of the trusted key named `volume` in the
user keyring. Both images can use the same dm-crypt table.

## License

`GPL-2.0-or-later`. See [LICENSE](LICENSE).

[tpm2sh(1)]: ../../man/man1/tpm2sh.1
