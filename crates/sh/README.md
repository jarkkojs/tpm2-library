# tpm2sh

[tpm2sh(1)] manages TPM 2.0 keys, signs messages, seals data and verifies
attestations. On Linux, `serve` emulates a TPM for one QEMU guest.

## Installation

### Linux

Download an x64 or ARM64 AppImage from [GitHub Releases]. Source builds
require Rust 1.95 or later, `pkg-config` and the OpenSSL development files.

```sh
make install PREFIX="$HOME/.local"
```

`make install` writes `bin/tpm2sh` and `share/man/man1/tpm2sh.1` under
`PREFIX`. `cargo install tpm2sh` installs only the executable.

### Windows

Use the ZIP and `.sha256` file from the same release. For ARM64, replace
`x64` with `arm64` in the filename.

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

Use a volume with persistent access control lists (ACLs), such as NTFS, for
binary output. Windows TPM Base Services (TBS) must be running to query the
TPM. Windows policy may restrict individual commands.

## Query a device

```console
$ tpm2sh return-code 0x101
TPM_RC_FAILURE
$ tpm2sh -d /dev/tpmrm0 algorithm
```

`return-code` runs offline. `algorithm` lists TPM algorithms. `read` lists
handles; `read HANDLE` inspects an object or reads a nonvolatile (NV) index.

Linux defaults to `/dev/tpmrm0`. Windows uses TBS and has no `-d` option.
`serve`, `selftest`, `load --kernel`, and `load --password` are Linux-only.

## Remote attestation

| Step | Client | Server (no TPM) |
| --- | --- | --- |
| Enroll | `create --enrollment` | `challenge` |
| Bind | `activate` | Compare the secret |
| Attest | `quote` | `verify` |

Set `TPM2SH_CA` to the manufacturer's CA directory on the verifier. Install
trusted roots in `roots/`. For offline use, put intermediate certificates in
`issuers/` and certificate revocation lists in `crls/`.

```sh
tpm2sh challenge enrollment.pem --secret expected.bin -O challenge.bin
```

`challenge` retrieves missing issuers and revocation data over HTTP or HTTPS.
`--offline` permits only local files and cached data. Both modes require
current revocation evidence for the EK and each intermediate. Enroll the AK
only if the response matches the 32 bytes in `expected.bin`.

`quote` checks the signed digest against the current PCRs. `--pcr-values`
exports those readings as text. `verify --baseline` takes that format and
requires values from an independent trusted boot.

`verify --event-log` replays EFI measurements for PCRs 0 through 15. Replay
checks only digest sequences.

## Serve a TPM to QEMU

Each guest requires a private state directory and a separate socket path.

```sh
socket="${XDG_RUNTIME_DIR:?}/guest-tpm.sock"
tpm2sh --vtpm ./guest-state serve --socket "$socket"
```

Start QEMU after `serve` reports `listening on`:

```sh
socket="${XDG_RUNTIME_DIR:?}/guest-tpm.sock"
qemu-system-x86_64 -machine q35 -m 2G \
    -drive file=guest.qcow2,format=qcow2,if=virtio \
    -chardev socket,id=chrtpm,path="$socket" \
    -tpmdev emulator,id=tpm0,chardev=chrtpm \
    -device tpm-crb,tpmdev=tpm0
```

For TIS, replace `tpm-crb` with `tpm-tis`. In a Linux guest, `tpm2sh algorithm`
queries the guest's `/dev/tpmrm0`.

[tpm2-service] removes the listening socket after accepting the QEMU control
connection. QEMU passes a second socket for command frames. The server exits
on disconnect or shutdown and never opens the host TPM.

### Startup

Normally the firmware issues `TPM2_Startup`. If the guest kernel reports
`TPM2_SelfTest: TPM error 256` followed by `starting up the TPM manually`,
the firmware skipped this step. Restart the server with:

```sh
tpm2sh --vtpm ./guest-state serve -s "$socket" --startup-clear
```

This issues `Startup(CLEAR)` at locality 0 on cold boot. Omit the option if
firmware already initializes the TPM. After `Shutdown(STATE)`, the guest
still issues `Startup(STATE)` to resume.

### State files

`serve` requires `--vtpm` on the command line. It ignores `TPM2SH_VTPM`.
The server creates and locks the directory before binding the socket. An
existing directory must belong to the server user and must not be writable
by group or others.

| Location              | Contents                                      |
| --------------------- | --------------------------------------------- |
| Host `emulator.state` | Hierarchy keys and up to 7 persistent objects |
| Guest context cache   | Saved object contexts for later commands      |
| Guest TPMKey file     | Object blobs, parent, and policy commands     |

`emulator.state` contains unencrypted hierarchy keys. Restrict access to the
file and its backups. The server replaces the file atomically and rejects
corrupt state. Stop the server and back up the file before upgrading: older
versions cannot read the updated format.

Deleting the file gives the guest a new TPM identity. To reload sealed data
after a restart, keep the same state directory, TPMKey file, and non-null
parent. The owner, endorsement, and platform hierarchy keys persist. The null
hierarchy, transient objects, sessions, and PCRs do not.

Inside the guest, `--vtpm` selects a [context cache]. `ContextSave` leaves
the original object loaded. `ContextLoad` restores a copy in a free slot.
Saved contexts survive a state resume but not `Startup(CLEAR)` or a server
restart. A context cache cannot replace a TPMKey file.

### Emulator limits

| Resource         | Supported values                                    |
| ---------------- | --------------------------------------------------- |
| PCR bank         | 24 SHA-256 PCRs; 16 and 23 resettable at locality 0 |
| Storage primary  | ECC P-256 or RSA-2048 with AES-128-CFB              |
| Transient slots  | 3, shared by primaries, sealed objects, and signers |
| Session slots    | 3, shared by HMAC, policy, and trial sessions       |
| Names and hashes | SHA-1, SHA-256, SHA-384, SHA-512                    |

Storage primaries require empty sensitive data and authorization. Each
hierarchy and template pair has a separate key. PCRs and hierarchies have
empty authorization values.

The session hash is independent of the PCR bank. For salted sessions, use a
P-256 primary. Its Name algorithm determines the salt length. Enable
AES-128-CFB for the sensitive input to `Create` and the output of `Unseal`
and `GetRandom`. A second HMAC session may protect an `Unseal` response if
the policy omits `PolicyAuthValue`.

`PolicyPassword` and `PolicyAuthValue` produce the same digest. The former
requires a password in the authorization field; the latter requires an HMAC.
`PolicyOR` accepts two to eight digests and keeps the selected branch's
requirements. `PolicyRestart` clears assertions without replacing the session.
A PCR update invalidates an outstanding PCR assertion. Trial sessions can
compute a digest but cannot authorize `Unseal`.

For signed policies, `LoadExternal` accepts a public P-256 signing key under
the owner hierarchy. `VerifySignature` returns an ECDSA verification ticket
bound to the key Name and signed digest. `PolicyAuthorize` checks the ticket,
policy, and reference without clearing command restrictions. Tickets survive
flushing the signer and restarting with the same state directory.

The emulator does not support session contexts, binding, RSA salting,
dictionary attack protection (`--lock`), or migration. It is not a hardware
trust anchor. [tpm2sh(1)] lists the implemented TPM commands.

## Linux emulator selftest
```sh
cargo run -p tpm2sh --features selftest -- selftest --seed 0x1234
```

The default run checks eight 16-step cases with direct or cached handles,
then verifies rollback. It requires no QEMU, physical TPM, or kernel keyring.
Each failure prints a replay command with its seed and step count.

## Seal and unseal data

`load` recreates the owner storage primary (`40000001`) and prints the
loaded object's virtual handle. `unseal` prints `aabbcc`.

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

The Linux resource manager flushes transient objects on close. `load` and
`unseal` must share a cache. After a TPM reset, reloading requires the
[TPMKey file] and the applicable authorization.

### Input and output

`-I file` preserves binary input. On standard input, `seal`, `pcr-event`,
`import`, and `load` trim whitespace from valid UTF-8. The limits are 256 bytes
for sealed data, 1024 bytes for PCR events and 64 KiB for keys, with two extra
bytes allowed on standard input for a final CRLF.

Private files use mode `0600` on Linux, subject to the umask, or an owner-only
ACL on Windows. Binary output requires a new file. TPMKey output can replace a
regular file atomically but does not follow symbolic links.

## Authorization

Set a new object's authorization value with `--password`. For an existing
handle, put `-A` before the command:

| Entry             | Authorization method          |
| ----------------- | ----------------------------- |
| `handle:hex`      | Password                      |
| `handle:hmac:hex` | Unsalted SHA-256 HMAC session |

Supply hexadecimal values. The HMAC form requires a nonzero value. Repeat
`-A` for several handles. `TPM2SH_AUTH` accepts one entry. A command-line
entry for the same handle takes precedence. Other processes may be able to
read command arguments and environment variables.

An unbound HMAC session authenticates commands and responses without encrypting
parameters, including `unseal` and `activate` output.

## Policies

Repeated `--policy` arguments are cumulative. `or` selects alternatives.
This policy permits only `TPM2_Unseal`, and only if PCR 7 or PCR 11 matches
its value at creation:

```sh
tpm2sh seal 40000001 sha256 -I secret.bin -O sealed.pem \
    --policy 'pcr(sha256:7) or pcr(sha256:11)' \
    --policy 'cc(unseal)'
```

The cache stores the replay sequence, including a `PolicyOR` for each
alternative. A record can hold at most 24 commands and 16 KiB in total.
See [tpm2-policy-language] for the expression syntax.

### Require both a PIN and a boot state

A hexadecimal password normally provides a separate authorization path.
To require both measurements and the PIN, put `authvalue()` last. Use a TPM
with dictionary attack protection and a Linux kernel with embedded policy
support. Store the printable ASCII PIN in a protected file. The shell ignores
one final LF or CRLF.

```sh
tpm2sh seal 40000001 sha256 -I volume.key -O vault.pem \
    --policy 'pcr(sha256:7,11)' --policy 'authvalue()' \
    --password file:/run/vault.pin --lock
tpm2sh load 40000001 --kernel vault -I vault.pem --password file:/run/vault.pin
```

### Approve another boot state offline

Protect `signer.pem`: its private key authorizes new boot states. SHA-256
identifies the signer; SHA-384 hashes the policy. On Windows, quote the
entire argument: `'sha256:C:\keys\signer.pem:pcr(sha256:7)'`.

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

`random` repeats short TPM reads until the requested byte count is met.
Standard output is hexadecimal; `-O` writes raw bytes.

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

Both commands modify TPM state. PCR 16 requires a 32-byte SHA-256 digest.
NV index `01000001` must be an extend index with index writes enabled and
`auth` set to its authorization value.

```sh
tpm2sh extend sha256:16 -I digest.bin
tpm2sh -A "01000001:hmac:$auth" extend 01000001 --data aabbcc
```

`extend` reads standard input verbatim by default. For NV data, the TPM uses
the index's Name algorithm. For PCR authorization, give `-A` the eight-digit
hexadecimal handle (`00000010` for PCR 16). To have the TPM hash an event for
each active bank, use `pcr-event`.

## Use one Linux trusted key in two boot images

To unlock the same volume in normal and recovery boots, seal its key under
two PCR alternatives. Use a TPM with SHA-384 support and a kernel that reads
`PolicyOR` branches from `TPMKey.authPolicy`. Regenerate older files that use
inline `PolicyRestart` branches. Keep a separate recovery method until both
boot paths have been tested.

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

## Exit status

| Status | Meaning                                  |
| ------ | ---------------------------------------- |
| 0      | Success                                  |
| 1      | Command failed                           |
| 2      | Missing command or invalid command line  |
| 130    | Interrupted by SIGINT                    |

## See also

[tpm2sh(1)], [tpm2-service], [tpm2-policy-language], [context cache]

## License

[GPL-2.0-or-later](LICENSE)

[GitHub Releases]: https://github.com/puavo-org/tpm2-library/releases
[TPMKey file]: ../tpmkey/README.md
[context cache]: ../vtpm/README.md
[tpm2-policy-language]: ../policy-language/README.md
[tpm2-service]: ../service/README.md
[tpm2sh(1)]: ../../man/man1/tpm2sh.1
