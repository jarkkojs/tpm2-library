# tpm2sh

Use `tpm2sh` to create keys, seal data, and read measurements from a TPM 2.0.
On Linux, `tpm2sh serve` also provides a software TPM for one QEMU guest.
See [tpm2sh(1)] for command syntax, policy expressions, and exit status.

## Installation

### Linux

Download the AppImage for your architecture from [GitHub Releases] or install
from source. A source build needs Rust 1.95 or later, `pkg-config`, and the
OpenSSL development files. From the repository root, run:

```sh
make install PREFIX="$HOME/.local"
```

This installs `bin/tpm2sh` and `share/man/man1/tpm2sh.1` under `PREFIX`.
For the executable alone, run `cargo install tpm2sh`.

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

Use a volume with persistent access control lists (ACLs), such as NTFS, for
binary output. Windows TPM Base Services (TBS) must be running to query the
TPM. Windows policy may restrict individual commands.

## Query a device

```console
$ tpm2sh return-code 0x101
TPM_RC_FAILURE
$ tpm2sh -d /dev/tpmrm0 algorithm
```

`return-code` decodes a number without opening a device. `algorithm` lists
algorithms supported by the TPM. `read` lists handles. Give `read` a handle
to inspect an object or read a nonvolatile (NV) index.

On Linux, `-d` selects a device before the command. The default is
`/dev/tpmrm0`. Windows uses TBS and has no `-d` option. `serve`, `selftest`,
`load --kernel`, and `load --password` are Linux-only.

## Serve a TPM to QEMU

On the Linux host, choose a private state directory for each guest. Use a
separate socket path for each running server. In one terminal, run:

```sh
socket="${XDG_RUNTIME_DIR:?}/guest-tpm.sock"
tpm2sh --vtpm ./guest-state serve --socket "$socket"
```

Wait for `listening on` before starting QEMU. In another terminal, boot an
existing x86-64 guest from `guest.qcow2`:

```sh
socket="${XDG_RUNTIME_DIR:?}/guest-tpm.sock"
qemu-system-x86_64 -machine q35 -m 2G \
    -drive file=guest.qcow2,format=qcow2,if=virtio \
    -chardev socket,id=chrtpm,path="$socket" \
    -tpmdev emulator,id=tpm0,chardev=chrtpm \
    -device tpm-crb,tpmdev=tpm0
```

To use the TIS interface, replace `tpm-crb` with `tpm-tis`. In a Linux guest
with the corresponding TPM driver, run `tpm2sh algorithm` to check the
connection. The guest uses its own `/dev/tpmrm0`, not the host socket.

[tpm2-service] accepts the QEMU control connection and removes the listening
socket. QEMU passes a second socket for command frames. The server runs in
the foreground until QEMU disconnects or requests shutdown. Start it again
before the next VM launch. It never opens the host TPM.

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
existing directory must belong to you and must not be writable by others.

| Location              | Contents                                      |
| --------------------- | --------------------------------------------- |
| Host `emulator.state` | Hierarchy keys and up to 7 persistent objects |
| Guest context cache   | Saved object contexts for later commands      |
| Guest TPMKey file     | Object blobs, parent, and policy commands     |

Protect `emulator.state` and its backups. The file contains unencrypted
hierarchy keys. Stop the server before backing it up. The server replaces
the file atomically and rejects corrupt state. Back up older files before
upgrading: older versions cannot read the format written on the next update.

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

Storage primaries take empty sensitive data and authorization. Each hierarchy
and template has its own key. The parent protects the private blob. PCRs and
hierarchies have empty authorization values.

The session hash is independent of the PCR bank. A guest can salt a session
with a P-256 primary. Its Name algorithm determines the salt length. Linux
can use AES-128-CFB to protect the sensitive input to `Create` and the output
of `Unseal` and `GetRandom`. A second HMAC session can protect an `Unseal`
response when the policy does not use `PolicyAuthValue`.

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

## Test the shell without a device

On Linux, run the shell against a fresh instance of the same emulator:

```sh
cargo run -p tpm2sh --features selftest -- selftest --seed 0x1234
```

The default run checks eight cases of 16 steps each, then verifies rollback.
Cases use direct handles or a temporary cache. No QEMU process, socket,
physical TPM, or kernel keyring is needed. To repeat a failure, run the
command printed for that case, including its seed and step count.

## Seal and unseal data

On Linux, seal three bytes under the owner hierarchy (`40000001`). `load`
recreates the storage primary, loads the object, and prints its virtual
handle. The last command prints `aabbcc`.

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
`TPM2SH_VTPM` points `load` and `unseal` at the same cache. The subshell
removes the cache and key file on exit. To keep the object across resets,
retain the [TPMKey file] and its authorization value.

### Input and output

Use `-I file` to preserve binary input. `seal` accepts up to 256 bytes,
`pcr-event` up to 1024 bytes, and private keys, signing keys, and TPMKey
files up to 64 KiB each. For these inputs, the shell trims whitespace from
valid UTF-8 on standard input. It allows two extra bytes before trimming to
accommodate a final CRLF.

`unseal -O file` and `random -O file` create a new file with mode `0600` on
Linux, subject to the umask, or an owner-only ACL on Windows. Neither command
overwrites an existing file.

TPMKey output uses the same private permissions. It can replace an existing
regular file atomically, but does not follow symbolic links.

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

An unbound HMAC session authenticates both directions but does not encrypt
parameters. This includes data returned by `unseal`.

## Policies

Each `--policy` argument adds a requirement. Within a group, `or` selects
alternatives. This example permits only `TPM2_Unseal`, and only if PCR 7 or
PCR 11 still has the value it held when the object was created:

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

Seal once with a signing key so you can approve another boot state later.
Protect `signer.pem` as an authorization credential. In this example SHA-256
identifies the RSA or EC signer and SHA-384 computes the policy digest.
On Windows, quote the entire argument, for example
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

The first command prints 64 hexadecimal digits. The second writes 32 bytes
to a new binary file. Both repeat short reads until the TPM supplies the
requested byte count.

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

Use a test TPM. Both commands change its state. The first takes a 32-byte
digest for PCR 16 in the SHA-256 bank. The second requires an existing NV
extend index with index writes enabled. Set `auth` to its authorization value.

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
