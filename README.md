# tpm2-library

`tpm2-library` provides Rust interfaces to the Trusted Platform Module (TPM)
2.0. The workspace includes seven libraries and [tpm2sh(1)], a command-line
utility for Linux and Windows.

Use [tpm2-protocol] to inspect a TPM message in memory. Use [tpm2-device] to
send commands through a Linux device file or Windows TPM Base Services (TBS).
Use [tpm2-service] to serve TPM commands or connect a software TPM to QEMU.

## Installation

Choose the x64 or ARM64 build for your system from [GitHub Releases][releases].
Verify the download against the accompanying `.sha256` file. On Windows,
extract the ZIP and run `.\tpm2sh.exe --version` from the `tpm2sh` directory.
On Linux, make the AppImage executable and run it directly. See [tpm2sh] for
PowerShell examples and installation from source.

To install the Linux utility and its manual page, build from the repository
root. The build requires Rust 1.95 or later, `pkg-config`, and the OpenSSL
development files.

```sh
make install PREFIX="$HOME/.local"
```

The default prefix is `/usr/local`. `make uninstall` takes the same `PREFIX`.
For the executable alone, run `cargo install tpm2sh`.

## Usage

Decode a return code locally:

```console
$ tpm2sh return-code 0x101
TPM_RC_FAILURE
```

List the algorithms and objects on the TPM:

```sh
tpm2sh algorithm
tpm2sh read
```

On Linux, both commands open `/dev/tpmrm0`. Use `-d device` before the command
to select another device. On Windows, both use TPM Base Services (TBS), which
may restrict individual commands. To reuse a transient handle across commands,
give each invocation the same `--vtpm` context directory.

## Serve a TPM to QEMU

On Linux, start one server for each guest:

```sh
tpm2sh --vtpm ./guest-state serve -s "${XDG_RUNTIME_DIR:?}/guest-tpm.sock"
```

Here `--vtpm` selects the guest's persistent TPM state, not the context cache.
Protect `guest-state/emulator.state`: it contains unencrypted hierarchy keys.
See [QEMU setup] for the guest command line, firmware startup, and limits.

Use [tpm2-service] to drive a [command service] from your own event loop.
The caller owns I/O and backend execution. For synchronous execution,
implement `TpmBackend`. The QEMU adapter also requires `TpmReset`.

## Libraries

| Crate                  | Interface                                           |
| ---------------------- | --------------------------------------------------- |
| [tpm2-protocol]        | Borrowed wire views and fixed-capacity TPM types    |
| [tpm2-device]          | Transports, command execution, and sessions         |
| [tpm2-service]         | TPM command dispatch, locality, and host reset      |
| [tpm2-crypto]          | Names, hashes, HMACs, key derivation, and templates |
| [tpm2-policy-language] | Policy expressions, command lists, and digests      |
| [tpm2-tpmkey]          | PEM and DER encodings of ASN.1 TPMKey files         |
| [tpm2-vtpm]            | Virtual handles for saved object contexts           |

`tpm2-protocol` uses `core` and caller-supplied storage. It can run on targets
without a heap allocator. The `tpm2-service` core also runs without `std`,
but requires an allocator for its command and reply buffers. The optional
host adapters require `std`. The cryptographic operations use OpenSSL.

## Build and test

```sh
make
make ci
cargo doc --workspace --all-features --no-deps
```

`make ci` checks README line lengths, builds with `Cargo.lock`, runs the
protocol wire tests and the shell selftest, and checks Clippy and rustfmt.
No TPM is required. On macOS, the checks run in a Linux container. Set
`CONTAINER` to select the container runtime. `CI_MSRV=1 make ci` also uses
`rustup` to build and run the wire tests with the Rust version in `Cargo.toml`.

From a clean checkout, `make ci CI_PACKAGE=1` also builds and verifies the
four release packages below. To check just the Windows builds, run:

```sh
make ci CI_PACKAGE=1 PLATFORMS='win32-x64 win32-arm64'
```

Cross-compilation checks the executable architecture and imports, not the
TPM or TBS service. Run the PowerShell example in [tpm2sh] on Windows to
exercise the device.

### Replaying tests

On Linux, `tpm2sh selftest` runs shell commands against a fresh in-process
instance of the `serve` emulator. It checks direct and cached operations,
then verifies rollback against a snapshot. It never opens a TPM device or
uses the kernel keyring.

CI uses seed `0x1234`. To replay a single case, use its reported seed and
step count:

```sh
cargo run -p tpm2sh --features selftest -- \
    selftest --seed 0x1234 --cases 1 --steps 16
```

To replay the protocol tests:

```sh
cargo test -p tpm2-protocol --test message --test return_code -- --seed 0x1234
```

## Contributing

Send [pull requests][prs] against `main`. Describe the problem, the change,
and the checks you ran. Run `make ci` before submission. For device changes,
include the TPM model and kernel version or identify the checks you skipped.

Keep platform integration for TPM services in [tpm2-service], independent of
`tpm2sh` and its emulator. Contributions to each crate use that crate's license.

Keep each commit to one logical change. Start the subject with the subsystem
and an imperative summary, for example `device: Check response sizes`. Explain
the cause in the body, wrap it at 72 columns, and sign off with `git commit -s`.

Use `//!` for crates and modules and `///` for items. Document inputs, return
values, and failure conditions. Link error variants from an `# Errors` section.
Keep Markdown lines within 80 columns.

Send plain-text questions to [tpm-protocol@lists.linux.dev][list]. To
[subscribe] or [unsubscribe], send an empty message to the corresponding
address.

## Releases

The crates share a version. Major releases may change the API or ABI. Minor
releases add compatible interfaces. Patch releases contain fixes.

On a clean `main` branch, run `scripts/release.sh <next-version>`. The script
updates the version and manual page, runs CI, commits the changes, and signs a
Git tag. Publish the crates separately in dependency order:

1. `tpm2-protocol`
2. `tpm2-crypto` and `tpm2-tpmkey`
3. `tpm2-device`, `tpm2-policy-language`, and `tpm2-vtpm`
4. `tpm2-service`
5. `tpm2sh`

After pushing the commit and tag, check out the tag in a clean tree. Build the
release artifacts, inspect them in `target/artifacts`, then publish them:

```sh
make package
make publish
```

`make package` builds these files from a Git archive of `HEAD`:

| System  | x64                         | ARM64                         |
| ------- | --------------------------- | ----------------------------- |
| Linux   | `tpm2sh-linux-x64.AppImage` | `tpm2sh-linux-arm64.AppImage` |
| Windows | `tpm2sh-win32-x64.zip`      | `tpm2sh-win32-arm64.zip`      |

Each package has a `.sha256` checksum and a `.commit` file containing the
source commit ID. `PLATFORMS` selects a space-separated subset for packaging
and publishing. For example, `make package PLATFORMS=win32-arm64` builds only
the Windows ARM64 ZIP. The experimental `darwin-arm64` target is opt-in.

Linux packages use Docker on Linux and `container` on macOS. Building for a
foreign architecture requires emulation. The build runs `tpm2sh --version`
from each AppImage or its extracted contents.

Windows packages use Zig, `cargo-zigbuild`, Clippy, LLVM (`llvm-readobj`),
Make, Perl, `curl`, `tar`, `shasum`, `zip`, and `unzip` on the build host.
Install the Rust targets and cross-build driver with:

```sh
rustup target add x86_64-pc-windows-gnu aarch64-pc-windows-gnullvm
cargo install --locked cargo-zigbuild --version 0.23.0
```

The build checks the OpenSSL source archive against a pinned SHA-256 digest
and links OpenSSL statically. Each ZIP contains the executable, manual,
README, and licenses. No separate OpenSSL installation is needed on Windows.

`make publish` requires `gh`, `jq`, and a signed version tag at `HEAD`. It
builds missing packages, reuses complete packages, and rejects incomplete
packages, wrong commit IDs, or incorrect checksums. Run `make package` to
replace stale files. `make publish` checks the remote tag and the draft
release assets before publishing. Set `GH_REPO=OWNER/REPO` to select a fork.

## License

The libraries use `MIT OR Apache-2.0`. `tpm2sh` uses `GPL-2.0-or-later`.
Each crate includes the applicable license files.

[tpm2-protocol]: crates/protocol
[tpm2-device]: crates/device
[tpm2-service]: crates/service
[command service]: crates/service/README.md#serve-a-client
[QEMU setup]: crates/sh/README.md#serve-a-tpm-to-qemu
[tpm2-crypto]: crates/crypto
[tpm2-policy-language]: crates/policy-language
[tpm2-tpmkey]: crates/tpmkey
[tpm2-vtpm]: crates/vtpm
[tpm2sh]: crates/sh
[tpm2sh(1)]: man/man1/tpm2sh.1
[prs]: https://github.com/puavo-org/tpm2-library/pulls
[releases]: https://github.com/puavo-org/tpm2-library/releases
[list]: mailto:tpm-protocol@lists.linux.dev
[subscribe]: mailto:tpm-protocol+subscribe@lists.linux.dev
[unsubscribe]: mailto:tpm-protocol+unsubscribe@lists.linux.dev
