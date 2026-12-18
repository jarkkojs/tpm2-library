# tpm2-library

Rust libraries for the Trusted Platform Module (TPM) 2.0 and [tpm2sh(1)],
a command-line utility for Linux and Windows.

## Installation

Download the x64 or ARM64 package from [GitHub Releases][releases]. Verify its
`.sha256` checksum. On Linux, make the AppImage executable. On Windows,
extract the ZIP file. [tpm2sh] lists the PowerShell commands.

Building the Linux executable and manual page requires Rust 1.95 or later,
`pkg-config`, and the OpenSSL development files.

```sh
make install PREFIX="$HOME/.local"
```

The default prefix is `/usr/local`. `make uninstall` takes the same `PREFIX`.
For the executable alone, run `cargo install tpm2sh`.

## Usage

`return-code` runs without a TPM. `algorithm` and `read` query the device.

```console
$ tpm2sh return-code 0x101
TPM_RC_FAILURE
$ tpm2sh algorithm
$ tpm2sh read
```

Linux defaults to `/dev/tpmrm0`; `-d device` overrides it. Windows uses TPM
Base Services (TBS), which may restrict individual commands. Transient handles
require the same `--vtpm` context directory across invocations.

Remote attestation requires a TPM on the client (`activate`, `quote`), not on
the server (`challenge`, `verify`). [tpm2sh(1)] lists the trust inputs and
wire formats.

## Serve a TPM to QEMU

Linux only. Use a separate state directory and socket for each guest.

```sh
tpm2sh --vtpm ./guest-state serve -s "${XDG_RUNTIME_DIR:?}/guest-tpm.sock"
```

For `serve`, `--vtpm` selects persistent guest state, not the context cache.
Protect `guest-state/emulator.state`: it contains unencrypted hierarchy keys.
See [QEMU setup] for the guest command line, firmware startup, and limits.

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

`tpm2-protocol` requires only `core`. The `tpm2-service` core requires
`alloc`, its host adapters require `std`, and `tpm2-crypto` requires OpenSSL.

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

On Linux, `tpm2sh selftest` checks direct and cached operations and verifies
rollback against a snapshot. It uses a fresh in-process emulator, not the host
TPM or kernel keyring.

Replay a case with its reported seed and step count. CI uses seed `0x1234`.

```sh
cargo run -p tpm2sh --features selftest -- \
    selftest --seed 0x1234 --cases 1 --steps 16
```

To replay the protocol tests:

```sh
cargo test -p tpm2-protocol --test message --test return_code -- --seed 0x1234
```

## Contributing

Run `make ci` before submitting [pull requests][prs] against `main`.
Describe the problem, change, and test results. For device changes, include
the TPM model, kernel version, and any skipped checks.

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

All crates share a version. API or ABI breaks require a major release.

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

[tpm2-protocol]: crates/protocol
[tpm2-device]: crates/device
[tpm2-service]: crates/service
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
