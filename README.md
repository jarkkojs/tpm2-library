# tpm2-library

This repository contains Rust libraries for TPM 2.0 and `tpm2sh`, a Linux
command-line tool. A program that only needs to read or write TPM messages
can use `tpm2-protocol` without a device, a heap allocator or the Rust standard
library. The other crates handle device access, cryptography, policies, key
files and saved contexts.

## Install

Building `tpm2sh` requires Rust 1.95 or later and the OpenSSL development
files. On Linux, `pkg-config` locates OpenSSL. To install the executable and
[tpm2sh(1)](crates/sh/tpm2sh.1) under `$HOME/.local`:

```sh
make install PREFIX="$HOME/.local"
```

The default prefix is `/usr/local`. Use `make uninstall` with the same prefix
to remove the executable and manual page.

## Usage

Decode a TPM return code without opening a device:

```sh
tpm2sh return-code 0x101
```

This prints `TPM_RC_FAILURE`. To list the algorithms and objects on the TPM:

```sh
tpm2sh algorithm
tpm2sh memory
```

Both commands use `/dev/tpmrm0` by default. The Linux resource manager flushes
transient objects when the device is closed. To use an object in a subsequent
command, save its context with `--vtpm`. See the [tpm2sh examples](crates/sh)
for sealing and unsealing data with a shared context directory.

## Crates

- [tpm2-protocol](crates/protocol) reads and writes TPM commands and responses.
- [tpm2-crypto](crates/crypto) computes Names, digests and HMACs using OpenSSL.
- [tpm2-device](crates/device) sends commands and manages TPM sessions.
- [tpm2-policy-language](crates/policy-language) compiles policy expressions.
- [tpm2-tpmkey](crates/tpmkey) reads and writes ASN.1 TPMKey files.
- [tpm2-vtpm](crates/vtpm) maps virtual handles to saved TPM contexts.
- [tpm2sh](crates/sh) implements the command-line interface.

The libraries are available under `MIT OR Apache-2.0`. `tpm2sh` is licensed
under `GPL-2.0-or-later`. Each crate contains its license files.

## Build and test

`make` builds the workspace. `make ci` builds with the lockfile, runs the
protocol wire tests, checks the code with Clippy and checks formatting. It
requires no TPM. `CI_MSRV=1 make ci` also builds and runs the protocol tests
with the minimum Rust version specified in `Cargo.toml`. This uses `rustup`.
On macOS, where `tpm2sh` does not build, `make ci` runs the same checks in a
Linux container with `container`. Set `CONTAINER` to use another runtime.

```sh
make ci
cargo doc --workspace --no-deps
```

To run the hardware tests, select a test device explicitly:

```sh
CI_SELFTEST=/dev/tpmrm0 make ci
```

This enables the `selftest` feature, which is not part of the default build.
The test runs sequences of shell commands and compares their results with a
model. It can create persistent objects, add kernel trusted keys and extend
PCR 16 if the register is in its reset state. It records changes, rolls them
back after each case and checks the result against a snapshot. Use a TPM on
which these changes are acceptable.

A failed case reports its seed. To replay a shell case or a protocol test:

```sh
cargo run -p tpm2sh --features selftest -- selftest --seed 0x1234 --cases 1
cargo test -p tpm2-protocol --test message --test return_code -- --seed 0x1234
```

## Contributing

Submit changes as [GitHub pull requests][prs] against `main`. Describe the
problem, the change and how you tested it. Run `make ci` before submitting.
For changes to device behavior, state which TPM and kernel you used, or note
that you did not run the hardware tests.

Keep each commit to one logical change. Start the subject with the crate or
subsystem and use the imperative, for example `device: Check response sizes`.
Explain the problem and its cause in the commit body. Wrap it at 72 columns
and sign off each commit with `git commit -s`.

Use `//!` for crate and module documentation and `///` for items. Describe
what the caller supplies and receives. For fallible operations, use an
`# Errors` section to describe the failure conditions and link to the relevant
error variants. Keep Markdown lines within 80 columns.

Use [tpm-protocol@lists.linux.dev][list] for discussion. Send plain text.
To [subscribe][subscribe] or [unsubscribe][unsubscribe], send an empty message
to the corresponding address. Submit patches on GitHub, not on the list.

[prs]: https://github.com/puavo-org/tpm2-library/pulls
[list]: mailto:tpm-protocol@lists.linux.dev
[subscribe]: mailto:tpm-protocol+subscribe@lists.linux.dev
[unsubscribe]: mailto:tpm-protocol+unsubscribe@lists.linux.dev

## Releases

All crates share a version. Major releases can break the API or ABI. Minor
releases add compatible interfaces. Patch releases contain fixes.

On a clean `main` branch, `scripts/release.sh <next-version>` updates the
version and manual page, runs CI, commits the changes and signs a Git tag.
It does not publish the crates. Publish `tpm2-protocol` first, followed by
`tpm2-crypto` and `tpm2-tpmkey`, then `tpm2-device`, `tpm2-policy-language`
and `tpm2-vtpm`, and finally `tpm2sh`.

After pushing the commit and the tag, check out the tag and build the `tpm2sh`
artifacts:

```sh
make package
make publish
```

`make package` builds `tpm2sh` from a `git archive` of `HEAD` in a container
(`docker` on Linux, `container` on macOS) and writes self-contained
`linux-arm64` and `linux-x64` AppImages to `target/artifacts` with SHA-256 and
commit sidecars. Building the `linux-arm64` image on an x86-64 host requires
QEMU user-mode emulation. `make publish` requires `gh` and `jq`. It verifies
the sidecars and the signed tag, uploads the artifacts to a draft GitHub
release and then publishes it. Set `GH_REPO=OWNER/REPO` to publish to a fork.

The `darwin-arm64` and `win32-x64` targets are not built by default, because
`tpm2sh` does not yet run on macOS or Windows. To select them, set
`PLATFORMS` for both `make package` and `make publish`:

```sh
make package PLATFORMS="darwin-arm64 win32-x64"
```
