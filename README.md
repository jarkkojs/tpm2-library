# tpm2-library

Cargo workspace for the TPM 2.0 protocol crates and `tpm2sh`.

The libraries are a unipolar TPM 2.0 stack: marshal/unmarshal, crypto, device access, policy language, TPMKey files, and a virtual context cache. `tpm2sh` is the Linux command-line tool that uses them.

Crate names on crates.io stay `tpm2-*`. Sources live under `crates/`.

## Crates

| Crate                  | Path                                               | Description                                       | License           |
|------------------------|----------------------------------------------------|---------------------------------------------------|-------------------|
| `tpm2-protocol`        | [`crates/protocol`](crates/protocol)               | `no_std` marshaler/unmarshaler, zero dependencies | MIT OR Apache-2.0 |
| `tpm2-crypto`          | [`crates/crypto`](crates/crypto)                   | TPM 2.0 cryptographic routines                    | MIT OR Apache-2.0 |
| `tpm2-policy-language` | [`crates/policy-language`](crates/policy-language) | Policy language interpreter                       | MIT OR Apache-2.0 |
| `tpm2-device`          | [`crates/device`](crates/device)                   | TPM device interface                              | MIT OR Apache-2.0 |
| `tpm2-tpmkey`          | [`crates/tpmkey`](crates/tpmkey)                   | TPM 2.0 key ASN.1 reader/writer                   | MIT OR Apache-2.0 |
| `tpm2-vtpm`            | [`crates/vtpm`](crates/vtpm)                       | Virtual TPM context cache                         | MIT OR Apache-2.0 |
| `tpm2sh`               | [`crates/sh`](crates/sh)                           | Command-line interface for Linux TPM 2.0 devices  | GPL-2.0-or-later  |

Internal crates depend on each other by path. All crates share one workspace version.

## Build

    make
    make ci
    CI_MSRV=1 make ci
    make update
    make install

`tpm2sh selftest` runs seeded sequences of shell commands on the configured
TPM device, and compares their outcomes with a model of key files, loaded
objects, PCR 16 and kernel trusted keys. It probes which TPMKey features the
kernel accepts. Every change to the TPM and to the kernel keyring is journaled
and rolled back after each case, and the device is checked against a snapshot.
PCR 16 is extended only if it is in its reset state. A failed case prints its
command trace and the seed that replays it.

`tpm2-protocol` fuzzes wire data separately without a test framework.
`make ci` runs it, and runs the self-test when `CI_SELFTEST` names a device:

    CI_SELFTEST=/dev/tpmrm0 make ci

To replay a seed, for example:

    cargo run -p tpm2sh --features selftest -- selftest --seed 0x1234 --cases 1
    cargo test -p tpm2-protocol --test message --test return_code -- --seed 0x1234

## Versioning

- Major versions contain API or ABI breaks.
- Minor versions contain non-exhaustive additive changes.
- Patch versions contain only bug fixes.

The workspace is versioned as a whole. Release with:

    scripts/release.sh <next-version>

Publish to crates.io from the bottom of the dependency graph first: `tpm2-protocol`, then `tpm2-crypto` and `tpm2-tpmkey`, then `tpm2-policy-language`, `tpm2-device`, and `tpm2-vtpm`, then `tpm2sh`.

## Submitting patches

Contributions can be submitted as merge requests.

Commit messages should follow simple kernel alike format. Write a clear summary of the change to the long description.

## Mailing List

For broader discussions there is a mailing list.

The list can be subscribed by sending an empty message to `tpm-protocol+subscribe@lists.linux.dev`. Unsubscribing follows the same pattern except that the subaddress is `+unsubscribe`.

Emails must be in `text/plain`.

## Licensing

Library crates are `MIT OR Apache-2.0`. `tpm2sh` is `GPL-2.0-or-later`. See the `LICENSE*` files in each crate directory.
