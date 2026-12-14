# tpm2-protocol

`tpm2-protocol` reads and writes TPM 2.0 messages. It uses `core` and
caller-supplied buffers. It has no dependencies and does not allocate on
the heap. It does not open a TPM device.

## Usage

`TpmCommand::cast` borrows a complete command frame. Use `cast_prefix` to
read one frame from a buffer that may contain several. To inspect a response,
keep the command code: the TPM does not repeat it in the response header.

```rust
use tpm2_protocol::frame::{TpmCommand, TpmResponse};
use tpm2_protocol::TpmResult;

fn check_exchange(request: &[u8], reply: &[u8]) -> TpmResult<()> {
    let command = TpmCommand::cast(request)?;
    command.validate()?;
    TpmResponse::cast(reply)?.validate(command.cc()?)
}
```

`validate` checks frame structure. It does not check whether the command
succeeded or authenticate the response. Read `TpmResponse::rc` for the TPM
return code. Use `unmarshal` when an owned, typed body is needed.

## Build

Run `make test` in `crates/protocol` to build the wire tests with `rustc`
without Cargo. From the workspace root, run `cargo test -p tpm2-protocol`.

[API documentation](https://docs.rs/tpm2-protocol) · `MIT OR Apache-2.0`
