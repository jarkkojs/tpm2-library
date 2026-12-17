# tpm2-protocol

`tpm2-protocol` encodes and decodes TPM 2.0 commands and responses. It uses
`core`, fixed-capacity values, and buffers supplied by the caller. The crate
has no external dependencies.

## Inspect an exchange

`TpmCommand::cast` borrows a complete command frame. Keep the command code
when reading the reply: it determines the layout of the response body.

```rust
use tpm2_protocol::frame::{TpmCommand, TpmResponse};
use tpm2_protocol::TpmResult;

fn check_exchange(request: &[u8], reply: &[u8]) -> TpmResult<()> {
    let command = TpmCommand::cast(request)?;
    command.validate()?;
    TpmResponse::cast(reply)?.validate(command.cc()?)
}
```

`validate` checks the wire structure. Read `TpmResponse::rc` for the outcome
of the command. The session layer authenticates the response.

## Buffer ownership

Use `cast_prefix` to consume one frame from a buffer containing several.
The returned view borrows the frame bytes. Use `unmarshal` to keep an owned
value after reusing the input buffer.

`TpmSized::len` gives the encoded length in bytes, including length and count
fields. `TpmSized::SIZE` gives the upper bound. To encode a value, construct a
`TpmWriter` over a mutable slice, call `marshal`, and read `writer.as_bytes()`
for the portion written.

## Tests

Run `cargo test -p tpm2-protocol` at the workspace root. To build the wire
tests directly with `rustc`, run `make test` in `crates/protocol`.

[API documentation](https://docs.rs/tpm2-protocol) · `MIT OR Apache-2.0`
