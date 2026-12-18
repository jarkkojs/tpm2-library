# tpm2-protocol

`tpm2-protocol` encodes and decodes TPM 2.0 messages using `core` and
caller-supplied storage. It requires no allocator or external crates.

## Inspect a command and its reply

Retain the request command code to decode the response parameters. The
response header contains a return code but no command code.

```rust
use tpm2_protocol::frame::{TpmCommand, TpmResponse};
use tpm2_protocol::TpmResult;

fn main() -> TpmResult<()> {
    let request = [0x80, 1, 0, 0, 0, 11, 0, 0, 1, 0x43, 0];
    let reply = [0x80, 1, 0, 0, 0, 10, 0, 0, 0, 0];

    let command = TpmCommand::cast(&request)?;
    command.validate()?;
    let response = TpmResponse::cast(&reply)?;
    response.validate(command.cc()?)?;
    println!("{}", response.rc()?);
    Ok(())
}
```

The request encodes `TPM2_SelfTest` with `fullTest` clear. `validate` accepts
well-formed error replies. Check `rc()` for `TPM_RC_SUCCESS`. Neither method
verifies the session HMAC.

## Read a stream of frames

`cast` expects exactly one frame. It checks the envelope and borrows the
input without copying the payload. `validate` also checks the body.

`cast_prefix` returns the first frame and the remaining bytes. For blocking
streams, [tpm2-device] provides `read_frame` and `write_frame`.

Unmarshal retained fields into owned values before reusing the input buffer.
Decoding errors return `TpmError`.

## Encode a value

`TpmSized::SIZE` gives an upper bound. `TpmSized::len` gives the encoded
length of a particular value, including length and count fields. Construct a
`TpmWriter` over a mutable slice, call `TpmMarshal::marshal`, and send only
`writer.as_bytes()`.

## Tests

Run `cargo test -p tpm2-protocol` from the workspace root. To build the wire
tests with `rustc` and GNU Make alone, run `make test` in `crates/protocol`.

## See also

[API reference](https://docs.rs/tpm2-protocol), [tpm2-device]

## License

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-Apache-2.0)

[tpm2-device]: ../device/README.md
