# tpm2-protocol

Read and write TPM 2.0 messages in memory. The crate uses `core` and has no
external dependencies. It needs neither a heap allocator nor a TPM device.

## Inspect a command and its reply

A TPM response carries a return code, but no command code. Keep the command
code from the request to interpret the response parameters.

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

The request encodes `TPM2_SelfTest` with `fullTest` clear. The program prints
`TPM_RC_SUCCESS`. A well-formed error reply can also pass `validate`. Read
`rc()` to determine whether the command succeeded. Neither operation checks
a session HMAC.

## Read a stream of frames

`cast` expects exactly one frame. It checks the envelope and borrows the
input without copying the payload. `validate` also checks the body.

For several frames in one slice, call `cast_prefix` and pass the returned
tail to the next call. It does not read more bytes from a device. For a
blocking stream, [tpm2-device] provides `read_frame` and `write_frame`.

Keep the input intact while using a borrowed view. To reuse its storage,
first unmarshal the fields you need into owned values. Decoding errors
return `TpmError`.

## Encode a value

`TpmSized::SIZE` gives an upper bound. `TpmSized::len` gives the encoded
length of a particular value, including length and count fields. Construct a
`TpmWriter` over a mutable slice, call `TpmMarshal::marshal`, and send only
`writer.as_bytes()`. The unused part of the slice is not part of the message.

## Tests

Run `cargo test -p tpm2-protocol` from the workspace root. To build the wire
tests with `rustc` and GNU Make alone, run `make test` in `crates/protocol`.

## See also

[API reference](https://docs.rs/tpm2-protocol), [tpm2-device]

## License

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-Apache-2.0)

[tpm2-device]: ../device/README.md
