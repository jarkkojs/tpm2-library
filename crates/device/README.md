# tpm2-device

Send TPM 2.0 commands through a Linux device, Windows TPM Base Services (TBS),
or a byte stream. `TpmDevice` runs the command. `TpmTransport` moves complete
frames in both directions.

## Query the TPM

This program prints the algorithms reported by the TPM. It opens the Linux
resource manager on `/dev/tpmrm0` or a TPM 2.0 context on Windows.

```rust
use tpm2_device::{TpmDevice, TpmDeviceError};

fn main() -> Result<(), TpmDeviceError> {
    #[cfg(target_os = "linux")]
    let transport = tpm2_device::TpmPosixDevice::builder()
        .with_path("/dev/tpmrm0")
        .build()?;
    #[cfg(windows)]
    let transport = tpm2_device::TpmTbsDevice::open()?;

    let mut device = TpmDevice::new(Box::new(transport));
    for property in device.fetch_algorithm_properties()? {
        println!("{property:?}");
    }
    Ok(())
}
```

On Linux the caller needs read and write access to the device. On Windows,
`TpmDeviceError::MissingDevice` can mean that TBS is unavailable or that no
TPM 2.0 is present. Windows policy may restrict individual commands.

## Send a command

`transmit` returns a view into the device's response buffer. Unmarshal the
body before the next command if you need to keep it. The device wipes the
command after sending it and the response before reuse or on drop. Trace
logs report command names and lengths, not payloads.

For password or policy authorization, call `transmit_authorized` with a
`TpmPassword` or `TpmPolicySession`. For HMAC authorization, pass a
`TpmHmacSession` and `TpmHmacAuth` to `transmit_authorized_with`.
`transmit_with_policy` authorizes a second handle with a policy session.

Supply trusted object and NV index Names in handle order. Repeat the Name
if a handle occurs twice. The device derives PCR, hierarchy, and session
Names from their handles. A verified response advances the session nonce.
Release the session with `TpmSession::flush`.

## Read random bytes

`device.get_random(&mut bytes, None)` repeats short reads until the slice is
full. On failure it clears the slice. The bytes travel in cleartext, as do
parameters in an ordinary unbound HMAC session.

To protect the response, replace `None` with `Some((hierarchy, &auth))`.
Use the hierarchy's existing nonzero authorization value. The device binds
an HMAC session to the hierarchy, verifies and decrypts each reply with
AES-128-CFB parameter protection, then flushes the session.

## Serve a client

`TpmStreamTransport` wraps a blocking stream. Use `TpmResponder` on the
other end to receive a command with `recv_command` and send the reply with
`send_response`. The command borrows the responder's buffer.

For a service that can fail while processing a command, see the
[command service example]. QEMU also needs a control channel for resets,
locality changes, and descriptor passing. A frame stream alone cannot serve
its TPM emulator backend.

## See also

[API reference](https://docs.rs/tpm2-device), [tpm2-protocol], [tpm2-service]

## License

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-Apache-2.0)

[command service example]: ../service/README.md#serve-a-client
[tpm2-protocol]: ../protocol/README.md
[tpm2-service]: ../service/README.md
