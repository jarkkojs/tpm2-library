# tpm2-device

`tpm2-device` sends TPM 2.0 commands and reads their responses. `TpmDevice`
uses a `TpmTransport` for I/O. On Linux, `TpmPosixDevice` opens a device file.

## Usage

Read the algorithms reported by the TPM through the Linux resource manager:

```rust
use tpm2_device::{TpmDevice, TpmDeviceError, TpmPosixDevice};

fn main() -> Result<(), TpmDeviceError> {
    let transport = TpmPosixDevice::builder().with_path("/dev/tpmrm0").build()?;
    let mut device = TpmDevice::new(Box::new(transport));
    for property in device.fetch_algorithm_properties()? {
        println!("{property:?}");
    }
    Ok(())
}
```

`transmit` returns a view into the device's response buffer. Unmarshal the
body before sending another command if you need to keep the result.

## Authorization

Use `transmit_authorized` with `TpmPassword` or `TpmPolicySession`. For an
HMAC session, pass `TpmHmacSession` and `TpmHmacAuth` to
`transmit_authorized_with`. Supply the authorization value and the object
and NV Names in command handle order, including repeated Names.

The HMAC session is unbound and unsalted. It authenticates the command and
response but does not encrypt parameters. The device updates the session
nonce only after verifying the response. Call `TpmSession::flush` when you
finish using a session.

`TpmDevice::get_random` fills a byte slice across short TPM responses. Pass
`None` for plain reads or a hierarchy and its nonzero authorization value for
a bound HMAC session. The latter verifies each response before decrypting the
random bytes with AES-128-CFB and flushes the session before returning.

[API documentation](https://docs.rs/tpm2-device) · `MIT OR Apache-2.0`
