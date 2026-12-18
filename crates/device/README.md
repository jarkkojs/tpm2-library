# tpm2-device

`tpm2-device` sends TPM 2.0 commands, checks responses, and manages sessions.
`TpmDevice` reuses one buffer for commands and responses. A `TpmTransport`
supplies the I/O operations.

## Open a device

On Linux, open the resource manager device and list the algorithms reported
by the TPM:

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

On Windows, use `TpmTbsDevice::open()` to obtain a TPM Base Services (TBS)
context. Pass the transport to the same `TpmDevice::new` constructor. TBS
manages transient handles and sessions per context. A missing TPM 2.0 device
or an inactive TBS service yields `TpmDeviceError::MissingDevice`.

## Send a command

`transmit` borrows the response from the device. Call `unmarshal` before
sending the next command to retain an owned response body. The device wipes
the command after sending and the response before reuse or on drop. Trace
logs report command names and frame lengths, not payloads.

For password or policy authorization, pass a `TpmPassword` or a
`TpmPolicySession` to `transmit_authorized`. For HMAC authorization, pass a
`TpmHmacSession` and `TpmHmacAuth` to `transmit_authorized_with`.

Supply the authorization value and the trusted Names of objects and NV
indices in command handle order. Repeat a Name for each occurrence. The
device derives PCR, hierarchy, and session Names from the handles.

An unbound, unsalted HMAC session authenticates the command and response.
Parameters travel in cleartext. The session nonce advances after response
verification. Call `TpmSession::flush` to release the session.

## Read random bytes

`TpmDevice::get_random` fills the supplied slice, repeating short reads.
Pass `None` for plain reads. To protect the response, supply a hierarchy and
its nonzero authorization value. The device opens a bound HMAC session,
verifies each response, decrypts the bytes with AES-128-CFB, and flushes
the session.

[API documentation](https://docs.rs/tpm2-device) · `MIT OR Apache-2.0`
