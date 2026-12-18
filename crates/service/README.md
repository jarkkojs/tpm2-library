# tpm2-service

Serve TPM 2.0 commands to a client or connect a software TPM to QEMU. The
service receives complete command frames. The implementation decides how to
execute them and where to keep its state.

| Client                | Implement                      | Cargo feature |
| --------------------- | ------------------------------ | ------------- |
| Command stream        | `TpmService`                   | None          |
| QEMU on a Linux host  | `TpmService` and `TpmBackend`  | `qemu`        |

The default build depends only on [tpm2-protocol] and `zeroize`. Neither
interface requires `tpm2sh`. To run the supplied emulator rather than write
a service, see [Serve a TPM to QEMU].

## Serve a client

A TPM software stack (TSS) can handle a client's commands without exposing
host reset. Implement `TpmService::execute` for the stack. The server chooses
the locality and decides which commands the client may issue.

This function handles one request at locality 0. `TpmResponder` comes from
[tpm2-device]. Pass it a transport for the client connection, not the device
that will execute the command.

```rust
use std::error::Error;
use tpm2_device::TpmResponder;
use tpm2_service::{ResponseBuffer, TpmService};

fn serve_one(
    client: &mut TpmResponder,
    service: &mut impl TpmService,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    let command = client.recv_command()?;
    let mut reply = ResponseBuffer::default();
    service.execute(0, command, &mut reply).map_err(Into::into)?;
    client.send_response(&reply)?;
    Ok(())
}
```

A TPM rejection is a reply. Write the complete frame to the empty response
buffer and return `Ok(())`. `error_response` builds a ten-byte error frame.
If the service cannot produce a reply, return a Rust error and close the
connection. Do not send a partial response. Dropping the buffer wipes it.

## Connect a software TPM to QEMU

Enable the `qemu` feature on Linux. Implement `TpmBackend::reset` to handle
initialization. The backend decides whether to perform a cold startup or
resume saved state. QEMU does not dispatch commands to the backend until
initialization succeeds.

```rust
use std::path::Path;
use std::sync::atomic::AtomicBool;
use tpm2_service::{Qemu, QemuError, TpmBackend};

fn serve_guest(
    path: &Path,
    tpm: &mut impl TpmBackend,
    stop: &AtomicBool,
) -> Result<(), QemuError> {
    Qemu::serve(path, tpm, stop)
}
```

Choose an unused socket path in a private directory. `Qemu::serve` creates
an owner-only Unix socket, accepts one guest, and removes the listening
socket. If the caller already has a connected control stream, pass it to
`Qemu::from_stream` and call `run` instead.

QEMU passes a second socket over the control stream. Commands and responses
use this data socket. Locality changes, stop, reset, and shutdown use the
control stream. The service passes the current locality to `execute` and
reuses the frame buffers between commands.

Set `stop` to `true` to stop waiting for a guest or the next request. This
does not interrupt a command in progress. A control disconnect or shutdown
ends the connection. `QemuError::Backend` reports an execution failure; a
failed reset reports the TPM return code to QEMU and leaves the TPM stopped.

## See also

[API reference](https://docs.rs/tpm2-service), [tpm2-device], [tpm2-protocol]

## License

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-Apache-2.0). Contributions to this
crate use the same dual license. Keep host interfaces independent of the
emulator in `tpm2sh`.

[Serve a TPM to QEMU]: ../sh/README.md#serve-a-tpm-to-qemu
[tpm2-device]: ../device/README.md
[tpm2-protocol]: ../protocol/README.md
