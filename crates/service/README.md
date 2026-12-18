# tpm2-service

`TpmService` dispatches TPM 2.0 commands independently of the host transport.
The backend owns the TPM state. The service owns the backend, current locality,
and reusable reply storage. The host adapter handles I/O and framing.

Implement `TpmBackend` to process commands. Implement `TpmReset` as well if
the host controls initialization. The default build depends only on
[tpm2-protocol] and `zeroize`.

## Serve a client

`TpmService::new` accepts commands at locality zero without resetting the TPM.
The host decides which commands and localities to allow. Convert a requested
locality with `TpmLocality::try_from` before calling `set_locality`. Values
outside 0 through 4 are rejected.

This example uses a [tpm2-device] `TpmResponder` for the client connection.
The same service works with any adapter that supplies a complete command and
sends the reply before dispatching another command.

```rust
use std::error::Error;
use tpm2_device::TpmResponder;
use tpm2_service::{TpmBackend, TpmService};

fn serve_one<B: TpmBackend>(
    client: &mut TpmResponder,
    service: &mut TpmService<B>,
) -> Result<(), Box<dyn Error + Send + Sync>>
where
    B::Error: Error + Send + Sync + 'static,
{
    let reply = service.execute(client.recv_command()?)?;
    client.send_response(&reply)?;
    Ok(())
}
```

`TpmService::execute` checks the command envelope before calling the backend.
Invalid tags, unknown command codes, and malformed lengths produce TPM error
replies without dispatch. The backend borrows a `TpmCommand` directly from the
input frame and handles authorization, parameter decoding, and state changes.

The backend receives a bounded response slice. Return `TpmOutcome::Written(n)`
with the complete frame length, including the header, or return
`TpmOutcome::Rejected(rc)` to discard partial output and send a TPM error.

The service checks the reported length and response envelope before lending
out a read-only `TpmReply`. `TpmServiceError::InvalidReply` means the output
was malformed. `TpmServiceError::Backend` means execution failed, for example
when saving state. Neither error sends a reply. The service wipes the buffer
on failure or when the reply is dropped, then reuses the allocation.

## Use a software TPM in process

Enable the `in-process` feature to connect a `TpmService` directly to a
`tpm2-device` client. No socket, worker thread, or `TpmReset` is required.

```rust
use std::error::Error;
use tpm2_device::TpmDevice;
use tpm2_service::{TpmBackend, TpmService, in_process::InProcess};

fn device<B: TpmBackend + 'static>(backend: B) -> TpmDevice
where
    B::Error: Into<Box<dyn Error + Send + Sync>>,
{
    let service = TpmService::new(backend);
    TpmDevice::new(Box::new(InProcess::new(service)))
}
```

When using `InProcess` as a `TpmTransport` directly, pair each successful
`send` with one `recv`. TPM rejections arrive as replies. Backend failures
and invalid replies fail `send` with `TpmDeviceError::Io` and
`TpmDeviceError::Unmarshal`, respectively, and leave no pending reply.

## Host-controlled reset

For a backend implementing `TpmReset`, `stop` blocks command dispatch with
`TPM_RC_INITIALIZE`. A successful `reset` selects locality zero and resumes
dispatch. A failed reset leaves dispatch stopped. The backend decides whether
to perform a cold startup or resume saved state.

## Connect a software TPM to QEMU

Enable the `qemu` feature on Linux. The adapter starts with dispatch stopped
and translates QEMU control requests into service operations. To run the
supplied emulator, see [Serve a TPM to QEMU].

```rust
use std::path::Path;
use std::sync::atomic::AtomicBool;
use tpm2_service::qemu::{Qemu, QemuError};
use tpm2_service::{TpmReset, TpmService};

fn serve_guest<B: TpmReset>(
    path: &Path,
    service: &mut TpmService<B>,
    stop: &AtomicBool,
) -> Result<(), QemuError>
where
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    Qemu::serve(path, service, stop)
}
```

Choose an unused path in a private directory. `Qemu::serve` creates an
owner-only Unix socket, accepts one guest, and removes the listening socket.
For an existing control connection, use `Qemu::from_stream` followed by `run`.
QEMU passes a second socket over the control stream for commands and replies.

Set `stop` to `true` to stop waiting for a guest or the next request. This
does not interrupt a command in progress. A control disconnect or shutdown
ends the connection. `QemuError::Backend` reports an execution failure and
`QemuError::InvalidReply` reports malformed backend output.

## See also

[API reference](https://docs.rs/tpm2-service), [tpm2-device], [tpm2-protocol]

## License

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-Apache-2.0). Contributions to this
crate use the same dual license. Keep host interfaces independent of the
emulator in `tpm2sh`.

[Serve a TPM to QEMU]: ../sh/README.md#serve-a-tpm-to-qemu
[tpm2-device]: ../device/README.md
[tpm2-protocol]: ../protocol/README.md
