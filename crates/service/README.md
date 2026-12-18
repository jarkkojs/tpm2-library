# tpm2-service

`TpmService` validates TPM 2.0 frames and tracks locality, reset state and
one pending operation. The host supplies the transport, command backend and
scheduler.

The default `no_std` build requires a global allocator, [tpm2-protocol] and
`zeroize`. `TpmService::new` allocates two `TPM_MAX_COMMAND_SIZE` buffers,
one per direction. The `in-process` and `qemu` adapters require `std`.

## Command processing

`submit_command` copies one complete frame. The initial locality is zero.
`poll` returns the pending action until the host reports progress:

- `Action::Execute`: execute the validated `TpmCommand` once. Write the reply
  to the borrowed response buffer and call `submit_outcome(id, outcome)`.
- `Action::WriteReply`: write the pending bytes. Call `reply_written(id, n)`
  with the number accepted by the transport. A short write leaves the suffix
  pending. If the transport would block, wait for readiness before retrying.
- `Action::Reset`: reset the TPM and call `reset_complete(id, result)`. Only
  `request_reset` triggers this action.
- `Action::Idle`: the service accepts a new operation.

Each command, framing rejection or reset has an `OperationId` local to the
service instance. Report completion with the original ID. A late completion
returns `TpmServiceError::StaleOperation` without changing the pending
operation. Exhausting the counter returns `TpmServiceError::IdExhausted`.

While an operation is pending, new submissions, locality changes and resets
return `TpmServiceError::Busy`. For an invalid frame length, `reject_frame`
queues `TPM_RC_COMMAND_SIZE` without executing the command.

`take_reply(id, buf)` swaps the complete reply into a `Vec<u8>` and returns
the service to idle. The caller must wipe the transferred reply. Reusing the
vector avoids subsequent allocations. After a partial `reply_written`,
`take_reply` leaves both buffers unchanged and returns an error. Finish the
write or abort the operation.

### Asynchronous execution without host resets

```rust
use std::io;
use tpm2_protocol::frame::TpmCommand;
use tpm2_service::{Action, TpmLocality, TpmOutcome, TpmService};

async fn serve_one(
    service: &mut TpmService,
    frame: &[u8],
    mut execute: impl AsyncFnMut(
        TpmLocality, &TpmCommand, &mut [u8],
    ) -> io::Result<TpmOutcome>,
    mut write: impl AsyncFnMut(&[u8]) -> io::Result<usize>,
) -> Result<(), Box<dyn std::error::Error>> {
    service.submit_command(frame)?;
    loop {
        match service.poll() {
            Action::Execute { id, locality, command, response } => {
                let result = execute(locality, command, response).await?;
                service.submit_outcome(id, result)?;
            }
            Action::WriteReply { id, bytes } => {
                let n = write(bytes).await?;
                if n == 0 {
                    let err = io::Error::from(io::ErrorKind::WriteZero);
                    return Err(err.into());
                }
                service.reply_written(id, n)?;
            }
            Action::Idle => return Ok(()),
            Action::Reset { .. } => return Err("unexpected host reset".into()),
        }
    }
}
```

`abort(id)` wipes the pending buffers but cannot cancel external work or
undo backend changes. Drain or cancel outstanding work before reusing the
backend or transport. An aborted partial write requires a new connection.

## Serve a client

`dispatch` borrows the input frame, calls `TpmBackend` synchronously and
leaves a validated reply for [tpm2-device]'s `TpmResponder`.

```rust
use std::error::Error;
use tpm2_device::TpmResponder;
use tpm2_service::{Action, TpmBackend, TpmService, TpmServiceError};

fn serve_one<B: TpmBackend>(
    client: &mut TpmResponder,
    service: &mut TpmService,
    backend: &mut B,
) -> Result<(), Box<dyn Error + Send + Sync>>
where
    B::Error: Error + Send + Sync + 'static,
{
    service.dispatch(backend, client.recv_command()?)?;
    let Action::WriteReply { id, bytes } = service.poll() else {
        return Err(TpmServiceError::UnexpectedAction.into());
    };
    let len = bytes.len();
    client.send_response(bytes)?;
    service.reply_written(id, len)?;
    Ok(())
}
```

`dispatch` and `submit_command` reject invalid tags, unknown command codes
and malformed lengths. The backend checks authorization, decodes parameters
and updates TPM state.

Return `TpmOutcome::Written(n)` with the complete frame length, including the
header, or `TpmOutcome::Rejected(rc)` to discard partial output and send a
TPM error. Malformed output returns `TpmServiceError::InvalidReply`.
`dispatch` distinguishes `DispatchError::Service` from `DispatchError::Backend`.
Neither failure exposes a partial reply.

## Use a software TPM in process

The `in-process` feature connects a `TpmBackend` to `TpmDevice` without a
socket, worker thread or `TpmReset` implementation.

```rust
use std::error::Error;
use tpm2_device::TpmDevice;
use tpm2_service::{TpmBackend, in_process::InProcess};

fn device<B: TpmBackend + 'static>(backend: B) -> TpmDevice
where
    B::Error: Into<Box<dyn Error + Send + Sync>>,
{
    TpmDevice::new(Box::new(InProcess::new(backend)))
}
```

When using `InProcess` as a `TpmTransport` directly, pair each successful
`send` with one `recv`. TPM rejections arrive as replies. Backend failures
and invalid replies fail `send` with `TpmDeviceError::Io` and
`TpmDeviceError::Unmarshal`, respectively, and leave no pending reply.

## Host-controlled reset

`stop` blocks dispatch with `TPM_RC_INITIALIZE`. `request_reset` stops the
service and schedules `Action::Reset`. Pass the ID and backend result to
`reset_complete`. Success restores locality zero and resumes dispatch.
Failure or cancellation leaves dispatch stopped. The backend decides whether
to perform a cold startup or resume saved state. Convert host locality values
with `TpmLocality::try_from` before calling `set_locality`.

## Connect a software TPM to QEMU

Enable the `qemu` feature on Linux. The blocking adapter creates a stopped
service and translates QEMU control requests into service operations. To run
the supplied emulator, see [Serve a TPM to QEMU].

```rust
use std::path::Path;
use std::sync::atomic::AtomicBool;
use tpm2_service::qemu::{Qemu, QemuError};
use tpm2_service::TpmReset;

fn serve_guest<B: TpmReset>(
    path: &Path,
    backend: &mut B,
    stop: &AtomicBool,
) -> Result<(), QemuError>
where
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    Qemu::serve(path, backend, stop)
}
```

Choose an unused path in a private directory. `Qemu::serve` creates an
owner-only Unix socket, accepts one guest, and removes the listening socket.
For an existing control connection, use `Qemu::from_stream` followed by `run`.
QEMU passes a second socket over the control stream for commands and replies.

Set `stop` to `true` to stop waiting for a guest or the next request. This
does not interrupt a command in progress. A control disconnect or shutdown
ends the connection. `QemuError::Backend` reports an execution failure and
`QemuError::Service` reports service errors, including malformed output.

## See also

[API reference](https://docs.rs/tpm2-service), [tpm2-device], [tpm2-protocol]

## License

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-Apache-2.0). Contributions to this
crate use the same dual license. Keep host interfaces independent of the
emulator in `tpm2sh`.

[Serve a TPM to QEMU]: ../sh/README.md#serve-a-tpm-to-qemu
[tpm2-device]: ../device/README.md
[tpm2-protocol]: ../protocol/README.md
