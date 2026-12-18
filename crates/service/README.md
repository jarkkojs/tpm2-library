# tpm2-service

`TpmService` is a caller-driven TPM 2.0 state machine. You own the backend,
transport and scheduling. The service owns locality, lifecycle and two bounded
buffers. It does not open sockets, wait for readiness or require a runtime.

The default build is `no_std` and depends only on [tpm2-protocol] and
`zeroize`. Provide a global allocator for `alloc`. `TpmService::new` reserves
one command buffer and one reply buffer, each `TPM_MAX_COMMAND_SIZE` bytes.
The optional `in-process` and `qemu` adapters require `std`.

## Drive the service

Create a `TpmService` at locality zero. Submit one complete frame with
`submit_command` and call `poll` to find out what to do next:

- `Action::Execute` borrows a validated `TpmCommand` and a mutable response
  slice. Execute the command once and call `submit_outcome(id, outcome)`.
- `Action::WriteReply` borrows the unwritten bytes. Call `reply_written(id, n)`
  with the number accepted by the transport. A short write leaves the suffix
  pending. If the transport would block, wait for readiness before retrying.
- `Action::Reset` asks the host to reset the TPM. Report the result with
  `reset_complete(id, result)`. Only `request_reset` triggers this action.
- `Action::Idle` means the service can accept another operation.

Each accepted command, framing rejection or reset returns an `OperationId`.
Every action for that operation carries the same ID. Save the ID when you
start external work. Report completion with that ID, not one from a later
poll. Late callbacks return `TpmServiceError::StaleOperation`
without changing the current operation. IDs are local to one service instance.
Never route completions between instances. The counter cannot wrap. Once it
runs out of IDs, new operations return `TpmServiceError::IdExhausted`.

Polling again without reporting progress returns the same work. A second
submission, locality change or reset returns `TpmServiceError::Busy` until
completion. The service copies submitted input into reusable storage so the
caller can release the frame immediately. If the transport detects an invalid
length before reading the frame, call `reject_frame` instead of submitting a
command. It queues `TPM_RC_COMMAND_SIZE` without invoking the backend.

To transfer a whole reply without copying, call `take_reply(id, buf)` instead of
`reply_written`. It swaps the reply into your `Vec<u8>` and returns the
service to idle. Reuse the same vector to avoid allocations after the first
handoff. You own the reply and must wipe it when done. Once you acknowledge
any bytes, `take_reply` fails without changing the vector or the pending
suffix. Finish the write with `reply_written` or abort the operation.

An async driver can await execution and partial writes without binding the
service to an executor. This driver serves commands without host resets:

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

Reuse the service across commands on a connection. `abort(id)` wipes the
pending operation's buffers. It cannot stop external work or undo backend
side effects. Before reusing a backend or transport, cancel or drain its
outstanding work. Report each write only once, in order. After a partial
write, discard the connection rather than starting a new frame.

## Serve a client

Implement `TpmBackend` for synchronous execution. `dispatch` borrows the
input frame directly and leaves the validated reply pending. This example
uses a [tpm2-device] `TpmResponder` to send the entire reply at once.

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

Both paths reject invalid tags, unknown command codes and malformed lengths
without calling the backend. The backend handles authorization, parameter
decoding and state changes.

Return `TpmOutcome::Written(n)` with the complete frame length, including the
header, or `TpmOutcome::Rejected(rc)` to discard partial output and send a
TPM error. The service validates the result before exposing any bytes.

`TpmServiceError::InvalidReply` means the output was malformed. Synchronous
`dispatch` distinguishes `DispatchError::Service` from `DispatchError::Backend`,
for example when saving state fails. Neither failure exposes a partial reply.

## Use a software TPM in process

Enable the `in-process` feature to connect a backend directly to a
`tpm2-device` client. No socket, worker thread or `TpmReset` is required.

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
