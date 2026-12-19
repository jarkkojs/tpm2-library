// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Jarkko Sakkinen

//! Serve TPM 2.0 commands independently of the host transport.
//!
//! [`TpmService`] validates frames and tracks locality, reset state and one
//! pending operation. The host supplies the transport, the command backend and
//! the scheduler. The crate requires `core` and `alloc`. [`TpmService::new`]
//! allocates two `TPM_MAX_COMMAND_SIZE` buffers, one per direction. The
//! `in-process` and `qemu` host adapters require `std`.
//!
//! # Command processing
//!
//! [`TpmService::submit_command`] copies one complete frame. The initial
//! locality is zero. [`TpmService::poll`] returns the pending [`Action`] until
//! the host reports progress:
//!
//! - [`Action::Execute`]: execute the validated command once, write the reply
//!   to the borrowed response buffer and call [`TpmService::submit_outcome`].
//! - [`Action::WriteReply`]: write the pending bytes and call
//!   [`TpmService::reply_written`] with the number the transport accepted. A
//!   short write leaves the suffix pending.
//! - [`Action::Reset`]: reset the TPM and call [`TpmService::reset_complete`].
//!   Only [`TpmService::request_reset`] triggers this action.
//! - [`Action::Idle`]: the service accepts a new operation.
//!
//! Each command, framing rejection or reset has an [`OperationId`] local to the
//! service. Report completion with the original ID. A late completion returns
//! [`TpmServiceError::StaleOperation`] and leaves the pending operation
//! unchanged. While an operation is pending, submissions, locality changes and
//! resets return [`TpmServiceError::Busy`]. [`TpmService::reject_frame`]
//! queues `TPM_RC_COMMAND_SIZE` for a frame of invalid length.
//!
//! ```
//! use std::io;
//! use tpm2_protocol::frame::TpmCommand;
//! use tpm2_service::{Action, TpmLocality, TpmOutcome, TpmService};
//!
//! async fn serve_one(
//!     service: &mut TpmService,
//!     frame: &[u8],
//!     mut execute: impl AsyncFnMut(
//!         TpmLocality, &TpmCommand, &mut [u8],
//!     ) -> io::Result<TpmOutcome>,
//!     mut write: impl AsyncFnMut(&[u8]) -> io::Result<usize>,
//! ) -> Result<(), Box<dyn std::error::Error>> {
//!     service.submit_command(frame)?;
//!     loop {
//!         match service.poll() {
//!             Action::Execute { id, locality, command, response } => {
//!                 let outcome = execute(locality, command, response).await?;
//!                 service.submit_outcome(id, outcome)?;
//!             }
//!             Action::WriteReply { id, bytes } => {
//!                 let n = write(bytes).await?;
//!                 if n == 0 {
//!                     return Err(io::Error::from(io::ErrorKind::WriteZero).into());
//!                 }
//!                 service.reply_written(id, n)?;
//!             }
//!             Action::Idle => return Ok(()),
//!             Action::Reset { .. } => return Err("unexpected host reset".into()),
//!         }
//!     }
//! }
//! ```
//!
//! [`TpmService::take_reply`] swaps the complete reply into a `Vec<u8>` and
//! returns the service to idle. The caller wipes the transferred reply and can
//! reuse the vector to avoid allocations. After a partial write, `take_reply`
//! fails until the write finishes or the operation is aborted.
//!
//! [`TpmService::abort`] wipes the pending buffers. External work and backend
//! changes remain, so drain or cancel them before reusing the backend or the
//! transport. An aborted partial write requires a new connection.
//!
//! # Serve a client
//!
//! [`TpmService::dispatch`] borrows the input frame, executes it with a
//! synchronous [`TpmBackend`] and leaves a validated reply, for example for
//! `tpm2_device::TpmResponder`:
//!
//! ```
//! use std::error::Error;
//! use tpm2_device::TpmResponder;
//! use tpm2_service::{Action, TpmBackend, TpmService, TpmServiceError};
//!
//! fn serve_one<B: TpmBackend>(
//!     client: &mut TpmResponder,
//!     service: &mut TpmService,
//!     backend: &mut B,
//! ) -> Result<(), Box<dyn Error + Send + Sync>>
//! where
//!     B::Error: Error + Send + Sync + 'static,
//! {
//!     service.dispatch(backend, client.recv_command()?)?;
//!     let Action::WriteReply { id, bytes } = service.poll() else {
//!         return Err(TpmServiceError::UnexpectedAction.into());
//!     };
//!     let len = bytes.len();
//!     client.send_response(bytes)?;
//!     service.reply_written(id, len)?;
//!     Ok(())
//! }
//! ```
//!
//! The service rejects invalid tags, unknown command codes and malformed
//! lengths. The backend checks authorization, decodes parameters and updates
//! the TPM state. It returns [`TpmOutcome::Written`] with the length of the
//! complete frame or [`TpmOutcome::Rejected`] with a response code, which
//! discards partial output. Malformed output returns
//! [`TpmServiceError::InvalidReply`]. [`DispatchError`] separates service
//! failures from backend failures, and neither exposes a partial reply.
//!
//! # Host-controlled reset
//!
//! [`TpmService::stop`] answers commands with `TPM_RC_INITIALIZE`.
//! [`TpmService::request_reset`] stops the service and schedules
//! [`Action::Reset`]. A successful [`TpmService::reset_complete`] restores
//! locality zero and resumes dispatch, while a failure or cancellation leaves
//! dispatch stopped. The backend decides between a cold start and resuming
//! saved state. Convert host locality values with [`TpmLocality::try_from`]
//! before calling [`TpmService::set_locality`].

#![no_std]
#![deny(clippy::all)]
#![deny(clippy::pedantic)]
#![deny(missing_docs)]

extern crate alloc;

#[cfg(feature = "in-process")]
pub mod in_process;
mod lifecycle;
#[cfg(all(target_os = "linux", feature = "qemu"))]
pub mod qemu;

pub use lifecycle::{
    Action, DispatchError, OperationId, TpmBackend, TpmLocality, TpmOutcome, TpmReset, TpmService,
    TpmServiceError,
};
