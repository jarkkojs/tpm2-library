// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Jarkko Sakkinen

mod reply;

pub use reply::{TpmOutcome, TpmServiceError};

use alloc::vec::Vec;
use core::{error::Error, fmt};
use reply::Reply;
use tpm2_protocol::{
    TpmError,
    constant::TPM_MAX_COMMAND_SIZE,
    data::{TpmRc, TpmRcBase},
    frame::{TPM_HEADER_SIZE, TpmCommand},
};
use zeroize::{Zeroize, Zeroizing};

/// A standard TPM locality, from zero through four.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TpmLocality(u8);

impl TryFrom<u8> for TpmLocality {
    type Error = TpmRc;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0..=4 => Ok(Self(value)),
            _ => Err(TpmRc::Warn(TpmRcBase::Locality)),
        }
    }
}

impl From<TpmLocality> for u8 {
    fn from(locality: TpmLocality) -> Self {
        locality.0
    }
}

/// A TPM command implementation. The backend owns the TPM state.
pub trait TpmBackend {
    /// A host failure that prevents a complete reply.
    type Error;

    /// Write a complete frame into `response` and return its length, or
    /// return a TPM rejection for the service to marshal.
    /// The service validates the command envelope. The backend checks
    /// authorization and decodes command parameters.
    ///
    /// # Errors
    ///
    /// Return a host error if the reply must not be sent.
    fn execute(
        &mut self,
        locality: TpmLocality,
        command: &TpmCommand,
        response: &mut [u8],
    ) -> Result<TpmOutcome, Self::Error>;
}

/// Optional host control over TPM initialization.
pub trait TpmReset: TpmBackend {
    /// Reset the TPM according to its startup and resume policy.
    ///
    /// # Errors
    ///
    /// Return the TPM status to report to the host on failure.
    fn reset(&mut self) -> Result<(), TpmRc>;
}

/// Identifies one command or reset on a single [`TpmService`] instance.
/// The ID stays the same through all writes of the command's reply.
/// IDs from different instances are not interchangeable and may compare equal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OperationId(u64);

/// Work for the caller. Polling performs no I/O.
#[must_use]
pub enum Action<'a> {
    /// Accept a command or a host operation.
    Idle,
    /// Execute once and report the result with [`TpmService::submit_outcome`].
    Execute {
        /// Pass this ID back with the backend outcome.
        id: OperationId,
        /// Locality selected before submission.
        locality: TpmLocality,
        /// Validated command envelope.
        command: &'a TpmCommand,
        /// Bounded storage for the complete wire reply.
        response: &'a mut [u8],
    },
    /// Reset the backend and call [`TpmService::reset_complete`].
    Reset {
        /// Pass this ID back with the reset result.
        id: OperationId,
    },
    /// Write the remaining bytes and call [`TpmService::reply_written`].
    WriteReply {
        /// The command that produced this reply.
        id: OperationId,
        /// Unacknowledged bytes of the validated reply.
        bytes: &'a [u8],
    },
}

enum Mode {
    Running(TpmLocality),
    Stopped,
}

enum Phase {
    Idle,
    Command(TpmLocality),
    Execute(TpmLocality),
    Reset,
    WriteReply(usize),
}

impl Phase {
    fn poll<'a>(&mut self, id: OperationId, frame: &'a [u8], reply: &'a mut Reply) -> Action<'a> {
        let locality = match *self {
            Self::Idle => return Action::Idle,
            Self::Reset => return Action::Reset { id },
            Self::WriteReply(offset) => {
                return Action::WriteReply {
                    id,
                    bytes: &reply.bytes()[offset..],
                };
            }
            Self::Command(locality) | Self::Execute(locality) => locality,
        };
        match TpmCommand::cast(frame) {
            Ok(command) => {
                *self = Self::Execute(locality);
                Action::Execute {
                    id,
                    locality,
                    command,
                    response: reply.buffer(),
                }
            }
            Err(err) => {
                let rc = match err {
                    TpmError::InvalidTag { .. } => TpmRcBase::BadTag,
                    TpmError::InvalidCc { .. } => TpmRcBase::CommandCode,
                    _ => TpmRcBase::CommandSize,
                };
                reply.reject(TpmRc::Fmt0(rc));
                *self = Self::WriteReply(0);
                Action::WriteReply {
                    id,
                    bytes: reply.bytes(),
                }
            }
        }
    }
}

/// One caller-driven TPM endpoint with room for one outstanding operation.
pub struct TpmService {
    mode: Mode,
    phase: Phase,
    id: OperationId,
    command: Zeroizing<Vec<u8>>,
    reply: Reply,
}

impl Default for TpmService {
    fn default() -> Self {
        Self::new()
    }
}

impl TpmService {
    /// Start at locality zero without requesting a backend reset.
    #[must_use]
    pub fn new() -> Self {
        Self {
            mode: Mode::Running(TpmLocality::default()),
            phase: Phase::Idle,
            id: OperationId(0),
            command: Zeroizing::new(Vec::with_capacity(TPM_MAX_COMMAND_SIZE)),
            reply: Reply::new(),
        }
    }

    fn ensure_idle(&self) -> Result<(), TpmServiceError> {
        match self.phase {
            Phase::Idle => Ok(()),
            _ => Err(TpmServiceError::Busy),
        }
    }

    fn start_operation(&mut self) -> Result<(), TpmServiceError> {
        self.ensure_idle()?;
        let Some(next) = self.id.0.checked_add(1) else {
            return Err(TpmServiceError::IdExhausted);
        };
        self.id = OperationId(next);
        Ok(())
    }

    fn ensure_current(&self, id: OperationId) -> Result<(), TpmServiceError> {
        if id != self.id || matches!(self.phase, Phase::Idle) {
            return Err(TpmServiceError::StaleOperation);
        }
        Ok(())
    }

    /// Select the locality for subsequent commands. Reset restores locality zero.
    ///
    /// # Errors
    /// Returns [`TpmServiceError::Busy`] during an operation.
    pub fn set_locality(&mut self, locality: TpmLocality) -> Result<(), TpmServiceError> {
        self.ensure_idle()?;
        if let Mode::Running(current) = &mut self.mode {
            *current = locality;
        }
        Ok(())
    }

    /// Reject commands until a reset succeeds.
    ///
    /// # Errors
    /// Returns [`TpmServiceError::Busy`] during an operation.
    pub fn stop(&mut self) -> Result<(), TpmServiceError> {
        self.ensure_idle()?;
        self.mode = Mode::Stopped;
        Ok(())
    }

    /// Stop dispatch and request a backend reset.
    ///
    /// # Errors
    /// Returns [`TpmServiceError::Busy`] or [`TpmServiceError::IdExhausted`]
    /// without stopping the service if a new reset cannot start.
    pub fn request_reset(&mut self) -> Result<OperationId, TpmServiceError> {
        self.start_operation()?;
        self.mode = Mode::Stopped;
        self.phase = Phase::Reset;
        Ok(self.id)
    }

    /// Report a host reset. Failure leaves dispatch stopped.
    ///
    /// # Errors
    /// Rejects a stale ID or an operation that is not a reset.
    pub fn reset_complete(
        &mut self,
        id: OperationId,
        result: Result<(), TpmRc>,
    ) -> Result<(), TpmServiceError> {
        self.ensure_current(id)?;
        if !matches!(self.phase, Phase::Reset) {
            return Err(TpmServiceError::UnexpectedAction);
        }
        if result.is_ok() {
            self.mode = Mode::Running(TpmLocality::default());
        }
        self.phase = Phase::Idle;
        Ok(())
    }

    /// Submit one complete frame. The input may be reused immediately.
    /// Invalid frames and stopped endpoints produce TPM replies, not host errors.
    ///
    /// # Errors
    /// Returns [`TpmServiceError::Busy`] while work is pending or
    /// [`TpmServiceError::IdExhausted`] if no new ID is available.
    pub fn submit_command(&mut self, frame: &[u8]) -> Result<OperationId, TpmServiceError> {
        self.begin(frame.len())?;
        if matches!(self.phase, Phase::Command(_)) {
            self.command.extend_from_slice(frame);
        }
        Ok(self.id)
    }

    /// Queue `TPM_RC_COMMAND_SIZE` when the transport detects an invalid
    /// frame length before it can submit a complete command.
    ///
    /// # Errors
    /// Returns [`TpmServiceError::Busy`] or [`TpmServiceError::IdExhausted`]
    /// without disturbing pending work.
    pub fn reject_frame(&mut self) -> Result<OperationId, TpmServiceError> {
        self.start_operation()?;
        self.reject(TpmRcBase::CommandSize);
        Ok(self.id)
    }

    fn begin(&mut self, len: usize) -> Result<(), TpmServiceError> {
        self.start_operation()?;
        if !(TPM_HEADER_SIZE as usize..=TPM_MAX_COMMAND_SIZE).contains(&len) {
            self.reject(TpmRcBase::CommandSize);
        } else if let Mode::Running(locality) = self.mode {
            self.phase = Phase::Command(locality);
        } else {
            self.reject(TpmRcBase::Initialize);
        }
        Ok(())
    }

    fn reject(&mut self, rc: TpmRcBase) {
        self.reply.reject(TpmRc::Fmt0(rc));
        self.phase = Phase::WriteReply(0);
    }

    /// Return the outstanding action until its completion is reported.
    /// Repeated polls never consume reply bytes or run backend code.
    pub fn poll(&mut self) -> Action<'_> {
        self.phase.poll(self.id, &self.command, &mut self.reply)
    }

    /// Validate the backend result before making a reply available.
    ///
    /// # Errors
    /// Rejects stale or out-of-order completions without modifying the service.
    /// Invalid output is wiped and returns [`TpmServiceError::InvalidReply`]
    /// with the service idle.
    pub fn submit_outcome(
        &mut self,
        id: OperationId,
        outcome: TpmOutcome,
    ) -> Result<(), TpmServiceError> {
        self.ensure_current(id)?;
        if !matches!(self.phase, Phase::Execute(_)) {
            return Err(TpmServiceError::UnexpectedAction);
        }
        if let Err(err) = self.reply.finish(outcome) {
            self.clear_operation();
            return Err(TpmServiceError::InvalidReply(err));
        }
        self.clear_command();
        self.phase = Phase::WriteReply(0);
        Ok(())
    }

    /// Acknowledge a partial or complete write. Zero leaves the reply pending.
    ///
    /// # Errors
    /// Rejects a stale ID, missing reply or excessive count without advancing.
    pub fn reply_written(&mut self, id: OperationId, count: usize) -> Result<(), TpmServiceError> {
        self.ensure_current(id)?;
        let Phase::WriteReply(offset) = &mut self.phase else {
            return Err(TpmServiceError::UnexpectedAction);
        };
        if count > self.reply.bytes().len() - *offset {
            return Err(TpmServiceError::InvalidProgress);
        }
        *offset += count;
        if *offset == self.reply.bytes().len() {
            self.clear_operation();
        }
        Ok(())
    }

    /// Take ownership of a complete unread reply instead of calling
    /// [`Self::reply_written`]. The service wipes and reuses the previous
    /// allocation of `buf`, growing it if necessary. The caller is responsible
    /// for wiping the returned bytes.
    ///
    /// # Errors
    /// Rejects a stale ID, missing reply or partially acknowledged reply
    /// without changing `buf` or the service.
    pub fn take_reply(
        &mut self,
        id: OperationId,
        buf: &mut Vec<u8>,
    ) -> Result<(), TpmServiceError> {
        self.ensure_current(id)?;
        if !matches!(self.phase, Phase::WriteReply(0)) {
            return Err(TpmServiceError::UnexpectedAction);
        }
        self.reply.transfer(buf);
        self.clear_command();
        self.phase = Phase::Idle;
        Ok(())
    }

    /// Discard this operation and wipe both buffers. A cancelled reset stays
    /// stopped. This does not cancel external work or undo backend effects.
    ///
    /// # Errors
    /// Returns [`TpmServiceError::StaleOperation`] if `id` is no longer active.
    pub fn abort(&mut self, id: OperationId) -> Result<(), TpmServiceError> {
        self.ensure_current(id)?;
        self.clear_operation();
        Ok(())
    }

    fn clear_operation(&mut self) {
        self.clear_command();
        self.reply.clear();
        self.phase = Phase::Idle;
    }

    fn clear_command(&mut self) {
        self.command.as_mut_slice().zeroize();
        self.command.clear();
    }

    /// Run one synchronous command, leaving its validated reply for `poll`.
    ///
    /// # Errors
    /// Reports backpressure, ID exhaustion, a backend failure or an invalid reply.
    pub fn dispatch<B: TpmBackend>(
        &mut self,
        backend: &mut B,
        frame: &[u8],
    ) -> Result<OperationId, DispatchError<B::Error>> {
        self.begin(frame.len()).map_err(DispatchError::Service)?;
        if let Action::Execute {
            id,
            locality,
            command,
            response,
        } = self.phase.poll(self.id, frame, &mut self.reply)
        {
            let outcome = backend
                .execute(locality, command, response)
                .map_err(|err| {
                    self.clear_operation();
                    DispatchError::Backend(err)
                })?;
            self.submit_outcome(id, outcome)
                .map_err(DispatchError::Service)?;
        }
        Ok(self.id)
    }
}

/// Failure of synchronous command dispatch.
#[derive(Debug)]
pub enum DispatchError<E> {
    /// The backend failed before producing a reply.
    Backend(E),
    /// The service could not start the command or validate the reply.
    Service(TpmServiceError),
}

impl<E: fmt::Display> fmt::Display for DispatchError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Backend(err) => write!(f, "TPM backend failed: {err}"),
            Self::Service(err) => err.fmt(f),
        }
    }
}

impl<E: Error + 'static> Error for DispatchError<E> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Backend(err) => Some(err),
            Self::Service(err) => Some(err),
        }
    }
}
