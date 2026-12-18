// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Jarkko Sakkinen

//! Serve TPM 2.0 commands independently of the host transport.
//!
//! Wrap a [`TpmBackend`] in a [`TpmService`]. The host supplies complete
//! commands and selects the locality. Only backends implementing [`TpmReset`]
//! expose host-controlled initialization. TPM rejections are replies, not
//! transport failures.

#![deny(clippy::all)]
#![deny(clippy::pedantic)]

#[cfg(feature = "in-process")]
pub mod in_process;
#[cfg(all(target_os = "linux", feature = "qemu"))]
pub mod qemu;

mod reply;

pub use reply::{TpmOutcome, TpmReply, TpmServiceError};

use tpm2_protocol::{
    TpmError,
    constant::TPM_MAX_COMMAND_SIZE,
    data::{TpmRc, TpmRcBase},
    frame::{TPM_HEADER_SIZE, TpmCommand},
};
use zeroize::Zeroizing;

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

/// One command endpoint with its own locality and reusable response storage.
pub struct TpmService<B> {
    backend: B,
    locality: TpmLocality,
    stopped: bool,
    response: Zeroizing<Vec<u8>>,
}

impl<B: TpmBackend> TpmService<B> {
    /// Accept commands at locality zero without resetting the backend.
    pub fn new(backend: B) -> Self {
        Self {
            backend,
            locality: TpmLocality::default(),
            stopped: false,
            response: Zeroizing::new(Vec::with_capacity(TPM_MAX_COMMAND_SIZE)),
        }
    }

    /// Return the backend and release the service's response storage.
    pub fn into_inner(self) -> B {
        self.backend
    }

    /// Select the locality for subsequent commands.
    pub fn set_locality(&mut self, locality: TpmLocality) {
        self.locality = locality;
    }

    /// Reject a request before dispatch, for example on a framing error.
    ///
    /// # Errors
    ///
    /// Returns an error if `rc` does not encode a TPM rejection.
    pub fn reject(&mut self, rc: TpmRc) -> Result<TpmReply<'_>, TpmError> {
        TpmReply::new(&mut self.response).finish(TpmOutcome::Rejected(rc))
    }

    /// Dispatch one command and borrow its reply, including TPM rejections.
    /// Malformed envelopes produce TPM rejections without calling the backend.
    ///
    /// # Errors
    ///
    /// Returns a backend failure or an invalid reply without exposing any bytes.
    pub fn execute(&mut self, command: &[u8]) -> Result<TpmReply<'_>, TpmServiceError<B::Error>> {
        let command = if !(TPM_HEADER_SIZE as usize..=TPM_MAX_COMMAND_SIZE).contains(&command.len())
        {
            Err(TpmRcBase::CommandSize)
        } else if self.stopped {
            Err(TpmRcBase::Initialize)
        } else {
            TpmCommand::cast(command).map_err(|err| match err {
                TpmError::InvalidTag { .. } => TpmRcBase::BadTag,
                TpmError::InvalidCc { .. } => TpmRcBase::CommandCode,
                _ => TpmRcBase::CommandSize,
            })
        };

        let mut reply = TpmReply::new(&mut self.response);
        let outcome = match command {
            Ok(cmd) => self
                .backend
                .execute(self.locality, cmd, reply.buffer())
                .map_err(TpmServiceError::Backend)?,
            Err(rc) => TpmOutcome::Rejected(TpmRc::Fmt0(rc)),
        };
        reply.finish(outcome).map_err(TpmServiceError::InvalidReply)
    }
}

impl<B: TpmReset> TpmService<B> {
    /// Reject commands until the next successful reset.
    pub fn stop(&mut self) {
        self.stopped = true;
    }

    /// Reset the backend and resume dispatch at locality zero.
    ///
    /// # Errors
    ///
    /// A failed reset leaves dispatch stopped and returns the backend status.
    pub fn reset(&mut self) -> Result<(), TpmRc> {
        self.stop();
        self.backend.reset()?;
        self.locality = TpmLocality::default();
        self.stopped = false;
        Ok(())
    }
}
