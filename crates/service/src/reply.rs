// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Jarkko Sakkinen

use std::{error::Error, fmt, ops::Deref};
use tpm2_protocol::{
    TpmError,
    constant::TPM_MAX_COMMAND_SIZE,
    data::{TpmRc, TpmRcBase, TpmSt},
    frame::{TPM_HEADER_SIZE, TpmResponse},
};
use zeroize::{Zeroize, Zeroizing};

/// The backend's result before wire validation.
#[derive(Clone, Copy, Debug)]
pub enum TpmOutcome {
    /// Number of bytes written to the response slice, including the header.
    Written(usize),
    /// Discard any partial output and send this TPM error instead.
    Rejected(TpmRc),
}

/// A host failure for which the adapter must not send a reply.
#[derive(Debug)]
pub enum TpmServiceError<E> {
    /// The backend could not complete execution.
    Backend(E),
    /// The backend produced an invalid response envelope.
    InvalidReply(TpmError),
}

impl<E: fmt::Display> fmt::Display for TpmServiceError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Backend(err) => write!(f, "TPM backend failed: {err}"),
            Self::InvalidReply(err) => write!(f, "invalid TPM reply: {err}"),
        }
    }
}

impl<E: Error + 'static> Error for TpmServiceError<E> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Backend(err) => Some(err),
            Self::InvalidReply(err) => Some(err),
        }
    }
}

/// A validated, read-only response borrowed from the service and wiped on drop.
pub struct TpmReply<'a>(&'a mut Zeroizing<Vec<u8>>);

impl<'a> TpmReply<'a> {
    pub(super) fn new(storage: &'a mut Zeroizing<Vec<u8>>) -> Self {
        if !storage.is_empty() {
            storage.zeroize();
        }
        Self(storage)
    }

    pub(super) fn buffer(&mut self) -> &mut [u8] {
        self.0.resize(TPM_MAX_COMMAND_SIZE, 0);
        self.0
    }

    #[cfg(feature = "in-process")]
    pub(super) fn into_pending(self) -> Zeroizing<Vec<u8>> {
        // A backend may have used the rest of the buffer as scratch space.
        self.0.spare_capacity_mut().zeroize();
        std::mem::take(self.0)
    }

    fn error_frame(rc: TpmRc) -> [u8; TPM_HEADER_SIZE as usize] {
        let tag = if rc.base() == TpmRcBase::BadTag {
            TpmSt::RspCommand
        } else {
            TpmSt::NoSessions
        };
        let mut frame = [0; TPM_HEADER_SIZE as usize];
        frame[..2].copy_from_slice(&tag.value().to_be_bytes());
        frame[2..6].copy_from_slice(&TPM_HEADER_SIZE.to_be_bytes());
        frame[6..].copy_from_slice(&rc.value().to_be_bytes());
        frame
    }

    pub(super) fn finish(self, outcome: TpmOutcome) -> Result<Self, TpmError> {
        match outcome {
            TpmOutcome::Written(len) => {
                if len > self.0.len() {
                    return Err(TpmError::BufferOverflow {
                        offset: 0,
                        needed: len,
                        available: self.0.len(),
                    });
                }
                self.0.truncate(len);
            }
            TpmOutcome::Rejected(rc) => {
                if rc.base() == TpmRcBase::Success {
                    return Err(TpmError::InvalidRc {
                        offset: 6,
                        value: 0,
                    });
                }
                self.0.zeroize();
                self.0.extend(Self::error_frame(rc));
            }
        }
        if *self == Self::error_frame(TpmRc::Fmt0(TpmRcBase::BadTag)) {
            return Ok(self);
        }
        let response = TpmResponse::cast(&self)?;
        let rc = response.rc()?;
        if rc.base() != TpmRcBase::Success {
            let tag = response.tag()?;
            if rc.base() == TpmRcBase::BadTag || tag != TpmSt::NoSessions {
                return Err(TpmError::InvalidTag {
                    offset: 0,
                    value: u64::from(tag.value()),
                });
            }
            if !response.body().is_empty() {
                return Err(TpmError::TrailingData {
                    offset: TPM_HEADER_SIZE as usize,
                    actual: response.body().len(),
                });
            }
        }
        Ok(self)
    }
}

impl Deref for TpmReply<'_> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.0
    }
}

impl Drop for TpmReply<'_> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}
