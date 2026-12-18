// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Jarkko Sakkinen

use alloc::vec::Vec;
use core::{error::Error, fmt, mem};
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

/// A lifecycle violation or an invalid backend response.
#[derive(Debug)]
pub enum TpmServiceError {
    /// A command, reply or reset is still pending.
    Busy,
    /// The operation has finished, was aborted, or was superseded.
    StaleOperation,
    /// All operation IDs on this service have been issued.
    IdExhausted,
    /// The completion does not match the pending action.
    UnexpectedAction,
    /// The caller acknowledged more bytes than were offered.
    InvalidProgress,
    /// The backend produced an invalid response envelope.
    InvalidReply(TpmError),
}

impl fmt::Display for TpmServiceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Busy => f.write_str("TPM service busy"),
            Self::StaleOperation => f.write_str("stale TPM operation"),
            Self::IdExhausted => f.write_str("TPM operation IDs exhausted"),
            Self::UnexpectedAction => f.write_str("unexpected TPM service completion"),
            Self::InvalidProgress => f.write_str("write exceeds pending TPM reply"),
            Self::InvalidReply(err) => write!(f, "invalid TPM reply: {err}"),
        }
    }
}

impl Error for TpmServiceError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidReply(err) => Some(err),
            _ => None,
        }
    }
}

pub(super) struct Reply(Zeroizing<Vec<u8>>);

impl Reply {
    pub(super) fn new() -> Self {
        Self(Zeroizing::new(Vec::with_capacity(TPM_MAX_COMMAND_SIZE)))
    }

    pub(super) fn bytes(&self) -> &[u8] {
        &self.0
    }

    pub(super) fn clear(&mut self) {
        self.0.zeroize();
    }

    pub(super) fn transfer(&mut self, buf: &mut Vec<u8>) {
        buf.zeroize();
        buf.reserve(TPM_MAX_COMMAND_SIZE);
        self.0.spare_capacity_mut().zeroize();
        mem::swap(buf, &mut self.0);
    }

    pub(super) fn buffer(&mut self) -> &mut [u8] {
        self.0.resize(TPM_MAX_COMMAND_SIZE, 0);
        &mut self.0
    }

    pub(super) fn reject(&mut self, rc: TpmRc) {
        self.0.zeroize();
        self.0.extend(Self::error_frame(rc));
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

    pub(super) fn finish(&mut self, outcome: TpmOutcome) -> Result<(), TpmError> {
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
                self.reject(rc);
            }
        }
        if self.0.as_slice() == Self::error_frame(TpmRc::Fmt0(TpmRcBase::BadTag)) {
            return Ok(());
        }
        let response = TpmResponse::cast(&self.0)?;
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
        Ok(())
    }
}
