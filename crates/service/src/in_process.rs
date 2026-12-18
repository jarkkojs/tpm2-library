// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Jarkko Sakkinen

//! Connect a software TPM directly to a [`TpmDevice`](tpm2_device::TpmDevice).

use crate::{TpmBackend, TpmService, TpmServiceError};
use std::{error::Error, io, mem};
use tpm2_device::{TpmDeviceError, TpmTransport};
use zeroize::{Zeroize, Zeroizing};

/// A synchronous transport with room for one unread TPM reply.
///
/// [`send`](TpmTransport::send) executes the command immediately. Read the
/// reply with [`recv`](TpmTransport::recv) before sending another command.
pub struct InProcess<B> {
    service: TpmService<B>,
    pending: Zeroizing<Vec<u8>>,
}

impl<B> InProcess<B> {
    /// Take ownership of the service without changing its locality or state.
    #[must_use]
    pub fn new(service: TpmService<B>) -> Self {
        Self {
            service,
            pending: Zeroizing::default(),
        }
    }

    /// Return the service and discard any unread reply.
    pub fn into_inner(self) -> TpmService<B> {
        self.service
    }
}

impl<B: TpmBackend> TpmTransport for InProcess<B>
where
    B::Error: Into<Box<dyn Error + Send + Sync>>,
{
    fn send(&mut self, frame: &[u8]) -> Result<(), TpmDeviceError> {
        if !self.pending.is_empty() {
            return Err(io::Error::other("unread TPM response").into());
        }
        let reply = self.service.execute(frame).map_err(|error| match error {
            TpmServiceError::Backend(err) => TpmDeviceError::Io(io::Error::other(err)),
            TpmServiceError::InvalidReply(err) => TpmDeviceError::Unmarshal(err),
        })?;
        self.pending = reply.into_pending();
        Ok(())
    }

    fn recv(&mut self, buf: &mut Vec<u8>) -> Result<(), TpmDeviceError> {
        if self.pending.is_empty() {
            return Err(io::Error::other("no pending TPM response").into());
        }
        buf.zeroize();
        mem::swap(buf, &mut self.pending);
        self.service.response = mem::take(&mut self.pending);
        Ok(())
    }
}
