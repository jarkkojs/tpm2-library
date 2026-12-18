// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Jarkko Sakkinen

//! Connect a software TPM directly to a [`TpmDevice`](tpm2_device::TpmDevice).

extern crate std;

use crate::{Action, DispatchError, TpmBackend, TpmService, TpmServiceError};
use std::{boxed::Box, error::Error, io, vec::Vec};
use tpm2_device::{TpmDeviceError, TpmTransport};

/// A synchronous transport with room for one unread TPM reply.
pub struct InProcess<B> {
    service: TpmService,
    backend: B,
}

impl<B> InProcess<B> {
    /// Accept commands at locality zero without resetting the backend.
    #[must_use]
    pub fn new(backend: B) -> Self {
        Self {
            service: TpmService::new(),
            backend,
        }
    }

    /// Return the backend and discard any unread reply.
    pub fn into_inner(self) -> B {
        self.backend
    }
}

impl<B: TpmBackend> TpmTransport for InProcess<B>
where
    B::Error: Into<Box<dyn Error + Send + Sync>>,
{
    fn send(&mut self, frame: &[u8]) -> Result<(), TpmDeviceError> {
        self.service
            .dispatch(&mut self.backend, frame)
            .map(|_| ())
            .map_err(|error| match error {
                DispatchError::Backend(err) => TpmDeviceError::Io(io::Error::other(err)),
                DispatchError::Service(TpmServiceError::InvalidReply(err)) => {
                    TpmDeviceError::Unmarshal(err)
                }
                DispatchError::Service(err) => TpmDeviceError::Io(io::Error::other(err)),
            })
    }

    fn recv(&mut self, buf: &mut Vec<u8>) -> Result<(), TpmDeviceError> {
        let Action::WriteReply { id, .. } = self.service.poll() else {
            return Err(io::Error::other(TpmServiceError::UnexpectedAction).into());
        };
        self.service.take_reply(id, buf).map_err(io::Error::other)?;
        Ok(())
    }
}
