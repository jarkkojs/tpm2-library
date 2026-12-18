// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Jarkko Sakkinen

//! Serve TPM 2.0 commands to a client or a virtual machine.
//!
//! A TPM software stack can implement [`TpmService`] without giving a client
//! control over device initialization. The caller supplies the locality, a
//! command frame, and an empty [`ResponseBuffer`]. A TPM rejection goes in
//! the reply. A Rust error means the service cannot send a complete reply.
//!
//! A software TPM can also implement [`TpmBackend`] to handle host resets.
//! On Linux, the `qemu` feature adds `Qemu::serve` for a Unix socket path and
//! `Qemu::from_stream` for an existing control connection. The service owns
//! the sockets; the backend owns the TPM state.

#![deny(clippy::all)]
#![deny(clippy::pedantic)]

#[cfg(all(target_os = "linux", feature = "qemu"))]
mod qemu;
#[cfg(all(target_os = "linux", feature = "qemu"))]
pub use qemu::{Qemu, QemuError};

use tpm2_protocol::data::{TpmRc, TpmRcBase, TpmSt};
use zeroize::{Zeroize, Zeroizing};

/// Response storage wiped on drop. Clear sensitive bytes before reuse.
/// The QEMU interface wipes its buffers between commands.
pub type ResponseBuffer = Zeroizing<Vec<u8>>;

/// A command endpoint, such as a TPM software stack serving a client.
///
/// The caller selects the locality and controls access to the service.
pub trait TpmService {
    /// A host failure that prevents a reply, not a TPM return code.
    type Error: Into<Box<dyn std::error::Error + Send + Sync>>;

    /// Execute one complete command at `locality` (0 through 4).
    ///
    /// Write one complete response, including any TPM error, to the initially
    /// empty `response`. The host retains both buffers. Use [`error_response`]
    /// for a TPM rejection that has no response parameters.
    ///
    /// # Errors
    ///
    /// Return [`Self::Error`] to terminate the connection without sending a
    /// response, for example if a persistent state update failed.
    fn execute(
        &mut self,
        locality: u8,
        command: &[u8],
        response: &mut ResponseBuffer,
    ) -> Result<(), Self::Error>;
}

/// A TPM whose lifecycle is controlled by the host, as required by QEMU.
pub trait TpmBackend: TpmService {
    /// Reset the TPM according to its startup and resume policy.
    ///
    /// # Errors
    ///
    /// Return the [`TpmRc`] to report to the host if initialization fails.
    /// QEMU commands are not dispatched until a reset succeeds.
    fn reset(&mut self) -> Result<(), TpmRc>;
}

/// Replace `response` with the ten-byte TPM error frame for `rc`.
pub fn error_response(rc: TpmRc, response: &mut ResponseBuffer) {
    let tag = if rc.base() == TpmRcBase::BadTag {
        TpmSt::RspCommand
    } else {
        TpmSt::NoSessions
    };
    response.zeroize();
    response.extend(tag.value().to_be_bytes());
    response.extend(10_u32.to_be_bytes());
    response.extend(rc.value().to_be_bytes());
}
