// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Jarkko Sakkinen

//! Serve TPM 2.0 commands independently of the host transport.
//!
//! Submit a complete frame to [`TpmService`] and drive [`Action`]s with
//! [`TpmService::poll`]. The caller owns all I/O and backend execution.
//! [`TpmService::dispatch`] drives a synchronous [`TpmBackend`] instead.

#![deny(clippy::all)]
#![deny(clippy::pedantic)]

#[cfg(feature = "in-process")]
pub mod in_process;
mod lifecycle;
#[cfg(all(target_os = "linux", feature = "qemu"))]
pub mod qemu;

pub use lifecycle::{
    Action, DispatchError, OperationId, TpmBackend, TpmLocality, TpmOutcome, TpmReset, TpmService,
    TpmServiceError,
};
