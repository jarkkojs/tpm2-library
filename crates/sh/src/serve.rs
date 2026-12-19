// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use crate::{TEARDOWN, emulator::PersistentEmulator};
use anyhow::{Context, Result};
use argh::FromArgs;
use std::path::PathBuf;
use tpm2_service::qemu::Qemu;

/// Serve a TPM 2.0 emulator to one QEMU guest.
#[derive(FromArgs, Debug)]
#[argh(subcommand, name = "serve", help_triggers("-h", "--help", "help"))]
pub struct Serve {
    /// directory for the persistent emulator state
    #[argh(option, arg_name = "directory")]
    state: PathBuf,
    /// path for the QEMU control socket
    #[argh(option, short = 's', arg_name = "path")]
    socket: PathBuf,
    /// issue Startup(CLEAR) on cold boot
    #[argh(switch)]
    startup_clear: bool,
}

impl Serve {
    pub(crate) fn run(&self) -> Result<()> {
        let directory = &self.state;
        anyhow::ensure!(
            !directory.as_os_str().is_empty(),
            "invalid input: empty --state directory"
        );
        let mut emulator = PersistentEmulator::open(directory, self.startup_clear)
            .with_context(|| format!("cannot open emulator state in {}", directory.display()))?;
        Qemu::serve(&self.socket, &mut emulator, &TEARDOWN)
            .with_context(|| format!("cannot serve QEMU on {}", self.socket.display()))
    }
}
