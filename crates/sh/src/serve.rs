// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use crate::{TEARDOWN, emulator::PersistentEmulator};
use anyhow::{Context, Result};
use argh::FromArgs;
use std::path::{Path, PathBuf};
use tpm2_service::{TpmService, qemu::Qemu};

#[derive(FromArgs, Debug)]
#[argh(
    subcommand,
    name = "serve",
    description = "Serve a TPM 2.0 emulator",
    help_triggers("-h", "--help", "help")
)]
pub struct Serve {
    #[argh(option, short = 's', description = "path for the QEMU control socket")]
    socket: PathBuf,
    #[argh(switch, description = "issue Startup(CLEAR) on cold boot")]
    startup_clear: bool,
}

impl Serve {
    pub(crate) fn run(&self, directory: &Path) -> Result<()> {
        let emulator = PersistentEmulator::open(directory, self.startup_clear)
            .with_context(|| format!("cannot open emulator state in {}", directory.display()))?;
        Qemu::serve(&self.socket, &mut TpmService::new(emulator), &TEARDOWN)
            .with_context(|| format!("cannot serve QEMU on {}", self.socket.display()))
    }
}
