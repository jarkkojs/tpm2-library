// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use crate::{
    cli::{Hierarchy, Task},
    error::device_err,
    task::{Auth, TaskState},
};
use anyhow::{Result, bail, ensure};
use argh::FromArgs;
use std::{
    fs::OpenOptions, io::Write, num::NonZeroU16, os::unix::fs::OpenOptionsExt, path::PathBuf,
};
use tpm2_device::with_device;
use tpm2_protocol::data::TpmRh;
use zeroize::Zeroizing;

/// Read random bytes from the TPM.
#[derive(FromArgs, Debug)]
#[argh(subcommand, name = "random", help_triggers("-h", "--help", "help"))]
pub struct Random {
    /// number of bytes (1 to 65535)
    #[argh(positional)]
    count: NonZeroU16,

    /// bind an encrypted HMAC session to owner, endorsement or platform
    #[argh(option)]
    bind: Option<Hierarchy>,

    /// new binary output file (default: hexadecimal on standard output)
    #[argh(option, short = 'O')]
    output: Option<PathBuf>,
}

impl Task for Random {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.bind != Some(Hierarchy::Null),
            "cannot bind to the null hierarchy"
        );
        Ok(())
    }

    fn run(&self, state: &mut TaskState, writer: &mut dyn Write, _: bool) -> Result<()> {
        let bind = if let Some(hierarchy) = self.bind {
            let rh = TpmRh::from(hierarchy);
            let Some(Auth::Hmac(auth)) = state.auth_map.get(&(rh as u32).into()) else {
                bail!(
                    "--bind {hierarchy} requires -A {hierarchy}:hmac:<hex> or equivalent TPM2SH_AUTH"
                );
            };
            Some((rh, auth))
        } else {
            None
        };
        let mut bytes = Zeroizing::new(vec![0; usize::from(self.count.get())]);
        with_device(state.device.as_ref(), |device| {
            device.get_random(&mut bytes, bind)
        })
        .map_err(device_err)?;
        if let Some(path) = &self.output {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)?;
            file.write_all(&bytes)?;
        } else {
            let hex = Zeroizing::new(hex::encode(&*bytes));
            writeln!(writer, "{}", hex.as_str())?;
        }
        Ok(())
    }
}
