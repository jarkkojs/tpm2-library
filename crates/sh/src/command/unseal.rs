// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2025 Opinsys Oy

use crate::{cli::Task, task::TaskState};
use anyhow::{Result, anyhow};
use argh::FromArgs;
use std::path::PathBuf;
use tpm2_device::with_device;
use tpm2_protocol::{
    basic::TpmUint32,
    data::TpmCc,
    frame::{TpmUnsealCommand, TpmUnsealResponse},
};

/// Read data from a sealed object.
#[derive(FromArgs, Debug)]
#[argh(subcommand, name = "unseal", help_triggers("-h", "--help", "help"))]
pub struct Unseal {
    /// object handle (eight hexadecimal digits)
    #[argh(positional)]
    pub handle: crate::handle::Handle,

    /// binary output file (default: hexadecimal on standard output)
    #[argh(option, short = 'O')]
    pub output: Option<PathBuf>,
}

impl Task for Unseal {
    fn run(
        &self,
        task_state: &mut TaskState,
        writer: &mut dyn std::io::Write,
        _is_tty: bool,
    ) -> Result<()> {
        let handle = self
            .handle
            .require_value()
            .map_err(|_| anyhow!("handle pattern not allowed: {}", self.handle))?;

        with_device(task_state.device.clone().as_ref(), |device| {
            let (item_handle, _, auth) =
                task_state.resolve_auth(device, TpmUint32::new(handle), TpmCc::Unseal)?;

            let unseal_cmd = TpmUnsealCommand {
                handles: [item_handle],
            };

            let resp = task_state.execute(device, &unseal_cmd, Some(&auth))?;
            let out_data = resp.unmarshal::<TpmUnsealResponse>()?.out_data;

            if let Some(path) = &self.output {
                #[cfg(unix)]
                std::fs::write(path, out_data.as_ref())?;
                #[cfg(windows)]
                std::io::Write::write_all(
                    &mut crate::io::create_private(path)?,
                    out_data.as_ref(),
                )?;
            } else {
                writeln!(writer, "{}", hex::encode(out_data.as_ref()))?;
            }

            Ok(())
        })
    }
}
