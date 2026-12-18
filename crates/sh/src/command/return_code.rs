// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2024-2025 Jarkko Sakkinen
// Copyright (c) 2025 Opinsys Oy

use crate::{cli::Task, io::parse_u32, task::TaskContext};
use anyhow::Result;
use argh::FromArgs;
use tpm2_protocol::data::TpmRc;

fn parse_rc(rc_str: &str) -> Result<TpmRc, String> {
    let rc_u32 = parse_u32(rc_str).map_err(|_| "malformed value".to_string())?;
    TpmRc::try_from(rc_u32).map_err(|_| "unknown discriminant".to_string())
}

/// Decode a TPM return code.
#[derive(FromArgs, Debug)]
#[argh(
    subcommand,
    name = "return-code",
    help_triggers("-h", "--help", "help")
)]
pub struct ReturnCode {
    /// return code in decimal or 0x-prefixed hexadecimal
    #[argh(positional, from_str_fn(parse_rc))]
    pub rc: TpmRc,
}

impl Task for ReturnCode {
    fn run(
        &self,
        _context: &mut TaskContext,
        writer: &mut dyn std::io::Write,
        _is_tty: bool,
    ) -> Result<()> {
        writeln!(writer, "{}", self.rc)?;
        Ok(())
    }

    fn is_local(&self) -> bool {
        true
    }
}
