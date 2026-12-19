// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

mod event_log;

use crate::{
    cli::Task,
    command::{credential::Enrollment, quote::Nonce},
    io::{read_binary, read_public_file},
    pcr::PcrSelection,
    task::TaskContext,
};
use anyhow::{Result, ensure};
use argh::FromArgs;
use std::{io::Write, path::PathBuf};
use tpm2_protocol::{
    TpmSized, TpmUnmarshal,
    data::{Tpm2bAttest, TpmtSignature},
};

/// Verify a quote, nonce and PCR digest without a TPM.
#[derive(FromArgs, Debug)]
#[argh(subcommand, name = "verify", help_triggers("-h", "--help", "help"))]
pub struct Verify {
    /// enrollment file from create --enrollment
    #[argh(positional)]
    enrollment: PathBuf,
    /// expected nonce in hexadecimal (16 to 64 bytes)
    #[argh(option)]
    nonce: Nonce,
    /// expected PCR selection, e.g. sha256:0,2,7
    #[argh(option)]
    pcrs: PcrSelection,
    /// trusted reference file of concatenated PCR values
    #[argh(option)]
    expected: PathBuf,
    /// binary TCG EFI event log for PCRs 0 through 15
    #[argh(option)]
    event_log: Option<PathBuf>,
    /// binary quote file (default: standard input)
    #[argh(option, short = 'I')]
    input: Option<PathBuf>,
}

impl Task for Verify {
    fn is_local(&self) -> bool {
        true
    }

    fn run(&self, _: &mut TaskContext, _: &mut dyn Write, _: bool) -> Result<()> {
        let key = Enrollment::read(&self.enrollment)?.attestation_key()?;
        let values = read_public_file(&self.expected, self.pcrs.value_size()?)?;
        let quote = read_binary(
            self.input.as_deref(),
            Tpm2bAttest::SIZE + TpmtSignature::SIZE,
        )?;
        let (_, rest) = Tpm2bAttest::unmarshal(&quote)?;
        let message = &quote[2..quote.len() - rest.len()];
        let (signature, rest) = TpmtSignature::unmarshal(rest)?;
        ensure!(rest.is_empty(), "trailing quote data");
        key.verify_quote(message, &signature, &self.nonce, &self.pcrs, &values)?;
        if let Some(path) = &self.event_log {
            event_log::Replay::verify(path, &self.pcrs, &values)?;
        }
        Ok(())
    }
}
