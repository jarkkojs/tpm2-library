// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

#![allow(clippy::doc_markdown)]

use crate::{
    command::{
        Algorithm, Create, CreatePrimary, Delete, Evict, Extend, Import, Load, Memory, PcrEvent,
        Policy, Random, ResetLock, ReturnCode, Seal, Unseal, common::parse_auth,
    },
    task::{Auth, TaskState},
};
use anyhow::Result;
use argh::FromArgs;
use std::{io::Write, path::PathBuf};
use strum::{Display, EnumString};
use tpm2_protocol::{basic::TpmHandle, data::TpmRh};

/// A subcommand of the main CLI application.
pub trait Task {
    /// Runs a command.
    ///
    /// # Errors
    ///
    /// Returns an error if the execution fails.
    fn run(&self, job: &mut TaskState, writer: &mut dyn Write, is_tty: bool) -> Result<()>;

    /// Validates command-line arguments before opening a TPM device.
    ///
    /// # Errors
    ///
    /// Returns an error if argument validation fails.
    fn validate(&self) -> Result<()> {
        Ok(())
    }

    /// Returns `true` if the command can be run without a TPM device.
    #[must_use]
    fn is_local(&self) -> bool {
        false
    }
}

/// Authorization entries parsed from one `--auth` argument.
#[derive(Debug, Clone)]
pub struct AuthEntries(pub Vec<(TpmHandle, Auth)>);

fn parse_auth_entries(s: &str) -> Result<AuthEntries, String> {
    let entries: Result<Vec<_>, _> = s
        .split(',')
        .filter(|entry| !entry.trim().is_empty())
        .map(parse_auth)
        .collect();

    let entries = entries?;
    if entries.is_empty() {
        Err("expected <handle>:<hex> or <handle>:hmac:<hex>".to_string())
    } else {
        Ok(AuthEntries(entries))
    }
}

/// TPM 2.0 command-line interface.
#[derive(FromArgs, Debug)]
#[argh(
    description = "TPM 2.0 command-line interface",
    usage = "[-d <device>] [--vtpm <cache>] [-A <auth...>] [-V] <command> [<args>]",
    help_triggers("-h", "--help", "help")
)]
pub struct TopLevel {
    /// device file (default: /dev/tpmrm0)
    #[argh(option, short = 'd', default = "PathBuf::from(\"/dev/tpmrm0\")")]
    pub device: PathBuf,

    /// save object contexts in this directory between commands
    #[argh(option)]
    pub vtpm: Option<PathBuf>,

    /// authorization entries: handle:hex or handle:hmac:hex
    #[argh(option, short = 'A', long = "auth", from_str_fn(parse_auth_entries))]
    pub auth: Vec<AuthEntries>,

    /// print version information
    #[argh(switch, short = 'V')]
    pub version: bool,

    /// command to execute
    #[argh(subcommand)]
    pub command: Option<Command>,
}

impl TopLevel {
    /// Returns flattened authorization entries.
    #[must_use]
    pub fn auth_entries(&self) -> Vec<(TpmHandle, Auth)> {
        self.auth
            .iter()
            .flat_map(|entries| entries.0.iter().cloned())
            .collect()
    }
}

#[derive(FromArgs, Debug)]
#[argh(subcommand)]
pub enum Command {
    Algorithm(Algorithm),
    Create(Create),
    CreatePrimary(CreatePrimary),
    Delete(Delete),
    Evict(Evict),
    Extend(Extend),
    Import(Import),
    Load(Load),
    Memory(Memory),
    PcrEvent(PcrEvent),
    Policy(Policy),
    Random(Random),
    ReturnCode(ReturnCode),
    ResetLock(ResetLock),
    Seal(Seal),
    #[cfg(feature = "selftest")]
    Selftest(crate::selftest::Selftest),
    Unseal(Unseal),
}

impl Command {
    pub(crate) fn dispatch(&self, run: impl FnOnce(&dyn Task) -> Result<()>) -> Result<()> {
        let task: &dyn Task = match self {
            Self::Algorithm(cmd) => cmd,
            Self::Create(cmd) => cmd,
            Self::CreatePrimary(cmd) => cmd,
            Self::Delete(cmd) => cmd,
            Self::Evict(cmd) => cmd,
            Self::Extend(cmd) => cmd,
            Self::Import(cmd) => cmd,
            Self::Load(cmd) => cmd,
            Self::Memory(cmd) => cmd,
            Self::PcrEvent(cmd) => cmd,
            Self::Policy(cmd) => cmd,
            Self::Random(cmd) => cmd,
            Self::ReturnCode(cmd) => cmd,
            Self::ResetLock(cmd) => cmd,
            Self::Seal(cmd) => cmd,
            #[cfg(feature = "selftest")]
            Self::Selftest(_) => {
                return Err(anyhow::anyhow!("invalid input: selftest cannot be nested"));
            }
            Self::Unseal(cmd) => cmd,
        };
        task.validate()?;
        run(task)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Display, EnumString)]
#[strum(serialize_all = "kebab-case")]
pub enum Hierarchy {
    #[default]
    Owner,
    Platform,
    Endorsement,
    Null,
}

impl From<Hierarchy> for TpmRh {
    fn from(h: Hierarchy) -> Self {
        match h {
            Hierarchy::Owner => TpmRh::Owner,
            Hierarchy::Platform => TpmRh::Platform,
            Hierarchy::Endorsement => TpmRh::Endorsement,
            Hierarchy::Null => TpmRh::Null,
        }
    }
}
