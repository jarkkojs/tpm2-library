// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Model-based self-test on the configured TPM device.
//!
//! Cases run seeded sequences of shell commands and compare their outcomes
//! with a model of key files, loaded objects, PCR 16 and kernel trusted keys.
//! Every change made to the TPM and to the kernel keyring is journaled, and
//! rolled back after each case whatever the outcome, including a panic in the
//! code under test.

#![deny(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::unreachable,
    clippy::unwrap_used
)]

mod model;
mod rollback;

use self::{
    model::{Case, KernelCaps, Run, memory_rows},
    rollback::{Journal, Snapshot},
};
use crate::{TEARDOWN, cli::TopLevel, error::device_err, run_task, task::Auth};
use anyhow::{Context, Result, anyhow, ensure};
use argh::FromArgs;
use std::{
    cell::RefCell,
    collections::HashMap,
    io::Write,
    panic::AssertUnwindSafe,
    path::{Path, PathBuf},
    rc::Rc,
    sync::atomic::Ordering,
    time::Instant,
};
use tpm2_device::{TpmDevice, TpmPosixDevice};
use tpm2_protocol::basic::TpmHandle;

/// The PCR extended by the model and reset by the rollback.
const PCR: u32 = 16;
/// The first persistent handle probed for the storage parent.
const PARENT_BASE: u32 = 0x8100_0042;
/// The last persistent handle in the owner range.
const PARENT_LAST: u32 = 0x817F_FFFF;
/// The template of the storage parent.
const TEMPLATE: &str = "ecc-nist-p256:sha256";

/// Run a model-based test on the TPM and roll back every change.
#[derive(FromArgs, Debug)]
#[argh(subcommand, name = "selftest", help_triggers("-h", "--help", "help"))]
pub struct Selftest {
    /// seed as a decimal or hexadecimal number (default: random)
    #[argh(option, from_str_fn(parse_seed))]
    seed: Option<u64>,

    /// number of cases (default: 8)
    #[argh(option, default = "8")]
    cases: u32,

    /// steps per case (default: 16)
    #[argh(option, default = "16")]
    steps: u32,
}

fn parse_seed(value: &str) -> Result<u64, String> {
    value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .map_or_else(|| value.parse(), |hex| u64::from_str_radix(hex, 16))
        .map_err(|error| error.to_string())
}

/// Runs `f`, and converts a panic in the code under test to an error so that
/// the rollback still runs.
pub(crate) fn catch_panic<T>(f: impl FnOnce() -> Result<T>) -> Result<T> {
    std::panic::catch_unwind(AssertUnwindSafe(f)).unwrap_or_else(|payload| {
        let message = payload
            .downcast_ref::<&str>()
            .copied()
            .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
            .unwrap_or("unknown payload");
        Err(anyhow!("panicked: {message}"))
    })
}

/// Runs shell commands in-process against the shared device.
pub(crate) struct Shell {
    device: Rc<RefCell<TpmDevice>>,
    auth: HashMap<TpmHandle, Auth>,
    cache: Option<PathBuf>,
    trace: Vec<String>,
}

impl Shell {
    fn new(
        device: Rc<RefCell<TpmDevice>>,
        auth: HashMap<TpmHandle, Auth>,
        cache: Option<PathBuf>,
    ) -> Self {
        Self {
            device,
            auth,
            cache,
            trace: Vec::new(),
        }
    }

    /// Runs a command, and records it with its outcome to the trace.
    fn command(&mut self, args: &[&str]) -> Result<String> {
        let result = catch_panic(|| self.dispatch(args));
        let line = args.join(" ");
        self.trace.push(match &result {
            Ok(output) => format!("tpm2sh {line}: {}", output.trim_end().replace('\n', " | ")),
            Err(error) => format!("tpm2sh {line}: error: {error:#}"),
        });
        result
    }

    fn dispatch(&self, args: &[&str]) -> Result<String> {
        let cli =
            TopLevel::from_args(&["tpm2sh"], args).map_err(|exit| anyhow!("{}", exit.output))?;
        let mut auth = self.auth.clone();
        auth.extend(cli.auth_entries());
        let mut output = Vec::new();
        cli.command
            .as_ref()
            .context("missing command")?
            .dispatch(|task| {
                run_task(
                    task,
                    Some(self.device.clone()),
                    self.cache.as_deref(),
                    auth,
                    &mut output,
                    false,
                )
            })?;
        Ok(String::from_utf8(output)?)
    }
}

/// Totals of a run.
#[derive(Default)]
struct Summary {
    passed: u32,
    failed: u32,
    interrupted: bool,
}

impl Selftest {
    /// Runs the self-test on the device at `path`.
    ///
    /// # Errors
    ///
    /// Returns an error if a case fails, the run is interrupted, or the
    /// rollback does not restore the device.
    pub(crate) fn run(&self, path: &Path, auth: &HashMap<TpmHandle, Auth>) -> Result<()> {
        let seed = if let Some(seed) = self.seed {
            seed
        } else {
            let mut bytes = [0; 8];
            openssl::rand::rand_bytes(&mut bytes)?;
            u64::from_ne_bytes(bytes)
        };

        // Not interruptible: Ctrl-C ends the run between steps, and the
        // rollback must still be able to talk to the TPM.
        let device = Rc::new(RefCell::new(TpmDevice::new(Box::new(
            TpmPosixDevice::builder()
                .with_path(path)
                .build()
                .map_err(device_err)?,
        ))));
        let dir = tempfile::tempdir()?;
        let mut out = std::io::stdout().lock();

        writeln!(out, "device: {}", path.display())?;
        writeln!(out, "seed: {seed:#018x}")?;

        let baseline = Snapshot::take(&device)?;
        let mut journal = Journal::default();
        let result = catch_panic(|| {
            self.execute(
                &mut out,
                &device,
                auth,
                dir.path(),
                seed,
                &baseline,
                &mut journal,
            )
        });
        let rollback = journal.rollback(&device, auth, &baseline);

        match &rollback {
            Ok(()) => writeln!(out, "rollback: ok")?,
            Err(error) => writeln!(out, "rollback: FAILED: {error:#}")?,
        }

        let summary = result?;
        rollback?;
        writeln!(
            out,
            "tpm2sh selftest: {} passed, {} failed",
            summary.passed, summary.failed
        )?;
        ensure!(!summary.interrupted, "interrupted");
        ensure!(summary.failed == 0, "{} cases failed", summary.failed);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn execute(
        &self,
        out: &mut dyn Write,
        device: &Rc<RefCell<TpmDevice>>,
        auth: &HashMap<TpmHandle, Auth>,
        dir: &Path,
        seed: u64,
        baseline: &Snapshot,
        journal: &mut Journal,
    ) -> Result<Summary> {
        let mut shell = Shell::new(device.clone(), auth.clone(), None);

        let parent = (PARENT_BASE..=PARENT_LAST)
            .find(|&handle| !baseline.has_persistent(handle))
            .context("no free persistent handle")?;
        let parent = format!("{parent:08x}");
        writeln!(out, "parent: {parent}")?;

        let primary = model::transient_handle(&shell.command(&["create-primary", TEMPLATE])?)?;
        let evicted = shell.command(&["evict", &primary, &parent]);
        journal.adopt_persistent(device, baseline)?;
        evicted?;
        let deleted = shell.command(&["delete", &primary])?;
        ensure!(
            deleted == format!("{primary}\n"),
            "transient {primary} was not deleted: {deleted:?}"
        );

        let pcr = baseline.pcr_is_reset();
        writeln!(
            out,
            "pcr {PCR}: {}",
            if pcr {
                "extended and reset"
            } else {
                "in use, not extended"
            }
        )?;

        let start = Snapshot::take(device)?;
        let physical = memory_rows(&shell.command(&["memory"])?);
        let kernel = KernelCaps::probe(&mut shell, journal, dir, &parent, out)?;
        journal.rollback_case(device, auth, &start)?;

        let run = Run {
            parent,
            pcr,
            kernel,
            physical,
        };
        let mut summary = Summary::default();

        for index in 0..self.cases {
            if TEARDOWN.load(Ordering::Relaxed) {
                summary.interrupted = true;
                break;
            }

            let case_seed = seed.wrapping_add(u64::from(index));
            let case_dir = dir.join(format!("case-{index}"));
            std::fs::create_dir(&case_dir)?;
            let started = Instant::now();
            let report = Case::run(
                &run,
                Shell::new(device.clone(), auth.clone(), None),
                &case_dir,
                case_seed,
                self.steps,
                journal,
            );
            let rollback = journal.rollback_case(device, auth, &start);
            std::fs::remove_dir_all(&case_dir)?;

            let mode = if report.cached { "cached" } else { "direct" };
            let number = index.saturating_add(1);
            let verdict = if report.failure.is_some() {
                "failed"
            } else {
                "passed"
            };
            writeln!(
                out,
                "case {number}/{}: {mode} {verdict} after {} steps in {:.1}s",
                self.cases,
                report.steps,
                started.elapsed().as_secs_f64()
            )?;

            if let Some(failure) = &report.failure {
                summary.failed = summary.failed.saturating_add(1);
                writeln!(out, "  reason: {failure:#}")?;
                writeln!(out, "  trace:")?;
                for line in &report.trace {
                    writeln!(out, "    {line}")?;
                }
                writeln!(
                    out,
                    "  replay: tpm2sh selftest --seed {case_seed:#018x} --cases 1 --steps {}",
                    self.steps
                )?;
            } else if report.interrupted {
                summary.interrupted = true;
            } else {
                summary.passed = summary.passed.saturating_add(1);
            }

            rollback.with_context(|| format!("case {number} rollback"))?;
            if summary.interrupted {
                break;
            }
        }

        Ok(summary)
    }
}
