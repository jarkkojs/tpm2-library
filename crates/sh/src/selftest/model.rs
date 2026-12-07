// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! The model of key files, loaded objects, PCR 16 and kernel trusted keys.

use super::{PCR, Shell, catch_panic, rollback::Journal};
use crate::TEARDOWN;
use anyhow::{Context, Result, anyhow, ensure};
use rand::{RngExt, SeedableRng, rngs::Xoshiro256PlusPlus, seq::IndexedRandom};
use std::{io::Write, path::Path, sync::atomic::Ordering};
use tpm2_protocol::data::TpmPt;

/// The policy of sealed objects bound to the PCR.
const POLICY: &str = "pcr(sha256:16)";
/// The owner hierarchy as a `TPMKey` parent.
const OWNER: &str = "40000001";
/// The shortest payload accepted by kernels without short `TPMKey` payloads.
const KERNEL_MIN_PAYLOAD: usize = 32;
/// The `blobauth` length decoded from hex by the kernel.
const BLOBAUTH_HEX_SIZE: usize = 20;
/// The longest `blobauth` passed verbatim to the kernel.
const BLOBAUTH_MAX_SIZE: usize = 64;

/// Kernel trusted-key features found by loading probe keys.
///
/// The features are independent of each other.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct KernelCaps {
    trusted: bool,
    short: bool,
    hierarchy: bool,
    policy: bool,
}

impl KernelCaps {
    /// Probes the kernel with keys sealed by the device. The keys are
    /// journaled.
    ///
    /// Without a shared TPM, or without trusted keys, the kernel rejects
    /// every probe.
    ///
    /// # Errors
    ///
    /// Returns an error if sealing a probe key fails.
    pub(super) fn probe(
        shell: &mut Shell,
        journal: &mut Journal,
        dir: &Path,
        parent: &str,
        out: &mut dyn Write,
    ) -> Result<Self> {
        let mut caps = Self::default();
        let mut probe = |label: &str, parent: &str, len: usize, policy: bool| {
            Self::probe_one(shell, journal, dir, out, label, parent, len, policy)
        };
        caps.trusted = probe("trusted keys", parent, KERNEL_MIN_PAYLOAD, false)?;
        if caps.trusted {
            caps.short = probe("short payloads", parent, 1, false)?;
            caps.hierarchy = probe("hierarchy parents", OWNER, KERNEL_MIN_PAYLOAD, false)?;
            caps.policy = probe("embedded policies", parent, KERNEL_MIN_PAYLOAD, true)?;
        }
        Ok(caps)
    }

    #[allow(clippy::too_many_arguments)]
    fn probe_one(
        shell: &mut Shell,
        journal: &mut Journal,
        dir: &Path,
        out: &mut dyn Write,
        label: &str,
        parent: &str,
        len: usize,
        policy: bool,
    ) -> Result<bool> {
        let path = dir.join("probe");
        let path = path.to_str().context("non-UTF-8 path")?;
        let data = hex::encode(vec![0x5a; len]);
        let mut args = vec!["seal", parent, "sha256", "--data", &data, "-O", path];
        if policy {
            args.extend(["--policy", POLICY]);
        }
        shell.command(&args)?;

        let name = format!(
            "tpm2sh-selftest-{}-probe-{}",
            std::process::id(),
            label.replace(' ', "-")
        );
        match shell.command(&["load", "--kernel", &name, "-I", path, parent]) {
            Ok(output) => {
                journal.key(parse_serial(&output)?);
                writeln!(out, "kernel {label}: yes")?;
                Ok(true)
            }
            Err(error) => {
                writeln!(out, "kernel {label}: no ({error:#})")?;
                Ok(false)
            }
        }
    }
}

/// The state shared by the cases of a run.
pub(super) struct Run {
    /// The persistent storage parent.
    pub(super) parent: String,
    /// Whether the PCR can be extended.
    pub(super) pcr: bool,
    pub(super) kernel: KernelCaps,
    /// The physical objects listed before the cases.
    pub(super) physical: Vec<Row>,
}

/// A persistent or transient object listed by `memory`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Row {
    handle: String,
    class: String,
    details: String,
}

/// Parses the persistent and transient objects from a `memory` listing.
pub(super) fn memory_rows(output: &str) -> Vec<Row> {
    let mut rows: Vec<Row> = output
        .lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            let handle = words.next()?.to_owned();
            let class = words.next()?.to_owned();
            let details = words.collect::<Vec<_>>().join(" ");
            matches!(class.as_str(), "persistent" | "transient").then_some(Row {
                handle,
                class,
                details,
            })
        })
        .collect();
    rows.sort();
    rows
}

/// Validates a transient handle printed by a command.
pub(super) fn transient_handle(output: &str) -> Result<String> {
    let handle = output
        .strip_suffix('\n')
        .context("missing handle terminator")?;
    ensure!(
        handle.len() == 8 && u32::from_str_radix(handle, 16)? & 0xFF00_0000 == 0x8000_0000,
        "invalid transient handle: {handle}"
    );
    Ok(handle.to_owned())
}

fn parse_serial(output: &str) -> Result<i32> {
    let serial: i32 = output
        .trim_end()
        .parse()
        .with_context(|| format!("invalid key serial: {output:?}"))?;
    ensure!(serial > 0, "invalid key serial: {serial}");
    Ok(serial)
}

/// Removes trailing zeros, as the TPM does for an `authValue`.
fn strip(auth: &[u8]) -> &[u8] {
    let len = auth
        .iter()
        .rposition(|&byte| byte != 0)
        .map_or(0, |index| index.saturating_add(1));
    auth.get(..len).unwrap_or_default()
}

/// Returns `true` if the kernel can take `auth` as a `blobauth` option.
fn blobauth_representable(auth: &[u8]) -> bool {
    let auth = strip(auth);
    auth.len() == BLOBAUTH_HEX_SIZE
        || (auth.len() <= BLOBAUTH_MAX_SIZE
            && auth.len() != 2 * BLOBAUTH_HEX_SIZE
            && auth.iter().all(u8::is_ascii_graphic))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Parent {
    Persistent,
    Owner,
}

#[derive(Clone, Debug)]
struct Secret {
    data: Vec<u8>,
    password: Option<Vec<u8>>,
    /// The PCR epoch of a policy-bound object.
    policy: Option<u32>,
    parent: Parent,
}

impl Secret {
    /// Returns `true` if the object accepts its `authValue` (`userWithAuth`).
    fn user_with_auth(&self) -> bool {
        self.password.is_some() || self.policy.is_none()
    }

    /// Returns an authorization value that differs from the object's.
    fn wrong_password(&self) -> Vec<u8> {
        match &self.password {
            None => b"!".to_vec(),
            Some(password) if password.len() == BLOBAUTH_HEX_SIZE => {
                let mut wrong = password.clone();
                if let Some(byte) = wrong.first_mut() {
                    *byte ^= 1;
                }
                wrong
            }
            Some(password) => [password.as_slice(), b"!"].concat(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Rule {
    ExtendPcr,
    ReplaceFile,
    LoadOrDelete,
    KernelLoad,
}

/// The expected outcome of `load --kernel`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kernel {
    /// The key is added.
    Loaded,
    /// `tpm2sh` refuses the arguments.
    Refused,
    /// The kernel rejects the key.
    Rejected,
}

/// The outcome of a case.
pub(super) struct Report {
    pub(super) cached: bool,
    pub(super) steps: u32,
    pub(super) failure: Option<anyhow::Error>,
    pub(super) interrupted: bool,
    pub(super) trace: Vec<String>,
}

/// A sequence of steps with its model.
///
/// Replacing a key file does not replace an already loaded object. Neither
/// the key files nor the cache are an oracle: they are modelled separately.
pub(super) struct Case<'a> {
    run: &'a Run,
    shell: Shell,
    journal: &'a mut Journal,
    dir: &'a Path,
    rng: Xoshiro256PlusPlus,
    files: [Option<Secret>; 2],
    loaded: [Option<(String, Secret)>; 2],
    pcr_epoch: u32,
    slots: usize,
    baseline: Vec<Row>,
    keys: u32,
}

impl<'a> Case<'a> {
    /// Runs a case. A cached case uses a fresh vTPM cache in `dir`.
    pub(super) fn run(
        run: &'a Run,
        mut shell: Shell,
        dir: &'a Path,
        seed: u64,
        steps: u32,
        journal: &'a mut Journal,
    ) -> Report {
        let mut rng = Xoshiro256PlusPlus::seed_from_u64(seed);
        let cached = rng.random::<bool>();
        shell.cache = cached.then(|| dir.join("cache"));
        let mut case = Case {
            run,
            shell,
            journal,
            dir,
            rng,
            files: [None, None],
            loaded: [None, None],
            pcr_epoch: 0,
            slots: 0,
            baseline: Vec::new(),
            keys: 0,
        };
        let mut done = 0;
        let mut interrupted = false;
        let failure = catch_panic(|| case.execute(steps, &mut done, &mut interrupted)).err();
        Report {
            cached,
            steps: done,
            failure,
            interrupted,
            trace: case.shell.trace,
        }
    }

    fn execute(&mut self, steps: u32, done: &mut u32, interrupted: &mut bool) -> Result<()> {
        let slots = self
            .shell
            .device
            .try_borrow_mut()
            .map_err(|_| anyhow!("device is busy"))?
            .fetch_tpm_property(TpmPt::HrTransientAvail)
            .map_err(crate::error::device_err)?;
        self.slots = usize::try_from(slots)?;
        self.baseline = memory_rows(&self.shell.command(&["memory"])?);
        self.check()?;

        for _ in 0..steps {
            if TEARDOWN.load(Ordering::Relaxed) {
                *interrupted = true;
                break;
            }
            self.step()?;
            *done = done.saturating_add(1);
        }
        Ok(())
    }

    fn step(&mut self) -> Result<()> {
        let mut rules = vec![Rule::ReplaceFile, Rule::LoadOrDelete];
        if self.run.pcr {
            rules.push(Rule::ExtendPcr);
        }
        if self.run.kernel.trusted {
            rules.push(Rule::KernelLoad);
        }
        let rule = *rules.choose(&mut self.rng).context("no rules")?;
        self.shell.trace.push(format!("# {rule:?}"));
        match rule {
            Rule::ExtendPcr => self.extend_pcr()?,
            Rule::ReplaceFile => {
                let slot = self.slot();
                self.store(slot)?;
            }
            Rule::LoadOrDelete => self.load_or_delete()?,
            Rule::KernelLoad => self.kernel_load()?,
        }
        self.check()
    }

    fn slot(&mut self) -> usize {
        usize::from(self.rng.random::<bool>())
    }

    fn bytes(&mut self, min: usize, max: usize) -> Vec<u8> {
        let mut bytes = vec![0; self.rng.random_range(min..=max)];
        self.rng.fill(bytes.as_mut_slice());
        bytes
    }

    fn password(&mut self) -> Option<Vec<u8>> {
        match self.rng.random_range(0..4_u8) {
            0 => None,
            1 => Some(self.bytes(BLOBAUTH_HEX_SIZE, BLOBAUTH_HEX_SIZE)),
            2 => {
                let len = self.rng.random_range(1..=16);
                Some(
                    (0..len)
                        .map(|_| self.rng.random_range(0x21..=0x7e))
                        .collect(),
                )
            }
            _ => Some(self.bytes(1, 16)),
        }
    }

    fn path(&self, slot: usize) -> Result<String> {
        self.dir
            .join(format!("sealed-{slot}"))
            .to_str()
            .map(str::to_owned)
            .context("non-UTF-8 path")
    }

    fn parent(&self, parent: Parent) -> &'a str {
        match parent {
            Parent::Persistent => self.run.parent.as_str(),
            Parent::Owner => OWNER,
        }
    }

    /// Returns `true` if a create or load may run out of object slots.
    ///
    /// Both need room for the parent and the new object. A resource manager
    /// swaps objects out, but the model cannot tell whether one is present.
    fn tight(&self) -> bool {
        self.shell.cache.is_none()
            && self.loaded.iter().flatten().count().saturating_add(2) > self.slots
    }

    fn out_of_memory(error: &anyhow::Error) -> bool {
        format!("{error:#}").contains("TPM_RC_OBJECT_MEMORY")
    }

    fn extend_pcr(&mut self) -> Result<()> {
        let event = self.bytes(1, 32);
        let path = self.dir.join("event");
        std::fs::write(&path, &event)?;
        let path = path.to_str().context("non-UTF-8 path")?;
        self.journal.pcr();
        let output = self
            .shell
            .command(&["pcr-event", &PCR.to_string(), "-I", path])?;
        let expected = format!("sha256:{PCR}:{}", hex::encode(openssl::sha::sha256(&event)));
        ensure!(
            output.trim_end().split('+').any(|bank| bank == expected),
            "pcr-event did not report {expected}"
        );
        self.pcr_epoch = self.pcr_epoch.saturating_add(1);
        Ok(())
    }

    /// Seals a new secret to a key file. Returns `None` if the TPM is out of
    /// object memory, which leaves the old file in place.
    fn store(&mut self, slot: usize) -> Result<Option<Secret>> {
        let policy = self.rng.random::<bool>();
        let parent = if self.rng.random::<bool>() {
            Parent::Owner
        } else {
            Parent::Persistent
        };
        let secret = Secret {
            data: self.bytes(1, 64),
            password: self.password(),
            policy: policy.then_some(self.pcr_epoch),
            parent,
        };
        let path = self.path(slot)?;
        let data = hex::encode(&secret.data);
        let password = secret.password.as_deref().map(hex::encode);
        let mut args = vec![
            "seal",
            self.parent(parent),
            "sha256",
            "--data",
            &data,
            "-O",
            &path,
        ];
        if let Some(password) = &password {
            args.extend(["--password", password]);
        }
        if policy {
            args.extend(["--policy", POLICY]);
        }

        let tight = self.tight();
        match self.shell.command(&args) {
            Ok(_) => {
                *self.files.get_mut(slot).context("invalid slot")? = Some(secret.clone());
                Ok(Some(secret))
            }
            Err(error) if tight && Self::out_of_memory(&error) => Ok(None),
            Err(error) => Err(error.context("seal")),
        }
    }

    /// Returns the secret in a key file, sealing a new one if missing.
    fn file(&mut self, slot: usize) -> Result<Option<Secret>> {
        match self.files.get(slot).context("invalid slot")? {
            Some(secret) => Ok(Some(secret.clone())),
            None => self.store(slot),
        }
    }

    fn load_or_delete(&mut self) -> Result<()> {
        let slot = self.slot();
        if let Some((handle, _)) = self.loaded.get_mut(slot).context("invalid slot")?.take() {
            let output = self.shell.command(&["delete", &handle])?;
            ensure!(
                output == format!("{handle}\n"),
                "delete {handle} printed {output:?}"
            );
            return Ok(());
        }

        let file = self.slot();
        let Some(secret) = self.file(file)? else {
            return Ok(());
        };
        let path = self.path(file)?;
        let tight = self.tight();
        let output = match self
            .shell
            .command(&["load", self.parent(secret.parent), "-I", &path])
        {
            Ok(output) => output,
            Err(error) if tight && Self::out_of_memory(&error) => return Ok(()),
            Err(error) => return Err(error.context("load")),
        };
        let handle = transient_handle(&output)?;
        ensure!(
            self.loaded
                .iter()
                .flatten()
                .all(|(other, _)| *other != handle),
            "load reused {handle}"
        );
        *self.loaded.get_mut(slot).context("invalid slot")? = Some((handle, secret));
        Ok(())
    }

    fn kernel_expectation(&self, secret: &Secret, given: Option<&[u8]>) -> Kernel {
        let needs_password = secret.policy.is_none() && secret.password.is_some();
        if !given.is_none_or(blobauth_representable) || (needs_password && given.is_none()) {
            return Kernel::Refused;
        }
        let caps = self.run.kernel;
        let supported = caps.trusted
            && (secret.parent == Parent::Persistent || caps.hierarchy)
            && (secret.policy.is_none() || caps.policy)
            && (secret.data.len() >= KERNEL_MIN_PAYLOAD || caps.short);
        // A policy without PolicyAuthValue or PolicyPassword ignores blobauth.
        let authorized = match secret.policy {
            Some(epoch) => epoch == self.pcr_epoch,
            None => {
                strip(given.unwrap_or_default())
                    == strip(secret.password.as_deref().unwrap_or_default())
            }
        };
        if supported && authorized {
            Kernel::Loaded
        } else {
            Kernel::Rejected
        }
    }

    fn kernel_load(&mut self) -> Result<()> {
        let file = self.slot();
        let Some(secret) = self.file(file)? else {
            return Ok(());
        };
        let given = match self.rng.random_range(0..3_u8) {
            0 => secret.password.clone(),
            1 => Some(secret.wrong_password()),
            _ => None,
        };
        let expected = self.kernel_expectation(&secret, given.as_deref());

        let path = self.path(file)?;
        let name = format!(
            "tpm2sh-selftest-{}-{}-{}",
            std::process::id(),
            self.dir
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or_default(),
            self.keys
        );
        self.keys = self.keys.saturating_add(1);
        let password = given.as_deref().map(hex::encode);
        let mut args = vec![
            "load",
            "--kernel",
            &name,
            "-I",
            &path,
            self.parent(secret.parent),
        ];
        if let Some(password) = &password {
            args.extend(["--password", password]);
        }

        match self.shell.command(&args) {
            Ok(output) => {
                self.journal.key(parse_serial(&output)?);
                ensure!(
                    expected == Kernel::Loaded,
                    "kernel loaded a key expected to be {expected:?}"
                );
            }
            Err(error) => {
                let message = format!("{error:#}");
                let by_kernel = message.contains("failed to add trusted key")
                    || message.contains("kernel trusted-key backend");
                match expected {
                    Kernel::Loaded => return Err(error.context("load --kernel")),
                    Kernel::Refused => {
                        ensure!(!by_kernel, "expected tpm2sh to refuse: {message}");
                    }
                    Kernel::Rejected => {
                        ensure!(by_kernel, "expected the kernel to reject: {message}");
                    }
                }
            }
        }
        Ok(())
    }

    fn check(&mut self) -> Result<()> {
        self.check_memory()?;
        self.check_secrets()
    }

    fn check_memory(&mut self) -> Result<()> {
        let mut expected = self.baseline.clone();
        for (handle, secret) in self.loaded.iter().flatten() {
            let details = if self.shell.cache.is_some() {
                let parent = match secret.parent {
                    Parent::Persistent => self.run.parent.as_str(),
                    Parent::Owner => "owner",
                };
                format!("{parent}:keyedhash-null:sha256")
            } else {
                "keyedhash-null:sha256".to_owned()
            };
            expected.push(Row {
                handle: handle.clone(),
                class: "transient".to_owned(),
                details,
            });
        }
        expected.sort();

        let rows = memory_rows(&self.shell.command(&["memory"])?);
        ensure!(
            rows == expected,
            "memory listed {rows:?}, expected {expected:?}"
        );

        if self.shell.cache.is_some() {
            let physical = memory_rows(&self.shell.command(&["memory", "--no-cache"])?);
            ensure!(
                physical == self.run.physical,
                "memory --no-cache listed {physical:?}, expected {:?}",
                self.run.physical
            );
        }
        Ok(())
    }

    fn check_secrets(&mut self) -> Result<()> {
        let loaded: Vec<_> = self.loaded.iter().flatten().cloned().collect();
        let expected_data = |secret: &Secret| format!("{}\n", hex::encode(&secret.data));

        for (handle, secret) in &loaded {
            let password = hex::encode(secret.password.as_deref().unwrap_or_default());

            if secret.user_with_auth() {
                let auth = format!("{handle}:{password}");
                let data = self.shell.command(&["-A", &auth, "unseal", handle])?;
                ensure!(
                    data == expected_data(secret),
                    "unseal {handle} returned {data:?}"
                );

                // A nonzero byte gives a different value even after the TPM
                // strips trailing zeros.
                let wrong = format!("{auth}01");
                match self.shell.command(&["-A", &wrong, "unseal", handle]) {
                    Ok(_) => return Err(anyhow!("unseal {handle} accepted a wrong password")),
                    Err(error) => ensure!(
                        format!("{error:#}").contains("TPM_RC_BAD_AUTH"),
                        "unseal {handle} with a wrong password: {error:#}"
                    ),
                }
            }

            // Only the cache holds the policy of a loaded object.
            if let (Some(epoch), Some(_)) = (secret.policy, &self.shell.cache) {
                let result = self.shell.command(&["unseal", handle]);
                if epoch == self.pcr_epoch {
                    let data = result?;
                    ensure!(
                        data == expected_data(secret),
                        "policy unseal {handle} returned {data:?}"
                    );
                } else {
                    match result {
                        Ok(_) => {
                            return Err(anyhow!("unseal {handle} ignored a stale PCR policy"));
                        }
                        Err(error) => {
                            let message = format!("{error:#}");
                            ensure!(
                                message.contains("TPM_RC_VALUE") || message == "policy denied",
                                "policy unseal {handle}: {message}"
                            );
                        }
                    }
                }
            }
        }
        Ok(())
    }
}
