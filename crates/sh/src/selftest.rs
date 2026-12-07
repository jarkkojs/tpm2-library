// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use crate::{cli::TopLevel, run_task};
use anyhow::{Context, Result, anyhow, ensure};
use argh::FromArgs;
use hegel::{Hegel, Settings, TestCase, generators as gs, stateful};
use std::{
    cell::RefCell,
    collections::BTreeMap,
    os::{fd::OwnedFd, unix::net::UnixStream},
    path::PathBuf,
    process::{Child, Command, Stdio},
    rc::Rc,
    time::Duration,
};
use tempfile::TempDir;
use tpm2_device::{TpmDevice, TpmStreamTransport};

/// Check shell command sequences against a model using a private software TPM.
#[derive(FromArgs, Debug)]
#[argh(subcommand, name = "selftest", help_triggers("-h", "--help", "help"))]
pub struct Selftest {
    /// replay a population by its decimal or hexadecimal seed
    #[argh(option, from_str_fn(parse_seed))]
    seed: Option<u64>,
}

fn parse_seed(value: &str) -> Result<u64, String> {
    value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .map_or_else(|| value.parse(), |hex| u64::from_str_radix(hex, 16))
        .map_err(|error| error.to_string())
}

impl Selftest {
    pub(crate) fn run(&self) -> Result<()> {
        let seed = if let Some(seed) = self.seed {
            seed
        } else {
            let mut bytes = [0; 8];
            openssl::rand::rand_bytes(&mut bytes)?;
            u64::from_ne_bytes(bytes)
        };
        eprintln!("Replay: tpm2sh selftest --seed {seed:#018x}");
        Hegel::new(|tc| {
            let cached = tc.draw(gs::booleans());
            let model = ShellModel::new(cached).expect("initialize shell model");
            stateful::machine(model).steps(24).run(tc);
        })
        .settings(
            Settings::new()
                .test_cases(100)
                .seed(Some(seed))
                .database(None),
        )
        .run();
        println!("tpm2sh selftest: OK");
        Ok(())
    }
}

// A fresh emulator per example, including every shrink attempt. No listening
// port, device node, user's cache or host TPM credentials are used.
struct Shell {
    device: Rc<RefCell<TpmDevice>>,
    emulator: Child,
    dir: TempDir,
    cache: Option<PathBuf>,
}

impl Shell {
    fn new(cached: bool) -> Result<Self> {
        let dir = tempfile::tempdir()?;
        let cache = cached.then(|| dir.path().join("cache"));
        let (client, server) = UnixStream::pair()?;
        let timeout = Some(Duration::from_secs(10));
        client.set_read_timeout(timeout)?;
        client.set_write_timeout(timeout)?;
        // swtpm's TCP data frontend accepts a connected stream fd. Give it
        // the private socketpair endpoint as stdin, not a TCP port.
        let emulator = Command::new("swtpm")
            .args([
                "socket",
                "--tpm2",
                "--server",
                "type=tcp,fd=0",
                "--terminate",
                "--tpmstate",
                "dir=.",
                "--flags",
                "not-need-init,startup-clear",
            ])
            .current_dir(dir.path())
            .stdin(Stdio::from(OwnedFd::from(server)))
            .spawn()
            .context("start swtpm socket")?;
        Ok(Self {
            device: Rc::new(RefCell::new(TpmDevice::new(Box::new(
                TpmStreamTransport::new(client),
            )))),
            emulator,
            dir,
            cache,
        })
    }

    fn command(&self, args: &[&str]) -> Result<String> {
        let cli =
            TopLevel::from_args(&["tpm2sh"], args).map_err(|exit| anyhow!("{}", exit.output))?;
        let auth = cli.auth_entries().into_iter().collect();
        let mut output = Vec::new();
        cli.command.context("missing command")?.dispatch(|task| {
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

impl Drop for Shell {
    fn drop(&mut self) {
        let _ = self.emulator.kill();
        let _ = self.emulator.wait();
    }
}

const PARENT: &str = "81000042";
const TEMPLATE: &str = "ecc-nist-p256:sha256";

#[derive(Clone, Debug)]
struct Secret {
    data: String,
    password: String,
    pcr_epoch: Option<u32>,
}

impl Secret {
    fn draw(tc: &TestCase, pcr_epoch: Option<u32>) -> Self {
        Self {
            data: hex::encode(tc.draw(gs::binary().min_size(1).max_size(64))),
            password: hex::encode(tc.draw(gs::binary().min_size(1).max_size(16))),
            pcr_epoch,
        }
    }
}

// Replacing a file does not replace an already loaded object. Keep these
// namespaces separate: neither the key file nor the cache is an oracle.
struct ShellModel {
    shell: Shell,
    files: [Option<Secret>; 2],
    loaded: [Option<(String, Secret)>; 2],
    pcr_epoch: u32,
    transient_slots: usize,
}

impl ShellModel {
    fn new(cached: bool) -> Result<Self> {
        let shell = Shell::new(cached)?;
        let handle = shell.command(&["create-primary", TEMPLATE])?;
        let handle = transient_handle(&handle)?;
        shell.command(&["evict", &handle, PARENT])?;
        if !cached {
            // TPM2_EvictControl copies the object; the physical transient
            // remains until the caller deletes it. A vTPM evict consumes it.
            ensure!(
                shell.command(&["delete", &handle])?.trim_end() == handle,
                "transient was not deleted"
            );
        }
        let transient_slots = usize::try_from(
            shell
                .device
                .borrow_mut()
                .fetch_tpm_property(tpm2_protocol::data::TpmPt::HrTransientAvail)?,
        )?;
        Ok(Self {
            shell,
            files: [None, None],
            loaded: [None, None],
            pcr_epoch: 0,
            transient_slots,
        })
    }

    fn path(&self, slot: usize) -> PathBuf {
        self.shell.dir.path().join(format!("sealed-{slot}"))
    }

    fn store(&mut self, slot: usize, tc: &TestCase) {
        let policy = self.shell.cache.is_some() && tc.draw(gs::booleans());
        let secret = Secret::draw(tc, policy.then_some(self.pcr_epoch));
        let path = self.path(slot);
        let mut args = vec![
            "seal",
            PARENT,
            "sha256",
            "--data",
            &secret.data,
            "--password",
            &secret.password,
            "-O",
            path.to_str().unwrap(),
        ];
        if policy {
            args.extend(["--policy", "pcr(sha256:7)"]);
        }
        let result = self.shell.command(&args);
        // Create needs temporary space for both the persistent parent and
        // the new object. A refused create must not replace the old file.
        if self.shell.cache.is_none()
            && self.loaded.iter().flatten().count() + 2 > self.transient_slots
        {
            assert!(
                result
                    .unwrap_err()
                    .to_string()
                    .contains("TPM_RC_OBJECT_MEMORY")
            );
            return;
        }
        result.unwrap();
        self.files[slot] = Some(secret);
    }
}

fn transient_handle(output: &str) -> Result<String> {
    let handle = output
        .strip_suffix('\n')
        .context("missing handle terminator")?;
    ensure!(
        handle.len() == 8 && u32::from_str_radix(handle, 16)? >> 24 == 0x80,
        "invalid transient handle: {handle}"
    );
    Ok(handle.to_owned())
}

#[hegel::state_machine]
#[allow(
    clippy::needless_pass_by_value,
    reason = "Hegel rule callbacks take owned test cases"
)]
impl ShellModel {
    #[rule]
    fn extend_pcr(&mut self, tc: TestCase) {
        let event = tc.draw(gs::binary().min_size(1).max_size(32));
        let path = self.shell.dir.path().join("event");
        std::fs::write(&path, &event).unwrap();
        let output = self
            .shell
            .command(&["pcr-event", "7", "-I", path.to_str().unwrap()])
            .unwrap();
        let expected = format!("sha256:7:{}", hex::encode(openssl::sha::sha256(&event)));
        assert!(
            output.trim_end().split('+').any(|bank| bank == expected),
            "{output}"
        );
        self.pcr_epoch += 1;
    }
    #[rule]
    fn replace_file(&mut self, tc: TestCase) {
        self.store(usize::from(tc.draw(gs::booleans())), &tc);
    }

    #[rule]
    fn load_or_delete(&mut self, tc: TestCase) {
        let slot = usize::from(tc.draw(gs::booleans()));
        if let Some((handle, _)) = self.loaded[slot].take() {
            assert_eq!(
                self.shell.command(&["delete", &handle]).unwrap(),
                format!("{handle}\n")
            );
        } else {
            let file = usize::from(tc.draw(gs::booleans()));
            if self.files[file].is_none() {
                self.store(file, &tc);
            }
            let output = self
                .shell
                .command(&["load", PARENT, "-I", self.path(file).to_str().unwrap()])
                .unwrap();
            let handle = transient_handle(&output).unwrap();
            assert!(
                self.loaded
                    .iter()
                    .flatten()
                    .all(|(other, _)| *other != handle)
            );
            self.loaded[slot] = Some((handle, self.files[file].clone().unwrap()));
        }
    }

    #[invariant(always_run)]
    fn memory_matches_model(&mut self, _: TestCase) {
        let mut expected = BTreeMap::from([(PARENT, ("persistent", format!("owner:{TEMPLATE}")))]);
        for (handle, _) in self.loaded.iter().flatten() {
            let prefix = if self.shell.cache.is_some() {
                format!("{PARENT}:")
            } else {
                String::new()
            };
            expected.insert(
                handle,
                ("transient", format!("{prefix}keyedhash-null:sha256")),
            );
        }
        let output = self.shell.command(&["memory"]).unwrap();
        let mut rows = output.lines().map(str::split_whitespace);
        assert!(rows.next().unwrap().eq(["HANDLE", "CLASS", "DETAILS"]));
        for (handle, (class, details)) in expected {
            assert!(
                rows.next()
                    .is_some_and(|row| row.eq([handle, class, &details])),
                "unexpected memory listing: {output}"
            );
        }
        assert!(rows.next().is_none(), "unexpected extra handle: {output}");
        if self.shell.cache.is_some() {
            let physical = self.shell.command(&["memory", "--no-cache"]).unwrap();
            assert_eq!(
                physical.split_whitespace().collect::<Vec<_>>(),
                [
                    "HANDLE",
                    "CLASS",
                    "DETAILS",
                    PARENT,
                    "persistent",
                    &format!("owner:{TEMPLATE}")
                ]
            );
        }
    }

    #[invariant]
    fn secrets_match_model(&mut self, _: TestCase) {
        for (handle, secret) in self.loaded.iter().flatten() {
            let auth = format!("{handle}:{}", secret.password);
            let data = self
                .shell
                .command(&["-A", &auth, "unseal", handle])
                .unwrap();
            assert_eq!(data, format!("{}\n", secret.data));
            // Auth values can be equivalent after stripping trailing zero
            // bytes. Append a nonzero byte to get a genuinely different one.
            let wrong = format!("{auth}01");
            let err = self
                .shell
                .command(&["-A", &wrong, "unseal", handle])
                .unwrap_err();
            assert!(err.to_string().contains("TPM_RC_BAD_AUTH"), "{err:#}");
            if let Some(epoch) = secret.pcr_epoch {
                let result = self.shell.command(&["unseal", handle]);
                if epoch == self.pcr_epoch {
                    assert_eq!(result.unwrap(), data);
                } else {
                    let err = result.unwrap_err();
                    assert!(
                        err.to_string().contains("TPM_RC_VALUE")
                            || err.to_string() == "policy denied",
                        "{err:#}"
                    );
                }
            }
        }
    }
}
