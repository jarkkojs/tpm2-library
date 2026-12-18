// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

use crate::{
    cli::{Hierarchy, Task},
    command::{
        common::{Password, parse_creation_attributes, resolve_public_template},
        load::replay_policy,
        policy::{self, ObjectPolicy, PolicyArg},
    },
    task::{TaskContext, TaskState},
};
use anyhow::Result;
use argh::FromArgs;
use tpm2_crypto::TpmPublicTemplate;
use tpm2_device::TpmDevice;
use tpm2_protocol::{
    basic::TpmUint32,
    data::{
        Tpm2bAuth, Tpm2bData, Tpm2bPublic, Tpm2bSensitiveCreate, Tpm2bSensitiveData, TpmRh,
        TpmlPcrSelection, TpmsSensitiveCreate,
    },
    frame::{TpmCreatePrimaryCommand, TpmCreatePrimaryResponse},
};

/// Create a primary key and print its handle.
#[derive(FromArgs, Debug, Clone)]
#[argh(
    subcommand,
    name = "create-primary",
    help_triggers("-h", "--help", "help")
)]
pub struct CreatePrimary {
    /// hierarchy: owner (default), endorsement, platform, or null
    #[argh(option, short = 'H', default = "Hierarchy::Owner")]
    pub hierarchy: Hierarchy,

    /// key algorithm, e.g., ecc-nist-p256:sha256 or rsa-2048:sha256:rsassa
    #[argh(positional)]
    pub algorithm: TpmPublicTemplate,

    /// authorization value for the new object in hexadecimal
    #[argh(option)]
    pub password: Option<Password>,

    /// repeat expression (and) or hash:key.pem:expression (signed alternative)
    #[argh(option)]
    policy: Vec<PolicyArg>,

    /// enable dictionary attack protection
    #[argh(switch)]
    pub lock: bool,
}

impl Task for CreatePrimary {
    fn validate(&self) -> Result<()> {
        policy::validate(&self.policy)
    }

    fn run(
        &self,
        context: &mut TaskContext,
        writer: &mut dyn std::io::Write,
        _is_tty: bool,
    ) -> Result<()> {
        let (device, task_state) = context.parts()?;
        self.execute_command(task_state, writer, device)
    }
}

impl CreatePrimary {
    /// Builds the TPM2_CreatePrimary command.
    ///
    /// # Errors
    ///
    /// Returns an error if argument parsing or policy resolution fails.
    fn build_command(
        &self,
        task_state: &mut TaskState,
        device: &mut TpmDevice,
    ) -> Result<(TpmCreatePrimaryCommand, ObjectPolicy)> {
        let primary_handle: TpmRh = self.hierarchy.into();

        let user_auth = Tpm2bAuth::try_from(self.password.as_deref().unwrap_or_default())?;
        let object_attributes = parse_creation_attributes(
            self.password.is_some(),
            !self.policy.is_empty(),
            self.lock,
            &self.algorithm,
        )?;

        let policy =
            ObjectPolicy::compile(&self.policy, task_state, device, self.algorithm.name_alg())?;
        anyhow::ensure!(
            policy.auth_value().is_none(),
            "authvalue() is supported only by seal"
        );
        let public_area =
            resolve_public_template(&self.algorithm, object_attributes, policy.digest)?;

        let cmd = TpmCreatePrimaryCommand {
            in_sensitive: Tpm2bSensitiveCreate {
                inner: TpmsSensitiveCreate {
                    user_auth,
                    data: Tpm2bSensitiveData::default(),
                },
            },
            in_public: Tpm2bPublic { inner: public_area },
            outside_info: Tpm2bData::default(),
            creation_pcr: TpmlPcrSelection::default(),
            handles: [(primary_handle as u32).into()],
        };

        Ok((cmd, policy))
    }

    fn execute_command(
        &self,
        task_state: &mut TaskState,
        writer: &mut dyn std::io::Write,
        device: &mut TpmDevice,
    ) -> Result<()> {
        let (cmd, policy) = self.build_command(task_state, device)?;
        let policy_blob = replay_policy(&policy.common, &policy.paths)?;
        let primary_handle: TpmRh = self.hierarchy.into();

        let auth = task_state.auth_for(TpmUint32::new(primary_handle as u32));

        let resp = task_state.execute(device, &cmd, Some(&auth))?;
        let resp = resp.unmarshal::<TpmCreatePrimaryResponse>()?;

        let object_handle = resp.handles[0];
        task_state.track(device, object_handle)?;

        let vhandle = task_state.save_transient(
            device,
            object_handle,
            &resp.out_public.inner,
            &Tpm2bPublic::default().inner,
            Some(policy_blob).as_deref(),
        )?;
        writeln!(writer, "{vhandle:08x}")?;
        Ok(())
    }
}
