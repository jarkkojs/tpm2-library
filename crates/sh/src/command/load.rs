// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

pub(super) mod policy;
use crate::{
    cli::Task,
    command::common::{create_storage_primary, parent_hierarchy},
    error::device_err,
    handle::handle_type,
    io::read_file_input,
    task::{Auth, TaskState},
};
use anyhow::{Context, Result, anyhow};
use argh::FromArgs;
use std::path::PathBuf;
use tpm2_device::{TpmDevice, with_device};
use tpm2_protocol::{
    TpmUnmarshal,
    basic::{TpmHandle, TpmUint32},
    data::{
        Tpm2bData, Tpm2bEncryptedSecret, Tpm2bPrivate, Tpm2bPublic, TpmCc, TpmHt, TpmtSymDefObject,
    },
    frame::{TpmLoadCommand, TpmLoadResponse},
};
use tpm2_tpmkey::{TpmKeyAuthPolicy, TpmKeyError, TpmKeyFile, TpmKeyPolicyCommand};
use tpm2_vtpm::{VtpmPolicyCommand, vtpm_policy_command_from_parts};

pub(super) fn replay_policy(
    commands: &[TpmKeyPolicyCommand],
    paths: &[TpmKeyAuthPolicy],
) -> Result<Vec<Box<dyn VtpmPolicyCommand>>> {
    let mut policy = Vec::new();
    let mut common = commands.iter();
    if !paths.is_empty() {
        let prefix = common.next().context("missing policy prefix")?;
        let policy_or = (prefix.cc() == TpmCc::PolicyOr).then_some(prefix);
        for path in paths {
            for cmd in path.policy().iter().chain(policy_or) {
                policy.push(vtpm_policy_command_from_parts(cmd.cc(), cmd.body())?);
            }
        }
    }
    for cmd in common {
        policy.push(vtpm_policy_command_from_parts(cmd.cc(), cmd.body())?);
    }
    Ok(policy)
}

/// The `blobauth` length decoded from hex by the kernel.
pub(super) const KERNEL_BLOBAUTH_HEX_SIZE: usize = 20;
/// The longest `blobauth` passed verbatim to the kernel.
pub(super) const KERNEL_BLOBAUTH_MAX_SIZE: usize = 64;
#[cfg(target_os = "linux")]
const KERNEL_BLOB_MAX_SIZE: usize = 2048;

/// Load an object from a PEM or DER TPMKey file.
#[derive(FromArgs, Debug)]
#[argh(subcommand, name = "load", help_triggers("-h", "--help", "help"))]
pub struct Load {
    /// PEM or DER input file (default: standard input)
    #[argh(option, short = 'I')]
    pub input: Option<PathBuf>,

    /// parent handle (eight hexadecimal digits) or hierarchy
    /// (40000001, 4000000b, 4000000c) for the TCG H-2 storage primary
    #[argh(positional)]
    pub parent: crate::handle::Handle,

    #[cfg(target_os = "linux")]
    /// load to the kernel keyring as a trusted key with the given name
    #[argh(option)]
    pub kernel: Option<String>,

    #[cfg(target_os = "linux")]
    /// authorization value for --kernel in hexadecimal or file:PATH
    #[argh(option)]
    pub password: Option<super::common::SealedPassword>,
}

impl Task for Load {
    #[cfg(target_os = "linux")]
    fn validate(&self) -> Result<()> {
        if self.password.is_some() && self.kernel.is_none() {
            return Err(anyhow!("invalid input: --password requires --kernel"));
        }
        Ok(())
    }

    fn run(
        &self,
        task_state: &mut TaskState,
        writer: &mut dyn std::io::Write,
        _is_tty: bool,
    ) -> Result<()> {
        let tpm_key = Self::read_key(self.input.as_deref())?;
        let parent = self
            .parent
            .require_value()
            .map_err(|_| anyhow!("handle pattern not allowed: {}", self.parent))?;

        let signer = policy::check_authority(&tpm_key)?;
        #[cfg(target_os = "linux")]
        if let Some(name) = &self.kernel {
            return self.load_kernel_key(
                tpm_key,
                name,
                writer,
                TpmUint32::new(parent),
                signer.as_ref(),
            );
        }

        let public = Self::parse_public(tpm_key.public())?;
        let paths = tpm_key.auth_policy().as_deref().unwrap_or_default();
        if !paths.is_empty() && signer.is_none() {
            let prefix = tpm_key.policy().first().context("missing PolicyOR")?;
            policy::KernelPolicy::new(public.name_alg)?.policy_or(prefix.body(), paths)?;
        }
        let policy_blob = replay_policy(tpm_key.policy(), paths)?;

        let private = Self::parse_private(tpm_key.private())?;

        with_device(task_state.device.clone().as_ref(), |device| -> Result<()> {
            let (parent_public, parent_handle, mut auth) =
                if let Some(hierarchy) = parent_hierarchy(parent) {
                    // The hierarchy names the parent in the cache.
                    let handle = create_storage_primary(task_state, device, hierarchy)?;
                    (Tpm2bPublic::default(), handle, Auth::default())
                } else {
                    let (parent_public, parent_handle_ref) =
                        Self::parent_from_handle(task_state, device, TpmUint32::new(parent))?;
                    let (parent_handle, _, auth) = task_state.resolve_auth(
                        device,
                        parent_handle_ref,
                        if tpm_key.secret().is_empty() {
                            TpmCc::Load
                        } else {
                            TpmCc::Import
                        },
                    )?;
                    (parent_public, parent_handle, auth)
                };

            let object_private = if tpm_key.secret().is_empty() {
                private
            } else {
                let (in_sym_seed, rest) = Tpm2bEncryptedSecret::unmarshal(tpm_key.secret())
                    .map_err(|_| anyhow!("invalid TPM2B_ENCRYPTED_SECRET in secret field"))?;
                if !rest.is_empty() {
                    return Err(anyhow!("trailing data in secret field"));
                }

                task_state.import_key(
                    device,
                    parent_handle,
                    &public,
                    &private,
                    &in_sym_seed,
                    &Tpm2bData::default(),
                    &TpmtSymDefObject::default(),
                    &auth,
                )?
            };
            if !tpm_key.secret().is_empty()
                && let Auth::Policy(session) = auth
            {
                task_state.remove_session(device, session)?;
                auth = task_state
                    .resolve_auth(device, TpmUint32::new(parent), TpmCc::Load)?
                    .2;
            }

            let cmd = TpmLoadCommand {
                in_private: object_private,
                in_public: public,
                handles: [parent_handle],
            };
            let response = task_state.execute(device, &cmd, Some(&auth))?;
            let object_handle = response.unmarshal::<TpmLoadResponse>()?.handles[0];
            task_state.track(device, object_handle)?;

            let vhandle = task_state.save_transient(
                device,
                object_handle,
                &cmd.in_public.inner,
                &parent_public.inner,
                (!policy_blob.is_empty()).then_some(policy_blob.as_slice()),
            )?;

            writeln!(writer, "{vhandle:08x}")?;
            Ok(())
        })
    }

    #[cfg(target_os = "linux")]
    fn is_local(&self) -> bool {
        self.kernel.is_some()
    }
}

impl Load {
    #[cfg(target_os = "linux")]
    fn load_kernel_key(
        &self,
        tpm_key: TpmKeyFile,
        name: &str,
        writer: &mut dyn std::io::Write,
        parent_handle: TpmHandle,
        signer: Option<&tpm2_vtpm::VtpmPolicyAuthorizeCommand>,
    ) -> Result<()> {
        use std::ffi::CString;
        use tpm2_protocol::data::TpmaObject;
        use tpm2_tpmkey::TpmKeyType;
        use zeroize::Zeroizing;
        if tpm_key.kind() != TpmKeyType::SealedData {
            return Err(anyhow!("kernel trusted keys require sealed data"));
        }

        let parent = parent_handle.value();
        if handle_type(parent) != Some(TpmHt::Persistent) && parent_hierarchy(parent).is_none() {
            return Err(anyhow!(
                "kernel trusted keys require a persistent or hierarchy parent"
            ));
        }

        if !tpm_key.secret().is_empty() {
            return Err(anyhow!("kernel trusted keys do not support import secrets"));
        }

        if tpm_key.rsa_parent() {
            return Err(anyhow!("kernel trusted keys do not support RSA parents"));
        }

        let public = Self::parse_public(tpm_key.public())?.inner;
        let uses_auth = if tpm_key.policy().is_empty() {
            if !public
                .object_attributes
                .contains(TpmaObject::USER_WITH_AUTH)
            {
                return Err(anyhow!("sealed object requires a policy"));
            }
            true
        } else {
            policy::KernelPolicy::check(&public, &tpm_key, signer)?
        };

        let blobauth = Zeroizing::new(match &self.password {
            Some(password) => {
                if password.from_file
                    && !tpm_key.policy().is_empty()
                    && (!uses_auth
                        || public
                            .object_attributes
                            .contains(TpmaObject::USER_WITH_AUTH))
                {
                    return Err(anyhow!(
                        "expected a policy requiring authvalue() without password-only access"
                    ));
                }
                kernel_blobauth(&password.bytes)?
            }
            None if uses_auth && !tpm_key.empty_auth() => {
                return Err(anyhow!("sealed object requires --password"));
            }
            None => String::new(),
        });

        // Strip the optional description for older kernels, but preserve
        // both policy sequences and the original sealed object.
        let der = tpm_key
            .with_parent(parent_handle)
            .with_description(String::new())
            .to_der()?;
        anyhow::ensure!(
            der.len() <= KERNEL_BLOB_MAX_SIZE,
            "kernel TPMKey exceeds {KERNEL_BLOB_MAX_SIZE} bytes"
        );
        let mut payload = Zeroizing::new(format!("load {}", hex::encode(der)));
        if !blobauth.is_empty() {
            payload.push_str(" blobauth=");
            payload.push_str(&blobauth);
        }

        let type_c = CString::new("trusted")
            .map_err(|_| anyhow!("invalid input: type contains null byte"))?;
        let desc_c =
            CString::new(name).map_err(|_| anyhow!("invalid input: name contains null byte"))?;
        let ret = unsafe {
            libc::syscall(
                libc::SYS_add_key,
                type_c.as_ptr(),
                desc_c.as_ptr(),
                payload.as_ptr().cast::<libc::c_void>(),
                payload.len(),
                libc::KEY_SPEC_USER_KEYRING,
            )
        };

        if ret < 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::ENODEV) {
                return Err(error).context(
                    "kernel trusted-key backend unavailable; check CONFIG_TRUSTED_KEYS and CONFIG_TRUSTED_KEYS_TPM",
                );
            }
            return Err(error).context("failed to add trusted key to the user keyring");
        }

        writeln!(writer, "{ret}")?;
        Ok(())
    }

    pub(super) fn read_key(input: Option<&std::path::Path>) -> Result<TpmKeyFile> {
        let bytes = read_file_input(input)?;
        match TpmKeyFile::from_pem(&bytes) {
            Err(TpmKeyError::Pem(_)) => Ok(TpmKeyFile::from_der(&bytes)?),
            result => Ok(result?),
        }
    }

    pub(super) fn parse_public(public: &[u8]) -> Result<Tpm2bPublic> {
        let (public, rest) = Tpm2bPublic::unmarshal(public)?;
        if !rest.is_empty() {
            return Err(anyhow!("malformed data"));
        }
        Ok(public)
    }

    fn parse_private(private: &[u8]) -> Result<Tpm2bPrivate> {
        let (private, rest) = Tpm2bPrivate::unmarshal(private)?;
        if !rest.is_empty() {
            return Err(anyhow!("malformed data"));
        }
        Ok(private)
    }

    fn parent_from_handle(
        task_state: &mut TaskState,
        device: &mut TpmDevice,
        parent: TpmHandle,
    ) -> Result<(Tpm2bPublic, TpmHandle)> {
        let value = parent.value();

        if let Some(cache) = &task_state.cache
            && handle_type(value) != Some(TpmHt::Persistent)
        {
            let key = cache
                .find_by_handle(TpmUint32::new(value))
                .ok_or_else(|| anyhow!("parent missing"))?;
            Ok((
                Tpm2bPublic {
                    inner: key.public().clone(),
                },
                parent,
            ))
        } else {
            let (public, _) = device
                .read_public(TpmUint32::new(value))
                .map_err(device_err)?;
            Ok((Tpm2bPublic { inner: public }, parent))
        }
    }
}

/// Encodes an authorization value as the kernel `blobauth` option.
///
/// The kernel decodes 40 hex digits to 20 bytes, and otherwise copies up to 64
/// bytes of a whitespace-separated option verbatim.
#[cfg(target_os = "linux")]
fn kernel_blobauth(auth: &[u8]) -> Result<String> {
    // The TPM removes trailing zeros from an authValue.
    let len = auth
        .iter()
        .rposition(|&byte| byte != 0)
        .map_or(0, |index| index + 1);
    let (auth, _) = auth.split_at(len);

    if auth.len() == KERNEL_BLOBAUTH_HEX_SIZE {
        return Ok(hex::encode(auth));
    }

    if auth.len() <= KERNEL_BLOBAUTH_MAX_SIZE
        && auth.len() != 2 * KERNEL_BLOBAUTH_HEX_SIZE
        && auth.iter().all(u8::is_ascii_graphic)
    {
        return Ok(auth.iter().copied().map(char::from).collect());
    }

    Err(anyhow!(
        "password cannot be passed to the kernel: use {KERNEL_BLOBAUTH_HEX_SIZE} bytes, or \
         printable ASCII of at most {KERNEL_BLOBAUTH_MAX_SIZE} characters other than {}",
        2 * KERNEL_BLOBAUTH_HEX_SIZE
    ))
}
