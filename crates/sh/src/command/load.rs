// SPDX-License-Identifier: GPL-3-0-or-later
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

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
use std::{ffi::CString, path::PathBuf};
use tpm2_crypto::TpmHash;
use tpm2_device::{TpmDevice, with_device};
use tpm2_protocol::{
    TpmUnmarshal,
    basic::{TpmHandle, TpmUint32},
    data::{
        Tpm2bData, Tpm2bEncryptedSecret, Tpm2bPrivate, Tpm2bPublic, TpmAlgId, TpmCc, TpmHt,
        TpmaObject, TpmtPublic, TpmtSymDefObject,
    },
    frame::{TpmLoadCommand, TpmLoadResponse},
};
use tpm2_tpmkey::{TpmKeyFile, TpmKeyPolicyCommand, TpmKeyType};
use tpm2_vtpm::{VtpmPolicyCommand, vtpm_policy_command_from_parts};

/// The number of policy commands accepted by the kernel.
const KERNEL_POLICY_MAX_COMMANDS: usize = 8;
/// The number of PCR banks accepted by the kernel in `TPM2_PolicyPCR`.
const KERNEL_POLICY_MAX_PCR_BANKS: u32 = 16;
/// The `sizeofSelect` accepted by the kernel in `TPM2_PolicyPCR`.
const KERNEL_POLICY_MAX_PCR_SELECT: usize = 4;
/// The `blobauth` length decoded from hex by the kernel.
const KERNEL_BLOBAUTH_HEX_SIZE: usize = 20;
/// The longest `blobauth` passed verbatim to the kernel.
const KERNEL_BLOBAUTH_MAX_SIZE: usize = 64;

/// Loads a PEM or DER TPMKey file.
#[derive(FromArgs, Debug)]
#[argh(subcommand, name = "load", help_triggers("-h", "--help", "help"))]
pub struct Load {
    /// input file path (defaults to stdin as PEM)
    #[argh(option, short = 'I')]
    pub input: Option<PathBuf>,

    /// parent's TPM handle as an eight characters hex string, or a hierarchy
    /// (40000001, 4000000b, 4000000c) for the TCG H-2 storage primary
    #[argh(positional)]
    pub parent: crate::handle::Handle,

    /// load to the kernel keyring as a trusted key with the given name
    #[argh(option)]
    pub kernel: Option<String>,

    /// authentication value for --kernel: '<hex string>'
    #[argh(option)]
    pub password: Option<String>,
}

impl Task for Load {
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
        let input_bytes = read_file_input(self.input.as_deref())?;
        let tpm_key =
            TpmKeyFile::from_pem(&input_bytes).or_else(|_| TpmKeyFile::from_der(&input_bytes))?;
        let parent = self
            .parent
            .require_value()
            .map_err(|_| anyhow!("handle pattern not allowed: {}", self.parent))?;

        if let Some(name) = &self.kernel {
            return self.load_kernel_key(&tpm_key, name, writer, TpmUint32::new(parent));
        }

        if tpm_key.auth_policy().is_some() {
            return Err(anyhow!("authPolicy extension is not supported for loading"));
        }

        let public = Self::parse_public(tpm_key.public())?;
        let private = Self::parse_private(tpm_key.private())?;

        with_device(task_state.device.clone().as_ref(), |device| -> Result<()> {
            let (parent_public, parent_handle, auth) =
                if let Some(hierarchy) = parent_hierarchy(parent) {
                    // The hierarchy names the parent in the cache.
                    let handle = create_storage_primary(task_state, device, hierarchy)?;
                    (Tpm2bPublic::default(), handle, Auth::default())
                } else {
                    let (parent_public, parent_handle_ref) =
                        Self::parent_from_handle(task_state, device, TpmUint32::new(parent))?;
                    let (parent_handle, _, auth) =
                        task_state.resolve_auth(device, parent_handle_ref)?;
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
                    std::slice::from_ref(&auth),
                )?
            };

            let (object_handle, public) = Self::run_load(
                task_state,
                device,
                parent_handle,
                &object_private,
                &public,
                &[auth],
            )?;

            let policy_blob = if tpm_key.policy().is_empty() {
                None
            } else {
                let mut policy_vec: Vec<Box<dyn VtpmPolicyCommand>> = Vec::new();
                for cmd in tpm_key.policy() {
                    if cmd.cc() == TpmCc::PolicyAuthorize {
                        return Err(anyhow!("PolicyAuthorize is not supported for loading"));
                    }
                    policy_vec.push(vtpm_policy_command_from_parts(cmd.cc(), cmd.body())?);
                }
                Some(policy_vec)
            };

            let vhandle = task_state.save_transient(
                device,
                object_handle,
                &public.inner,
                &parent_public.inner,
                policy_blob.as_deref(),
            )?;

            writeln!(writer, "{vhandle:08x}")?;
            Ok(())
        })
    }

    fn is_local(&self) -> bool {
        self.kernel.is_some()
    }
}

impl Load {
    fn load_kernel_key(
        &self,
        tpm_key: &TpmKeyFile,
        name: &str,
        writer: &mut dyn std::io::Write,
        parent_handle: TpmHandle,
    ) -> Result<()> {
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

        if tpm_key.auth_policy().is_some() {
            return Err(anyhow!("kernel trusted keys do not support authPolicy"));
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
            kernel_policy_check(&public, tpm_key.policy())?
        };

        let blobauth = match self.password.as_deref() {
            Some(password) => kernel_blobauth(
                &hex::decode(password)
                    .map_err(|_| anyhow!("password is not a valid hex string"))?,
            )?,
            None if uses_auth && !tpm_key.empty_auth() => {
                return Err(anyhow!("sealed object requires --password"));
            }
            None => String::new(),
        };

        // Optional fields such as the description are not understood by
        // older kernels. Keep only the fields the kernel consumes.
        let trimmed_key = TpmKeyFile::new()
            .with_kind(tpm_key.kind())
            .with_empty_auth(tpm_key.empty_auth())
            .with_parent(parent_handle)
            .with_policy(tpm_key.policy())
            .with_public_bytes(tpm_key.public())?
            .with_private_bytes(tpm_key.private())?;

        let der = trimmed_key.to_der()?;
        let mut payload = format!("load {}", hex::encode(der));
        if !blobauth.is_empty() {
            payload.push_str(" blobauth=");
            payload.push_str(&blobauth);
        }

        let type_c = CString::new("trusted")
            .map_err(|_| anyhow!("invalid input: type contains null byte"))?;
        let desc_c =
            CString::new(name).map_err(|_| anyhow!("invalid input: name contains null byte"))?;
        let payload_c = CString::new(payload)
            .map_err(|_| anyhow!("invalid input: payload contains null byte"))?;

        let ret = unsafe {
            libc::syscall(
                libc::SYS_add_key,
                type_c.as_ptr(),
                desc_c.as_ptr(),
                payload_c.as_ptr().cast::<libc::c_void>(),
                payload_c.as_bytes().len(),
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

    fn parse_public(public: &[u8]) -> Result<Tpm2bPublic> {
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

    fn run_load(
        task_state: &mut TaskState,
        device: &mut TpmDevice,
        parent_handle: TpmHandle,
        in_private: &tpm2_protocol::data::Tpm2bPrivate,
        in_public: &Tpm2bPublic,
        auths: &[Auth],
    ) -> Result<(TpmHandle, Tpm2bPublic)> {
        let cmd = TpmLoadCommand {
            in_private: *in_private,
            in_public: in_public.clone(),
            handles: [parent_handle],
        };

        let resp = task_state.execute(device, &cmd, auths)?;
        let resp = resp.unmarshal::<TpmLoadResponse>()?;

        task_state.track(device, resp.handles[0])?;
        Ok((resp.handles[0], in_public.clone()))
    }
}

/// Checks an embedded policy against the kernel TPMKey policy contract.
///
/// The kernel accepts a bounded sequence of `TPM2_PolicyPCR`,
/// `TPM2_PolicyAuthValue`, `TPM2_PolicyCommandCode`, `TPM2_PolicyLocality`,
/// `TPM2_PolicyCounterTimer` and `TPM2_PolicyPassword`, and requires their
/// SHA-256 digest to match the object's `authPolicy`.
///
/// Returns `true` if the policy authorizes with the object's `authValue`.
fn kernel_policy_check(public: &TpmtPublic, policy: &[TpmKeyPolicyCommand]) -> Result<bool> {
    if policy.len() > KERNEL_POLICY_MAX_COMMANDS {
        return Err(anyhow!(
            "kernel TPMKey policies are limited to {KERNEL_POLICY_MAX_COMMANDS} commands"
        ));
    }

    if public.name_alg != TpmAlgId::Sha256 {
        return Err(anyhow!(
            "kernel TPMKey policies require a SHA-256 name algorithm"
        ));
    }

    let hash = TpmHash::Sha256;
    let mut digest = vec![0; hash.size()];
    let mut uses_auth = false;

    for command in policy {
        let cc = command.cc();
        let body = command.body().as_slice();
        let malformed = || anyhow!("malformed {cc:?} in the embedded policy");
        let (cc, args) = match cc {
            TpmCc::PolicyPcr => (cc, kernel_policy_pcr_args(body).ok_or_else(malformed)?),
            TpmCc::PolicyCommandCode if body.len() == size_of::<u32>() => (cc, body.to_vec()),
            TpmCc::PolicyLocality if matches!(body, [locality] if *locality != 0) => {
                (cc, body.to_vec())
            }
            TpmCc::PolicyCounterTimer => {
                let operands = kernel_policy_counter_timer_operands(body).ok_or_else(malformed)?;
                (cc, hash.digest(&[operands])?)
            }
            TpmCc::PolicyAuthValue | TpmCc::PolicyPassword if body.is_empty() => {
                // Both extend the policy digest with TPM_CC_PolicyAuthValue.
                uses_auth = true;
                (TpmCc::PolicyAuthValue, Vec::new())
            }
            TpmCc::PolicyCommandCode
            | TpmCc::PolicyLocality
            | TpmCc::PolicyAuthValue
            | TpmCc::PolicyPassword => return Err(malformed()),
            _ => {
                return Err(anyhow!("kernel TPMKey policies do not support {cc:?}"));
            }
        };
        digest = hash.digest(&[&digest, &(cc as u32).to_be_bytes(), &args])?;
    }

    if digest.as_slice() != public.auth_policy.as_ref() {
        return Err(anyhow!(
            "embedded policy does not match the authPolicy of the sealed object"
        ));
    }

    Ok(uses_auth)
}

/// Returns the `TPM2_PolicyPCR` digest arguments in the kernel's validation
/// order: the PCR selection precedes the PCR digest.
fn kernel_policy_pcr_args(body: &[u8]) -> Option<Vec<u8>> {
    let digest_size = TpmHash::Sha256.size();
    let (size, rest) = body.split_first_chunk::<2>()?;
    if usize::from(u16::from_be_bytes(*size)) != digest_size {
        return None;
    }
    let (pcr_digest, pcrs) = rest.split_at_checked(digest_size)?;
    let (count, mut banks) = pcrs.split_first_chunk::<4>()?;
    let count = u32::from_be_bytes(*count);
    if count == 0 || count > KERNEL_POLICY_MAX_PCR_BANKS {
        return None;
    }
    for _ in 0..count {
        let (_, rest) = banks.split_first_chunk::<2>()?;
        let (&size, rest) = rest.split_first()?;
        if usize::from(size) > KERNEL_POLICY_MAX_PCR_SELECT {
            return None;
        }
        banks = rest.get(usize::from(size)..)?;
    }
    banks.is_empty().then(|| [pcrs, pcr_digest].concat())
}

/// Returns `operandB || offset || operation` of a `TPM2_PolicyCounterTimer`.
fn kernel_policy_counter_timer_operands(body: &[u8]) -> Option<&[u8]> {
    let (size, operands) = body.split_first_chunk::<2>()?;
    let size = usize::from(u16::from_be_bytes(*size));
    (size.checked_add(2 * size_of::<u16>()) == Some(operands.len())).then_some(operands)
}

/// Encodes an authorization value as the kernel `blobauth` option.
///
/// The kernel decodes 40 hex digits to 20 bytes, and otherwise copies up to 64
/// bytes of a whitespace-separated option verbatim.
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
