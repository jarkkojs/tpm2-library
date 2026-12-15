// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

use crate::{
    command::load::{KERNEL_BLOBAUTH_HEX_SIZE, KERNEL_BLOBAUTH_MAX_SIZE},
    error::device_err,
    handle::Handle,
    pcr::read_all_pcrs,
    task::{Auth, TaskState},
};
use anyhow::{Context, Result, anyhow, ensure};
use std::{
    collections::HashMap,
    fmt,
    fs::File,
    io::{IsTerminal, Read},
    os::fd::FromRawFd,
    str::FromStr,
};
use tpm2_crypto::{TpmPublicTemplate, tpm_make_name};
use tpm2_device::TpmDevice;
use tpm2_policy_language::{TpmPolicyContext, TpmPolicyExpression};
use tpm2_protocol::{
    basic::{TpmHandle, TpmUint16, TpmUint32},
    data::{
        Tpm2bAuth, Tpm2bData, Tpm2bDigest, Tpm2bName, Tpm2bPublic, Tpm2bSensitiveCreate, TpmAlgId,
        TpmEccCurve, TpmHt, TpmRh, TpmaObject, TpmlPcrSelection, TpmsEccParms, TpmsEccPoint,
        TpmtEccScheme, TpmtKdfScheme, TpmtPublic, TpmtSymDefObject, TpmuPublicId, TpmuPublicParms,
        TpmuSymKeyBits, TpmuSymMode,
    },
    frame::{
        TpmAuthCommands, TpmCommandValue as TpmCommand, TpmCreatePrimaryCommand,
        TpmCreatePrimaryResponse,
    },
};
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct SealedPassword {
    pub bytes: Zeroizing<Vec<u8>>,
    pub from_fd: bool,
}

impl fmt::Debug for SealedPassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl FromStr for SealedPassword {
    type Err = anyhow::Error;

    fn from_str(input: &str) -> Result<Self> {
        let Some(number) = input.strip_prefix("fd:") else {
            return Ok(Self {
                bytes: Zeroizing::new(hex::decode(input).context("invalid hex password")?),
                from_fd: false,
            });
        };
        let fd: i32 = number.parse().context("invalid password descriptor")?;
        ensure!(fd >= 3, "use a separate password descriptor (3 or higher)");
        let copy = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
        if copy < 0 {
            return Err(std::io::Error::last_os_error()).context("password descriptor");
        }
        // SAFETY: F_DUPFD_CLOEXEC returned a new descriptor owned by this file.
        let file = unsafe { File::from_raw_fd(copy) };
        ensure!(
            !file.is_terminal(),
            "refusing to read a password from a terminal"
        );
        let mut bytes = Zeroizing::new(Vec::with_capacity(KERNEL_BLOBAUTH_MAX_SIZE + 2));
        file.take((KERNEL_BLOBAUTH_MAX_SIZE + 2) as u64)
            .read_to_end(&mut bytes)?;
        if bytes.last() == Some(&b'\n') {
            bytes.pop();
        }
        ensure!(
            !bytes.is_empty()
                && bytes.len() <= KERNEL_BLOBAUTH_MAX_SIZE
                && bytes.len() != 2 * KERNEL_BLOBAUTH_HEX_SIZE
                && bytes.iter().all(u8::is_ascii_graphic),
            "expected 1 to {KERNEL_BLOBAUTH_MAX_SIZE} printable ASCII characters without spaces, except length {}",
            2 * KERNEL_BLOBAUTH_HEX_SIZE
        );
        Ok(Self {
            bytes,
            from_fd: true,
        })
    }
}

fn parse_handle_target(s: &str) -> Result<TpmHandle, String> {
    match s {
        "owner" => Ok(TpmUint32::new(TpmRh::Owner as u32)),
        "platform" => Ok(TpmUint32::new(TpmRh::Platform as u32)),
        "endorsement" => Ok(TpmUint32::new(TpmRh::Endorsement as u32)),
        "null" => Ok(TpmUint32::new(TpmRh::Null as u32)),
        "lockout" => Ok(TpmUint32::new(TpmRh::Lockout as u32)),
        _ => {
            let handle = Handle::from_str(s).map_err(|e| e.to_string())?;
            let value = handle.value().ok_or("handle pattern not allowed here")?;
            Ok(TpmUint32::new(value))
        }
    }
}

/// Parses `<handle>:<hex>` or `<handle>:hmac:<hex>`.
///
/// # Errors
///
/// Returns an error when the string is not formatted correctly, the handle is
/// invalid, or the hex value is malformed.
pub fn parse_auth(s: &str) -> Result<(TpmHandle, Auth), String> {
    let (handle_str, auth_str) = s
        .split_once(':')
        .ok_or_else(|| "expected <handle>:<hex> or <handle>:hmac:<hex>".to_string())?;

    let handle_str = handle_str.trim();
    let auth_str = auth_str.trim();

    let handle = parse_handle_target(handle_str)?;
    let auth = if let Some(hex) = auth_str.strip_prefix("hmac:") {
        let value = parse_password(Some(hex)).map_err(|e| e.to_string())?;
        if value.as_ref().iter().all(|&byte| byte == 0) {
            return Err("HMAC requires a nonzero authorization value".to_string());
        }
        Auth::Hmac(value)
    } else {
        Auth::Password(hex::decode(auth_str).map_err(|e| e.to_string())?)
    };

    Ok((handle, auth))
}

/// Builds a map of handle-specific authorizations.
///
/// # Errors
///
/// Returns an error if the `TPM2SH_AUTH` environment variable contains
/// malformed authentication entries.
pub fn build_auth_map(auth_entries: &[(TpmHandle, Auth)]) -> Result<HashMap<TpmHandle, Auth>> {
    let mut map = HashMap::new();

    if let Ok(env_str) = std::env::var("TPM2SH_AUTH") {
        for s in env_str.split(',') {
            if s.trim().is_empty() {
                continue;
            }
            let (handle, auth) = parse_auth(s).map_err(|e| anyhow!("invalid TPM2SH_AUTH: {e}"))?;
            map.insert(handle, auth);
        }
    }

    for (handle, auth) in auth_entries {
        map.insert(*handle, auth.clone());
    }

    Ok(map)
}

/// Parses a password into a TPM authorization value.
///
/// # Errors
///
/// Returns an error when the hex string is malformed or the password is too
/// long.
pub fn parse_password(password: Option<&str>) -> Result<Tpm2bAuth> {
    match password {
        Some(hex_str) => Tpm2bAuth::try_from(
            hex::decode(hex_str)
                .map_err(|_| anyhow!("password is not a valid hex string"))?
                .as_slice(),
        )
        .map_err(|_| anyhow!("capacity exceeded")),
        None => Ok(Tpm2bAuth::default()),
    }
}

fn parse_auth_attributes(
    password: Option<&str>,
    policy_expression: Option<&str>,
    lock: bool,
) -> TpmaObject {
    let mut attributes = TpmaObject::empty();

    if !lock {
        attributes |= TpmaObject::NO_DA;
    }
    if password.is_some() || policy_expression.is_none() {
        attributes |= TpmaObject::USER_WITH_AUTH;
    }
    if policy_expression.is_some() {
        attributes |= TpmaObject::ADMIN_WITH_POLICY;
    }

    attributes
}

/// Creates object attributes for `TPM2_Create` / `TPM2_CreatePrimary`.
///
/// Usage bits (`DECRYPT`, `SIGN_ENCRYPT`, `RESTRICTED`) come from the
/// algorithm string. Created objects also get `FIXED_TPM`, `FIXED_PARENT`,
/// and `SENSITIVE_DATA_ORIGIN`.
///
/// # Errors
///
/// Returns an error when attribute construction fails.
pub fn parse_creation_attributes(
    password: Option<&str>,
    policy_expression: Option<&str>,
    lock: bool,
    alg: &TpmPublicTemplate,
) -> Result<TpmaObject> {
    let mut attributes =
        TpmaObject::FIXED_TPM | TpmaObject::FIXED_PARENT | TpmaObject::SENSITIVE_DATA_ORIGIN;
    attributes |= parse_auth_attributes(password, policy_expression, lock);
    attributes |= alg.usage_attributes();
    Ok(attributes)
}

/// Creates object attributes for `TPM2_Import`.
///
/// Imported keys are not TPM-generated, so they omit `FIXED_TPM`,
/// `FIXED_PARENT`, and `SENSITIVE_DATA_ORIGIN`. Usage bits come from the
/// algorithm string.
///
/// # Errors
///
/// Returns an error when attribute construction fails.
pub fn parse_import_attributes(
    password: Option<&str>,
    policy_expression: Option<&str>,
    lock: bool,
    alg: &TpmPublicTemplate,
) -> Result<TpmaObject> {
    Ok(parse_auth_attributes(password, policy_expression, lock) | alg.usage_attributes())
}

/// Resolves the policy expression (if any) into a policy digest and a list of
/// commands.
///
/// # Errors
///
/// Returns an error when policy parsing, name resolution, or PCR reading fails.
#[allow(clippy::type_complexity)]
pub fn build_policy_command_list(
    policy_expression: Option<&str>,
    task_state: &mut TaskState,
    device: &mut TpmDevice,
    name_alg: TpmAlgId,
) -> Result<(Tpm2bDigest, Vec<(TpmCommand, TpmAuthCommands)>)> {
    let (digest, commands) = compile_policy(policy_expression, task_state, device, name_alg)?;
    ensure!(
        !commands
            .iter()
            .any(|(cmd, _)| matches!(cmd, TpmCommand::PolicyAuthValue(_))),
        "authvalue() is supported only by seal"
    );
    Ok((digest, commands))
}

pub(super) fn compile_policy(
    policy_expression: Option<&str>,
    task_state: &mut TaskState,
    device: &mut TpmDevice,
    name_alg: TpmAlgId,
) -> Result<(Tpm2bDigest, Vec<(TpmCommand, TpmAuthCommands)>)> {
    if let Some(expression) = policy_expression {
        let pcrs = read_all_pcrs(device)?;
        let names = fetch_handle_names(task_state, device)?;

        let policy_context = {
            let mut b = TpmPolicyContext::builder().with_names(names);
            for (alg, bank) in pcrs {
                b = b.with_pcr_bank(alg, bank);
            }
            b.build().context("policy")?
        };
        let ast = TpmPolicyExpression::parse(expression, &policy_context).context("policy")?;
        let compiled = ast.compile(name_alg, &policy_context).context("policy")?;
        let (commands, final_digest) = compiled.into_parts();

        Ok((final_digest, commands))
    } else {
        Ok((Tpm2bDigest::default(), Vec::new()))
    }
}

/// Returns the default symmetric parameters (AES-128-CFB) used to wrap the
/// sensitive area of storage and sealed objects.
#[must_use]
pub fn default_symmetric() -> TpmtSymDefObject {
    TpmtSymDefObject {
        algorithm: TpmAlgId::Aes,
        key_bits: TpmuSymKeyBits::Aes(TpmUint16::from(128)),
        mode: TpmuSymMode::Aes(TpmAlgId::Cfb),
    }
}

/// Returns the hierarchy named by a TPMKey parent handle.
///
/// TPMKey files can name the owner, endorsement or platform hierarchy instead
/// of a loaded parent. The parent is then the storage primary created from
/// [`storage_primary_template`].
#[must_use]
pub fn parent_hierarchy(handle: u32) -> Option<TpmRh> {
    match TpmRh::try_from(handle) {
        Ok(rh @ (TpmRh::Owner | TpmRh::Endorsement | TpmRh::Platform)) => Some(rh),
        _ => None,
    }
}

/// Returns the TCG H-2 ECC NIST P-256 storage primary template.
///
/// TPMKey hierarchy parents are recreated from this template, which is also
/// used by the kernel trusted-key backend.
#[must_use]
pub fn storage_primary_template() -> TpmtPublic {
    TpmtPublic {
        object_type: TpmAlgId::Ecc,
        name_alg: TpmAlgId::Sha256,
        object_attributes: TpmaObject::FIXED_TPM
            | TpmaObject::FIXED_PARENT
            | TpmaObject::SENSITIVE_DATA_ORIGIN
            | TpmaObject::USER_WITH_AUTH
            | TpmaObject::NO_DA
            | TpmaObject::RESTRICTED
            | TpmaObject::DECRYPT,
        auth_policy: Tpm2bDigest::default(),
        parameters: TpmuPublicParms::Ecc(TpmsEccParms {
            symmetric: default_symmetric(),
            scheme: TpmtEccScheme::default(),
            curve_id: TpmEccCurve::NistP256,
            kdf: TpmtKdfScheme::default(),
        }),
        unique: TpmuPublicId::Ecc(TpmsEccPoint::default()),
    }
}

/// Creates the storage primary of a TPMKey hierarchy parent.
///
/// The handle is tracked, and flushed when the task finishes.
///
/// # Errors
///
/// Returns an error if `TPM2_CreatePrimary` fails or the handle is already
/// tracked.
pub fn create_storage_primary(
    task_state: &mut TaskState,
    device: &mut TpmDevice,
    hierarchy: TpmRh,
) -> Result<TpmHandle> {
    let hierarchy_handle = TpmUint32::new(hierarchy as u32);
    let cmd = TpmCreatePrimaryCommand {
        in_sensitive: Tpm2bSensitiveCreate::default(),
        in_public: Tpm2bPublic {
            inner: storage_primary_template(),
        },
        outside_info: Tpm2bData::default(),
        creation_pcr: TpmlPcrSelection::default(),
        handles: [hierarchy_handle],
    };
    let auth = task_state.auth_for(hierarchy_handle);
    let resp = task_state.execute(device, &cmd, Some(&auth))?;
    let [handle] = resp.unmarshal::<TpmCreatePrimaryResponse>()?.handles;
    task_state.track(device, handle)?;
    Ok(handle)
}

/// Constructs a `TpmtPublic` structure from a template, attributes, and policy.
///
/// Restricted storage parents get AES-128-CFB wrapping. Other objects keep a
/// NULL symmetric definition.
///
/// # Errors
///
/// Returns an error if the template conversion fails.
pub fn resolve_public_template(
    template: &TpmPublicTemplate,
    attributes: TpmaObject,
    auth_policy: Tpm2bDigest,
) -> Result<TpmtPublic> {
    let symmetric = if template.is_storage_parent() {
        default_symmetric()
    } else {
        TpmtSymDefObject::default()
    };

    let template_with_attrs = template
        .clone()
        .with_object_attributes(attributes)
        .with_auth_policy(auth_policy)
        .with_symmetric(symmetric);

    Ok((&template_with_attrs).try_into()?)
}

/// Fetches the mapping of handles in the given class to their names from the
/// device.
///
/// # Errors
///
/// Returns an error if fetching handles fails.
pub fn fetch_device_names(
    device: &mut TpmDevice,
    class: TpmHt,
) -> Result<HashMap<TpmHandle, Tpm2bName>> {
    let mut map = HashMap::new();
    let handles = device.fetch_handles(class).map_err(device_err)?;

    for h in handles {
        if let Ok((_, name)) = device.read_public(h) {
            map.insert(h, name);
        }
    }

    Ok(map)
}

/// Fetches a map of all available names: persistent handles, and either the
/// virtual handles of the vTPM cache or the physical transient handles.
fn fetch_handle_names(
    state: &mut TaskState,
    device: &mut TpmDevice,
) -> Result<HashMap<TpmHandle, Tpm2bName>> {
    let mut map = fetch_device_names(device, TpmHt::Persistent)?;

    if let Some(cache) = &state.cache {
        for (vhandle, key) in cache.key_iter() {
            let name = tpm_make_name(key.public())?;
            map.insert(vhandle, name);
        }
    } else {
        map.extend(fetch_device_names(device, TpmHt::Transient)?);
    }

    Ok(map)
}
