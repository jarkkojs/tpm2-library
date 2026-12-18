// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

use crate::VtpmError;
use std::fmt::Debug;
use tpm2_protocol::{
    TpmError, TpmMarshal, TpmSized, TpmUnmarshal, TpmWriter,
    basic::{Tpm2b, TpmHandle, TpmInt32, TpmUint16, TpmUint32},
    constant::{MAX_BUFFER_SIZE, MAX_DIGEST_SIZE},
    data::{
        Tpm2bDigest, Tpm2bMaxBuffer, Tpm2bName, Tpm2bPublic, TpmCc, TpmEo, TpmiYesNo, TpmlDigest,
        TpmlPcrSelection, TpmtSignature,
    },
    frame::{
        TpmCommand, TpmCommandValue, TpmCommandView, TpmPolicyAuthValueCommand,
        TpmPolicyCommandCodeCommand, TpmPolicyCounterTimerCommand, TpmPolicyCpHashCommand,
        TpmPolicyGetDigestCommand, TpmPolicyNameHashCommand, TpmPolicyNvWrittenCommand,
        TpmPolicyOrCommand, TpmPolicyPasswordCommand, TpmPolicyPcrCommand,
        TpmPolicyPhysicalPresenceCommand, TpmPolicySecretCommand, TpmPolicyTemplateCommand,
    },
};

const ZERO_HANDLE: TpmHandle = TpmUint32::new(0);
const POLICY_HEADER_SIZE: usize = TpmCc::SIZE + TpmUint32::SIZE;

/// One TPM policy command in a cache record.
pub trait VtpmPolicyCommand: Debug + Send + Sync {
    /// Returns the TPM command code.
    fn cc(&self) -> TpmCc;

    /// Returns the marshaled body. For compatibility, typed commands log
    /// encoding failures and return an empty vector. Prefer [`Self::try_body`].
    fn body(&self) -> Vec<u8>;

    /// Returns the marshaled body without the command code or size prefix.
    ///
    /// # Errors
    ///
    /// Returns an error if the command exceeds the cache record limit,
    /// encoding fails, or the size differs from [`Self::len`].
    fn try_body(&self) -> Result<Vec<u8>, VtpmError> {
        let size = self.len();
        if size > crate::MAX_RECORD_SIZE {
            return Err(VtpmError::RecordTooLarge(size));
        }
        let len = size
            .checked_sub(POLICY_HEADER_SIZE)
            .ok_or_else(|| VtpmError::InvalidPolicy(self.cc()))?;
        let mut body = vec![0; len];
        let mut writer = TpmWriter::new(&mut body);
        self.marshal_body(&mut writer).map_err(VtpmError::Marshal)?;
        if writer.len() != len {
            return Err(VtpmError::InvalidPolicy(self.cc()));
        }
        Ok(body)
    }

    /// Consumes the command and reuses its encoded body when available.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::try_body`].
    fn into_body(self: Box<Self>) -> Result<Vec<u8>, VtpmError> {
        self.try_body()
    }

    /// Writes the command body without its command code or size prefix.
    ///
    /// # Errors
    ///
    /// Returns the encoding error if the body is invalid or does not fit.
    fn marshal_body(&self, writer: &mut TpmWriter) -> Result<(), TpmError> {
        writer.write_bytes(&self.body())
    }

    /// Returns the length of the marshaled command (CC + size + body) in bytes.
    fn len(&self) -> usize;

    /// Returns `true` if the command is empty.
    ///
    /// Always returns `false` for policy commands as they contain at least the
    /// command code.
    fn is_empty(&self) -> bool {
        false
    }

    /// Converts this policy step into a typed TPM command using a fixed policy
    /// session handle.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidPolicy`](crate::VtpmError::InvalidPolicy) when the body
    /// cannot be decoded as the parameter area for the command.
    /// Returns [`InvalidCc`](crate::VtpmError::InvalidCc) when the command code
    /// has no mapping to a TPM command in this crate.
    fn to_command(&self) -> Result<TpmCommandValue, VtpmError>;

    /// Returns a boxed clone of the command.
    fn box_clone(&self) -> Box<dyn VtpmPolicyCommand>;
}

impl Clone for Box<dyn VtpmPolicyCommand> {
    fn clone(&self) -> Self {
        self.box_clone()
    }
}

impl PartialEq for Box<dyn VtpmPolicyCommand> {
    fn eq(&self, other: &Self) -> bool {
        self.cc() == other.cc() && self.body() == other.body()
    }
}

impl Eq for Box<dyn VtpmPolicyCommand> {}

impl TryFrom<Box<dyn VtpmPolicyCommand>> for TpmCommandValue {
    type Error = VtpmError;

    fn try_from(command: Box<dyn VtpmPolicyCommand>) -> Result<Self, Self::Error> {
        command.to_command()
    }
}

/// Creates a `VtpmPolicyCommand` from a command code and raw body.
///
/// # Errors
///
/// Returns [`InvalidCc`](crate::VtpmError::InvalidCc) when `cc` is not valid.
/// Returns [`InvalidPolicy`](crate::VtpmError::InvalidPolicy) when `body`
/// violates command-specific constraints.
#[allow(clippy::too_many_lines)]
pub fn vtpm_policy_command_from_parts(
    cc: TpmCc,
    body: &[u8],
) -> Result<Box<dyn VtpmPolicyCommand>, VtpmError> {
    match cc {
        TpmCc::PolicyAuthValue
        | TpmCc::PolicyPassword
        | TpmCc::PolicyGetDigest
        | TpmCc::PolicyPhysicalPresence => {
            if !body.is_empty() {
                return Err(VtpmError::InvalidPolicy(cc));
            }

            Ok(Box::new(VtpmPolicyDefaultCommand {
                cc,
                body: body.into(),
            }))
        }
        TpmCc::PolicyAuthorize => {
            let (command, remainder) =
                VtpmPolicyAuthorizeCommand::unmarshal(body).map_err(VtpmError::Unmarshal)?;

            if !remainder.is_empty() {
                return Err(VtpmError::InvalidPolicy(cc));
            }

            Ok(Box::new(command))
        }
        TpmCc::PolicySecret => {
            let (command, remainder) =
                VtpmPolicySecretCommand::unmarshal(body).map_err(VtpmError::Unmarshal)?;

            if !remainder.is_empty() {
                return Err(VtpmError::InvalidPolicy(cc));
            }

            Ok(Box::new(command))
        }
        TpmCc::PolicyPcr => {
            vtpm_policy_pcr_decode(body)?;
            Ok(Box::new(VtpmPolicyDefaultCommand {
                cc,
                body: body.into(),
            }))
        }
        TpmCc::PolicyOr => {
            let (p_hash_list, rest) = TpmlDigest::unmarshal(body).map_err(VtpmError::Unmarshal)?;
            if !rest.is_empty() {
                return Err(VtpmError::InvalidPolicy(cc));
            }
            let _ = p_hash_list;
            Ok(Box::new(VtpmPolicyDefaultCommand {
                cc,
                body: body.into(),
            }))
        }
        TpmCc::PolicyCommandCode => {
            let (code, rest) = TpmCc::unmarshal(body).map_err(VtpmError::Unmarshal)?;
            if !rest.is_empty() {
                return Err(VtpmError::InvalidPolicy(cc));
            }
            let _ = code;
            Ok(Box::new(VtpmPolicyDefaultCommand {
                cc,
                body: body.into(),
            }))
        }
        TpmCc::PolicyCpHash | TpmCc::PolicyNameHash | TpmCc::PolicyTemplate => {
            let (hash, rest) = Tpm2bDigest::unmarshal(body).map_err(VtpmError::Unmarshal)?;
            if !rest.is_empty() {
                return Err(VtpmError::InvalidPolicy(cc));
            }
            let _ = hash;
            Ok(Box::new(VtpmPolicyDefaultCommand {
                cc,
                body: body.into(),
            }))
        }
        TpmCc::PolicyNvWritten => {
            let (written_set, rest) = TpmiYesNo::unmarshal(body).map_err(VtpmError::Unmarshal)?;
            if !rest.is_empty() {
                return Err(VtpmError::InvalidPolicy(cc));
            }
            let _ = written_set;
            Ok(Box::new(VtpmPolicyDefaultCommand {
                cc,
                body: body.into(),
            }))
        }
        TpmCc::PolicyCounterTimer => {
            vtpm_policy_counter_timer_decode(body)?;
            Ok(Box::new(VtpmPolicyDefaultCommand {
                cc,
                body: body.into(),
            }))
        }
        _ => Err(VtpmError::InvalidCc(cc)),
    }
}

/// Constructs a `VtpmPolicyCommand` from a typed TPM policy command.
///
/// # Errors
///
/// Returns [`InvalidPolicy`](crate::VtpmError::InvalidPolicy) when the command
/// is not representable as a `CommandPolicy` step without additional context.
/// Returns [`InvalidCc`](crate::VtpmError::InvalidCc) when the command code is
/// not supported.
pub fn vtpm_policy_command_from(
    cmd: &TpmCommand,
    object_name: &Tpm2bName,
) -> Result<Box<dyn VtpmPolicyCommand>, VtpmError> {
    let view = TpmCommandView::cast(cmd).map_err(VtpmError::Unmarshal)?;

    match view {
        TpmCommandView::PolicyPcr(_) => {
            let parameters = cmd.parameters().map_err(VtpmError::Unmarshal)?;
            let (pcr_digest, pcrs) =
                Tpm2b::<MAX_DIGEST_SIZE>::cast_prefix(parameters).map_err(VtpmError::Unmarshal)?;
            Ok(Box::new(VtpmPolicyDefaultCommand {
                cc: view.cc(),
                body: [pcrs, pcr_digest.data()].concat(),
            }))
        }
        TpmCommandView::PolicyCounterTimer(_) => {
            let parameters = cmd.parameters().map_err(VtpmError::Unmarshal)?;
            let (operand_b, rest) =
                Tpm2b::<MAX_BUFFER_SIZE>::cast_prefix(parameters).map_err(VtpmError::Unmarshal)?;
            Ok(Box::new(VtpmPolicyDefaultCommand {
                cc: view.cc(),
                body: [operand_b.data(), rest].concat(),
            }))
        }
        TpmCommandView::PolicyOr(_)
        | TpmCommandView::PolicyCommandCode(_)
        | TpmCommandView::PolicyCpHash(_)
        | TpmCommandView::PolicyNameHash(_)
        | TpmCommandView::PolicyTemplate(_)
        | TpmCommandView::PolicyNvWritten(_) => Ok(Box::new(VtpmPolicyDefaultCommand {
            cc: view.cc(),
            body: cmd.parameters().map_err(VtpmError::Unmarshal)?.to_vec(),
        })),
        TpmCommandView::PolicySecret(_) => vtpm_policy_secret_from_command(cmd, object_name),
        TpmCommandView::PolicyAuthValue(_)
        | TpmCommandView::PolicyPassword(_)
        | TpmCommandView::PolicyGetDigest(_)
        | TpmCommandView::PolicyPhysicalPresence(_) => Ok(Box::new(VtpmPolicyDefaultCommand {
            cc: view.cc(),
            body: Vec::new(),
        })),
        _ => Err(VtpmError::InvalidCc(view.cc())),
    }
}

/// Decodes a `TPM2_PolicyPCR` body.
///
/// The body follows `openssl_tpm2_engine` and the policy digest order:
/// `TPML_PCR_SELECTION || pcrDigest`, where `pcrDigest` has no size prefix and
/// may be empty.
fn vtpm_policy_pcr_decode(body: &[u8]) -> Result<(TpmlPcrSelection, Tpm2bDigest), VtpmError> {
    let (pcrs, pcr_digest) = TpmlPcrSelection::unmarshal(body).map_err(VtpmError::Unmarshal)?;
    let pcr_digest = Tpm2bDigest::try_from(pcr_digest)
        .map_err(|_| VtpmError::InvalidPolicy(TpmCc::PolicyPcr))?;
    Ok((pcrs, pcr_digest))
}

/// Decodes a `TPM2_PolicyCounterTimer` body.
///
/// The body follows `openssl_tpm2_engine` and the policy digest order:
/// `operandB || offset || operation`, where `operandB` has no size prefix and
/// spans the bytes before the trailing `offset` and `operation`.
fn vtpm_policy_counter_timer_decode(
    body: &[u8],
) -> Result<(Tpm2bMaxBuffer, TpmUint16, TpmEo), VtpmError> {
    let operand_len = body
        .len()
        .checked_sub(TpmUint16::SIZE + TpmEo::SIZE)
        .ok_or(VtpmError::InvalidPolicy(TpmCc::PolicyCounterTimer))?;
    let (operand_b, rest) = body.split_at(operand_len);
    let operand_b = Tpm2bMaxBuffer::try_from(operand_b)
        .map_err(|_| VtpmError::InvalidPolicy(TpmCc::PolicyCounterTimer))?;
    let (offset, rest) = TpmUint16::unmarshal(rest).map_err(VtpmError::Unmarshal)?;
    let (operation, _) = TpmEo::unmarshal(rest).map_err(VtpmError::Unmarshal)?;
    Ok((operand_b, offset, operation))
}

fn vtpm_policy_secret_from_command(
    command: &TpmCommand,
    object_name: &Tpm2bName,
) -> Result<Box<dyn VtpmPolicyCommand>, VtpmError> {
    let inner = command
        .unmarshal::<TpmPolicySecretCommand>()
        .map_err(VtpmError::Unmarshal)?;
    let [object_handle_hint, _] = inner.handles;

    Ok(Box::new(VtpmPolicySecretCommand {
        object_handle_hint,
        object_name: *object_name,
        policy_ref: inner.policy_ref,
    }))
}

pub(crate) fn vtpm_marshal_policy_list(
    policies: &[Box<dyn VtpmPolicyCommand>],
    writer: &mut TpmWriter,
) -> Result<(), VtpmError> {
    let count = TpmUint32::try_from(policies.len())
        .map_err(|_| VtpmError::TooManyPolicies(policies.len()))?;
    count.marshal(writer).map_err(VtpmError::Marshal)?;

    for command in policies {
        let cc = command.cc();
        let len = command
            .len()
            .checked_sub(POLICY_HEADER_SIZE)
            .ok_or(VtpmError::InvalidPolicy(cc))?;
        let body_len = TpmUint32::try_from(len).map_err(|_| VtpmError::RecordTooLarge(len))?;
        cc.marshal(writer).map_err(VtpmError::Marshal)?;
        body_len.marshal(writer).map_err(VtpmError::Marshal)?;
        let start = writer.len();
        command.marshal_body(writer).map_err(VtpmError::Marshal)?;
        if writer.len().checked_sub(start) != Some(len) {
            return Err(VtpmError::InvalidPolicy(cc));
        }
    }
    Ok(())
}

/// Maximum number of policy commands in a cached replay sequence.
pub const MAX_POLICY_COMMANDS: usize = 24;

#[allow(clippy::type_complexity)]
pub(crate) fn vtpm_unmarshal_policy_list(
    buffer: &[u8],
) -> Result<(Vec<Box<dyn VtpmPolicyCommand>>, &[u8]), VtpmError> {
    let (count, mut tail) = TpmUint32::unmarshal(buffer).map_err(VtpmError::Unmarshal)?;
    let count = count.value() as usize;

    if count > MAX_POLICY_COMMANDS {
        return Err(VtpmError::TooManyPolicies(count));
    }

    let mut policy = Vec::with_capacity(count);

    for _ in 0..count {
        let (cc, tail_next) = TpmCc::unmarshal(tail).map_err(VtpmError::Unmarshal)?;
        let (len_u32, tail_next) = TpmUint32::unmarshal(tail_next).map_err(VtpmError::Unmarshal)?;
        let len = len_u32.value() as usize;

        if tail_next.len() < len {
            return Err(VtpmError::Unmarshal(TpmError::UnexpectedEnd {
                offset: buffer.len() - tail_next.len(),
                needed: len,
                available: tail_next.len(),
            }));
        }

        let (body, tail_next) = tail_next.split_at(len);
        tail = tail_next;

        policy.push(vtpm_policy_command_from_parts(cc, body)?);
    }

    Ok((policy, tail))
}

/// A generic policy command with an uninterpreted body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VtpmPolicyDefaultCommand {
    pub cc: TpmCc,
    pub body: Vec<u8>,
}

impl VtpmPolicyCommand for VtpmPolicyDefaultCommand {
    fn cc(&self) -> TpmCc {
        self.cc
    }

    fn body(&self) -> Vec<u8> {
        self.body.clone()
    }

    fn into_body(self: Box<Self>) -> Result<Vec<u8>, VtpmError> {
        let size = self.len();
        if size > crate::MAX_RECORD_SIZE {
            return Err(VtpmError::RecordTooLarge(size));
        }
        Ok(self.body)
    }

    fn marshal_body(&self, writer: &mut TpmWriter) -> Result<(), TpmError> {
        writer.write_bytes(&self.body)
    }

    fn len(&self) -> usize {
        POLICY_HEADER_SIZE + self.body.len()
    }

    #[allow(clippy::too_many_lines)]
    fn to_command(&self) -> Result<TpmCommandValue, VtpmError> {
        match self.cc {
            TpmCc::PolicyAuthValue => {
                let inner = TpmPolicyAuthValueCommand {
                    handles: [ZERO_HANDLE],
                };
                Ok(TpmCommandValue::PolicyAuthValue(inner))
            }
            TpmCc::PolicyGetDigest => {
                let inner = TpmPolicyGetDigestCommand {
                    handles: [ZERO_HANDLE],
                };
                Ok(TpmCommandValue::PolicyGetDigest(inner))
            }
            TpmCc::PolicyPassword => {
                let inner = TpmPolicyPasswordCommand {
                    handles: [ZERO_HANDLE],
                };
                Ok(TpmCommandValue::PolicyPassword(inner))
            }
            TpmCc::PolicyPhysicalPresence => {
                let inner = TpmPolicyPhysicalPresenceCommand {
                    handles: [ZERO_HANDLE],
                };
                Ok(TpmCommandValue::PolicyPhysicalPresence(inner))
            }
            TpmCc::PolicyPcr => {
                let (pcrs, pcr_digest) = vtpm_policy_pcr_decode(&self.body)?;
                let inner = TpmPolicyPcrCommand {
                    pcr_digest,
                    pcrs,
                    handles: [ZERO_HANDLE],
                };

                Ok(TpmCommandValue::PolicyPcr(inner))
            }
            TpmCc::PolicyOr => {
                let (p_hash_list, rest) =
                    TpmlDigest::unmarshal(self.body.as_slice()).map_err(VtpmError::Unmarshal)?;
                if !rest.is_empty() {
                    return Err(VtpmError::InvalidPolicy(self.cc));
                }

                let inner = TpmPolicyOrCommand {
                    handles: [ZERO_HANDLE],
                    p_hash_list,
                };

                Ok(TpmCommandValue::PolicyOr(inner))
            }
            TpmCc::PolicyCommandCode => {
                let (code, rest) =
                    TpmCc::unmarshal(self.body.as_slice()).map_err(VtpmError::Unmarshal)?;
                if !rest.is_empty() {
                    return Err(VtpmError::InvalidPolicy(self.cc));
                }
                let inner = TpmPolicyCommandCodeCommand {
                    handles: [ZERO_HANDLE],
                    code,
                };
                Ok(TpmCommandValue::PolicyCommandCode(inner))
            }
            TpmCc::PolicyCpHash => {
                let (cp_hash_a, rest) =
                    Tpm2bDigest::unmarshal(self.body.as_slice()).map_err(VtpmError::Unmarshal)?;
                if !rest.is_empty() {
                    return Err(VtpmError::InvalidPolicy(self.cc));
                }
                let inner = TpmPolicyCpHashCommand {
                    handles: [ZERO_HANDLE],
                    cp_hash_a,
                };
                Ok(TpmCommandValue::PolicyCpHash(inner))
            }
            TpmCc::PolicyNameHash => {
                let (name_hash, rest) =
                    Tpm2bDigest::unmarshal(self.body.as_slice()).map_err(VtpmError::Unmarshal)?;
                if !rest.is_empty() {
                    return Err(VtpmError::InvalidPolicy(self.cc));
                }
                let inner = TpmPolicyNameHashCommand {
                    handles: [ZERO_HANDLE],
                    name_hash,
                };
                Ok(TpmCommandValue::PolicyNameHash(inner))
            }
            TpmCc::PolicyTemplate => {
                let (template_hash, rest) =
                    Tpm2bDigest::unmarshal(self.body.as_slice()).map_err(VtpmError::Unmarshal)?;
                if !rest.is_empty() {
                    return Err(VtpmError::InvalidPolicy(self.cc));
                }
                let inner = TpmPolicyTemplateCommand {
                    handles: [ZERO_HANDLE],
                    template_hash,
                };
                Ok(TpmCommandValue::PolicyTemplate(inner))
            }
            TpmCc::PolicyNvWritten => {
                let (written_set, rest) =
                    TpmiYesNo::unmarshal(self.body.as_slice()).map_err(VtpmError::Unmarshal)?;
                if !rest.is_empty() {
                    return Err(VtpmError::InvalidPolicy(self.cc));
                }
                let inner = TpmPolicyNvWrittenCommand {
                    handles: [ZERO_HANDLE],
                    written_set,
                };
                Ok(TpmCommandValue::PolicyNvWritten(inner))
            }
            TpmCc::PolicyCounterTimer => {
                let (operand_b, offset, operation) = vtpm_policy_counter_timer_decode(&self.body)?;
                let inner = TpmPolicyCounterTimerCommand {
                    handles: [ZERO_HANDLE],
                    operand_b,
                    offset,
                    operation,
                };
                Ok(TpmCommandValue::PolicyCounterTimer(inner))
            }
            other => Err(VtpmError::InvalidCc(other)),
        }
    }

    fn box_clone(&self) -> Box<dyn VtpmPolicyCommand> {
        Box::new(self.clone())
    }
}

/// The command structure for `TPM2_PolicyAuthorize`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VtpmPolicyAuthorizeCommand {
    pub key_sign: Tpm2bPublic,
    pub policy_ref: Tpm2bDigest,
    pub policy_signature: TpmtSignature,
}

impl VtpmPolicyCommand for VtpmPolicyAuthorizeCommand {
    fn cc(&self) -> TpmCc {
        TpmCc::PolicyAuthorize
    }

    fn body(&self) -> Vec<u8> {
        self.try_body().unwrap_or_else(|error| {
            log::error!("PolicyAuthorize: {error:#}");
            Vec::new()
        })
    }

    fn marshal_body(&self, writer: &mut TpmWriter) -> Result<(), TpmError> {
        self.marshal(writer)
    }

    fn len(&self) -> usize {
        POLICY_HEADER_SIZE + TpmSized::len(self)
    }

    fn to_command(&self) -> Result<TpmCommandValue, VtpmError> {
        Err(VtpmError::InvalidPolicy(self.cc()))
    }

    fn box_clone(&self) -> Box<dyn VtpmPolicyCommand> {
        Box::new(self.clone())
    }
}

impl TpmSized for VtpmPolicyAuthorizeCommand {
    const SIZE: usize = Tpm2bPublic::SIZE + Tpm2bDigest::SIZE + TpmtSignature::SIZE;

    fn len(&self) -> usize {
        self.key_sign.len() + self.policy_ref.len() + self.policy_signature.len()
    }
}

impl TpmMarshal for VtpmPolicyAuthorizeCommand {
    fn marshal(&self, writer: &mut TpmWriter) -> Result<(), TpmError> {
        self.key_sign.marshal(writer)?;
        self.policy_ref.marshal(writer)?;
        self.policy_signature.marshal(writer)?;

        Ok(())
    }
}

impl TpmUnmarshal for VtpmPolicyAuthorizeCommand {
    fn unmarshal(buffer: &[u8]) -> Result<(Self, &[u8]), TpmError> {
        let (key_sign, remainder) = Tpm2bPublic::unmarshal(buffer)?;
        let (policy_ref, remainder) = Tpm2bDigest::unmarshal(remainder)?;
        let (policy_signature, remainder) = TpmtSignature::unmarshal(remainder)?;

        Ok((
            Self {
                key_sign,
                policy_ref,
                policy_signature,
            },
            remainder,
        ))
    }
}

/// The command structure for `TPM2_PolicySecret`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VtpmPolicySecretCommand {
    pub object_handle_hint: TpmHandle,
    pub object_name: Tpm2bName,
    pub policy_ref: Tpm2bDigest,
}

impl VtpmPolicyCommand for VtpmPolicySecretCommand {
    fn cc(&self) -> TpmCc {
        TpmCc::PolicySecret
    }

    fn body(&self) -> Vec<u8> {
        self.try_body().unwrap_or_else(|error| {
            log::error!("PolicySecret: {error:#}");
            Vec::new()
        })
    }

    fn marshal_body(&self, writer: &mut TpmWriter) -> Result<(), TpmError> {
        self.marshal(writer)
    }

    fn len(&self) -> usize {
        POLICY_HEADER_SIZE + TpmSized::len(self)
    }

    fn to_command(&self) -> Result<TpmCommandValue, VtpmError> {
        let inner = TpmPolicySecretCommand {
            nonce_tpm: Tpm2bDigest::default(),
            cp_hash_a: Tpm2bDigest::default(),
            policy_ref: self.policy_ref,
            expiration: TpmInt32::new(0),
            handles: [self.object_handle_hint, ZERO_HANDLE],
        };
        Ok(TpmCommandValue::PolicySecret(inner))
    }

    fn box_clone(&self) -> Box<dyn VtpmPolicyCommand> {
        Box::new(self.clone())
    }
}

impl TpmSized for VtpmPolicySecretCommand {
    const SIZE: usize = TpmHandle::SIZE + Tpm2bName::SIZE + Tpm2bDigest::SIZE;

    fn len(&self) -> usize {
        self.object_handle_hint.len() + self.object_name.len() + self.policy_ref.len()
    }
}

impl TpmMarshal for VtpmPolicySecretCommand {
    fn marshal(&self, writer: &mut TpmWriter) -> Result<(), TpmError> {
        self.object_handle_hint.marshal(writer)?;
        self.object_name.marshal(writer)?;
        self.policy_ref.marshal(writer)?;

        Ok(())
    }
}

impl TpmUnmarshal for VtpmPolicySecretCommand {
    fn unmarshal(buffer: &[u8]) -> Result<(Self, &[u8]), TpmError> {
        let (object_handle_hint, remainder) = TpmHandle::unmarshal(buffer)?;
        let (object_name, remainder) = Tpm2bName::unmarshal(remainder)?;
        let (policy_ref, remainder) = Tpm2bDigest::unmarshal(remainder)?;

        Ok((
            Self {
                object_handle_hint,
                object_name,
                policy_ref,
            },
            remainder,
        ))
    }
}
