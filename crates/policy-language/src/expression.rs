// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

use crate::{
    MAX_OR_BRANCHES, TpmPolicyContext, TpmPolicyError, TpmPolicySession, build_and_branch,
};
use std::borrow::Cow;
use std::fmt;
use tpm2_crypto::TpmHash;
use tpm2_protocol::{
    basic::{TpmHandle, TpmInt32},
    data::{
        Tpm2bDigest, Tpm2bName, Tpm2bNonce, TpmAlgId, TpmCc, TpmHt, TpmRh, TpmlDigest,
        TpmlPcrSelection,
    },
    frame::{
        TpmAuthCommands, TpmCommandValue as TpmCommand, TpmFrame, TpmPolicyAuthValueCommand,
        TpmPolicyCommandCodeCommand, TpmPolicyOrCommand, TpmPolicyPcrCommand,
        TpmPolicySecretCommand,
    },
};

/// Compiled TPM policy command stream and resulting policy digest.
/// Each alternative ends in the same `PolicyOR`, followed by the common suffix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TpmCompiledPolicy {
    commands: Vec<(TpmCommand, TpmAuthCommands)>,
    digest: Tpm2bDigest,
}

impl TpmCompiledPolicy {
    /// Borrows the compiled commands and their authorization areas.
    #[must_use]
    pub fn commands(&self) -> &[(TpmCommand, TpmAuthCommands)] {
        &self.commands
    }

    /// Returns the resulting policy digest.
    #[must_use]
    pub const fn digest(&self) -> Tpm2bDigest {
        self.digest
    }

    /// Consumes the compiled policy and returns its command stream and digest.
    #[must_use]
    pub fn into_parts(self) -> (Vec<(TpmCommand, TpmAuthCommands)>, Tpm2bDigest) {
        (self.commands, self.digest)
    }
}

/// A parsed TPM policy expression.
#[derive(Debug, Eq, Clone, PartialEq)]
pub enum TpmPolicyExpression {
    AuthValue,
    CommandCode(TpmCc),
    Pcr {
        selections: TpmlPcrSelection,
        digest: Option<Tpm2bDigest>,
    },
    Secret {
        auth_handle: Box<TpmPolicyExpression>,
        copy_ref: Option<Tpm2bDigest>,
    },
    And(Vec<TpmPolicyExpression>),
    Or(Vec<TpmPolicyExpression>),
    Handle(TpmHandle),
}

impl fmt::Display for TpmPolicyExpression {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TpmPolicyExpression::AuthValue => f.write_str("authvalue()"),
            TpmPolicyExpression::CommandCode(code) => {
                f.write_str("cc(")?;
                for ch in crate::command_name(*code) {
                    write!(f, "{ch}")?;
                }
                f.write_str(")")
            }
            TpmPolicyExpression::Pcr { selections, digest } => {
                f.write_str("pcr(")?;
                for (i, bank) in selections.iter().enumerate() {
                    if i != 0 {
                        f.write_str("+")?;
                    }
                    match TpmHash::try_from(bank.hash) {
                        Ok(alg) => write!(f, "{alg}:"),
                        Err(_) => write!(f, "0x{:04x}:", bank.hash.value()),
                    }?;
                    for (j, index) in bank.pcr_select.indices().enumerate() {
                        if j != 0 {
                            f.write_str(",")?;
                        }
                        write!(f, "{index}")?;
                    }
                }
                if let Some(digest) = digest {
                    f.write_str(":")?;
                    for byte in digest.iter() {
                        write!(f, "{byte:02x}")?;
                    }
                }
                f.write_str(")")
            }
            TpmPolicyExpression::Secret {
                auth_handle,
                copy_ref,
            } => {
                write!(f, "secret({auth_handle}")?;
                if let Some(cr) = copy_ref {
                    f.write_str(", copy_ref:")?;
                    for byte in cr.iter() {
                        write!(f, "{byte:02x}")?;
                    }
                }
                write!(f, ")")
            }
            Self::And(expressions) | Self::Or(expressions) => {
                let separator = if matches!(self, Self::And(_)) {
                    " and "
                } else {
                    " or "
                };
                f.write_str("(")?;
                for (i, expression) in expressions.iter().enumerate() {
                    if i != 0 {
                        f.write_str(separator)?;
                    }
                    write!(f, "{expression}")?;
                }
                f.write_str(")")
            }
            TpmPolicyExpression::Handle(handle) => write!(f, "{handle:08x}"),
        }
    }
}

impl TpmPolicyExpression {
    /// Parses one complete policy expression using the supplied PCR context.
    ///
    /// # Errors
    ///
    /// Returns a [`TpmPolicyError`] for invalid syntax, malformed handles,
    /// invalid PCR selections, or trailing tokens.
    pub fn parse(
        input: &str,
        context: &TpmPolicyContext,
    ) -> Result<TpmPolicyExpression, TpmPolicyError> {
        let tokens = crate::tokenize(input);
        let mut iter = tokens.iter().peekable();
        let expr = crate::parse_expression(&mut iter, context)?;

        match iter.next() {
            None => Ok(expr),
            Some(token) => Err(TpmPolicyError::UnexpectedToken(token.to_string())),
        }
    }

    /// Reconstructs an expression from a sequence of TPM policy commands.
    ///
    /// # Errors
    ///
    /// Returns a [`TpmPolicyError`] variant if an unexpected command is found
    /// or if the sequence of commands is logically inconsistent.
    pub fn from_commands<'a>(
        command_list: impl IntoIterator<Item = &'a TpmCommand>,
    ) -> Result<TpmPolicyExpression, TpmPolicyError> {
        let mut current_branch = Vec::new();
        let mut branches = Vec::new();
        let mut digests = None;

        for command_body in command_list {
            match command_body {
                TpmCommand::PolicyAuthValue(_) => current_branch.push(Self::AuthValue),
                TpmCommand::PolicyCommandCode(cmd) => {
                    current_branch.push(Self::CommandCode(cmd.code));
                }
                TpmCommand::PolicyPcr(cmd) => {
                    let selections = cmd.pcrs;
                    let digest = Some(cmd.pcr_digest);
                    let expr = TpmPolicyExpression::Pcr { selections, digest };
                    current_branch.push(expr);
                }
                TpmCommand::PolicySecret(cmd) => {
                    let auth_handle = Box::new(TpmPolicyExpression::Handle(cmd.handles[0]));

                    let copy_ref = if cmd.policy_ref.as_ref().is_empty() {
                        None
                    } else {
                        Some(cmd.policy_ref)
                    };

                    let expr = TpmPolicyExpression::Secret {
                        auth_handle,
                        copy_ref,
                    };
                    current_branch.push(expr);
                }
                TpmCommand::PolicyOr(cmd) => {
                    let list = digests.get_or_insert(&cmd.p_hash_list);
                    if *list != &cmd.p_hash_list || current_branch.is_empty() {
                        return Err(TpmPolicyError::UnexpectedBranches);
                    }
                    branches.push(build_and_branch(std::mem::take(&mut current_branch)));
                }
                _ => return Err(TpmPolicyError::InvalidCc(command_body.cc())),
            }
        }

        if let Some(list) = digests {
            if branches.len() != list.len() || !(2..=MAX_OR_BRANCHES).contains(&branches.len()) {
                return Err(TpmPolicyError::MissingBranches);
            }
            current_branch.insert(0, Self::Or(branches));
        }
        Ok(build_and_branch(current_branch))
    }

    /// Compiles the expression into typed commands and a policy digest.
    ///
    /// Computes the digest in software using `session_hash_alg`. The context
    /// supplies object Names and PCR values. The caller supplies authorization
    /// for `PolicySecret` when executing the commands, not during compilation.
    ///
    /// # Errors
    ///
    /// Returns [`TpmPolicyError::InvalidExpression`] for a missing object Name
    /// or an invalid expression, or [`TpmPolicyError::MissingPcrDigest`] for
    /// a missing PCR value. Propagates command construction and hashing errors.
    pub fn compile(
        &self,
        session_hash_alg: TpmAlgId,
        context: &TpmPolicyContext,
    ) -> Result<TpmCompiledPolicy, TpmPolicyError> {
        let mut command_list: Vec<(TpmCommand, TpmAuthCommands)> = Vec::new();
        let mut software_session = TpmPolicySession::new(session_hash_alg)?;

        let expression = self.normalize();
        let final_digest =
            expression.compile_walk(&mut command_list, &mut software_session, context)?;
        Ok(TpmCompiledPolicy {
            commands: command_list,
            digest: final_digest,
        })
    }

    /// Rewrites the expression so that an OR never follows other terms in an
    /// AND chain.
    ///
    /// `TPM2_PolicyOR` resets the digest. Preserve earlier assertions by
    /// putting them in each alternative. A chain
    /// `p and (b1 or b2) and s` is therefore distributed into
    /// `((p and b1) or (p and b2)) and s`.
    fn normalize(&self) -> TpmPolicyExpression {
        match self {
            TpmPolicyExpression::And(terms) => {
                let mut chain: Vec<TpmPolicyExpression> = Vec::new();
                let flattened = terms.iter().flat_map(|term| match term.normalize() {
                    TpmPolicyExpression::And(inner) => inner,
                    other => vec![other],
                });

                for term in flattened {
                    match term {
                        TpmPolicyExpression::Or(branches) if !chain.is_empty() => {
                            let prefix = std::mem::take(&mut chain);
                            let branches = branches
                                .into_iter()
                                .map(|branch| {
                                    let mut terms = prefix.clone();
                                    terms.push(branch);
                                    TpmPolicyExpression::And(terms).normalize()
                                })
                                .collect();
                            chain.push(TpmPolicyExpression::Or(branches));
                        }
                        term => chain.push(term),
                    }
                }

                build_and_branch(chain)
            }
            TpmPolicyExpression::Or(branches) => {
                TpmPolicyExpression::Or(branches.iter().map(Self::normalize).collect())
            }
            expr => expr.clone(),
        }
    }

    fn compile_walk<'a>(
        &'a self,
        command_list: &mut Vec<(TpmCommand, TpmAuthCommands)>,
        software_session: &mut TpmPolicySession,
        context: &'a TpmPolicyContext,
    ) -> Result<Tpm2bDigest, TpmPolicyError> {
        match self {
            TpmPolicyExpression::AuthValue => {
                let cmd = TpmPolicyAuthValueCommand {
                    handles: [0.into()],
                };
                command_list.push((TpmCommand::PolicyAuthValue(cmd), TpmAuthCommands::new()));
                software_session.policy_auth_value()?;
                Ok(software_session.get_digest())
            }
            TpmPolicyExpression::CommandCode(code) => {
                let cmd = TpmPolicyCommandCodeCommand {
                    handles: [0.into()],
                    code: *code,
                };
                command_list.push((TpmCommand::PolicyCommandCode(cmd), TpmAuthCommands::new()));
                software_session.policy_command_code(cmd.code)?;
                Ok(software_session.get_digest())
            }
            TpmPolicyExpression::And(branches) => {
                for branch in branches {
                    branch.compile_walk(command_list, software_session, context)?;
                }
                Ok(software_session.get_digest())
            }
            expr @ TpmPolicyExpression::Or { .. } => {
                expr.compile_walk_or(command_list, software_session, context)
            }
            expr @ TpmPolicyExpression::Pcr { .. } => {
                expr.compile_walk_pcr(command_list, software_session, context)
            }
            expr @ TpmPolicyExpression::Secret { .. } => {
                expr.compile_walk_secret(command_list, software_session, context)
            }
            TpmPolicyExpression::Handle(_) => Err(TpmPolicyError::InvalidExpression),
        }
    }

    fn compile_walk_pcr(
        &self,
        command_list: &mut Vec<(TpmCommand, TpmAuthCommands)>,
        software_session: &mut TpmPolicySession,
        context: &TpmPolicyContext,
    ) -> Result<Tpm2bDigest, TpmPolicyError> {
        let TpmPolicyExpression::Pcr { selections, digest } = self else {
            return Err(TpmPolicyError::InvalidExpression);
        };

        let pcr_digest = if let Some(digest) = digest {
            *digest
        } else {
            let mut pcr_data = Vec::new();
            for selection in selections.iter() {
                let bank_pcrs = context
                    .pcrs
                    .get(&selection.hash)
                    .ok_or(TpmPolicyError::MissingPcrDigest)?;

                for index in selection.pcr_select.indices() {
                    let value = bank_pcrs
                        .get(&index)
                        .ok_or(TpmPolicyError::MissingPcrDigest)?;
                    pcr_data.push(value.as_ref());
                }
            }
            software_session.hash_alg.digest_tpm2b(&pcr_data)?
        };

        if pcr_digest.as_ref().len() != software_session.hash_alg.size() {
            return Err(TpmPolicyError::InvalidPcrDigest);
        }

        let cmd = TpmPolicyPcrCommand {
            pcr_digest,
            pcrs: *selections,
            handles: [0.into()],
        };

        command_list.push((TpmCommand::PolicyPcr(cmd), TpmAuthCommands::new()));
        software_session.policy_pcr(&cmd)?;

        Ok(software_session.get_digest())
    }

    fn compile_walk_secret<'a>(
        &'a self,
        command_list: &mut Vec<(TpmCommand, TpmAuthCommands)>,
        software_session: &mut TpmPolicySession,
        context: &'a TpmPolicyContext,
    ) -> Result<Tpm2bDigest, TpmPolicyError> {
        let TpmPolicyExpression::Secret {
            auth_handle,
            copy_ref,
        } = self
        else {
            return Err(TpmPolicyError::InvalidExpression);
        };

        let TpmPolicyExpression::Handle(handle) = &**auth_handle else {
            return Err(TpmPolicyError::InvalidExpression);
        };

        let h_val: u32 = (*handle).into();

        let ht_byte = (h_val >> 24) as u8;
        let ht =
            TpmHt::try_from(ht_byte).map_err(|_| TpmPolicyError::InvalidHandleType(ht_byte))?;

        let name = match ht {
            TpmHt::Persistent | TpmHt::Transient => Cow::Borrowed(
                context
                    .names
                    .get(handle)
                    .ok_or(TpmPolicyError::InvalidExpression)?,
            ),
            TpmHt::Permanent => {
                let rh = TpmRh::try_from(h_val)
                    .map_err(|_| TpmPolicyError::InvalidHandleType(ht_byte))?;
                match rh {
                    TpmRh::Owner | TpmRh::Endorsement | TpmRh::Platform | TpmRh::Lockout => {
                        let handle_bytes = (rh as u32).to_be_bytes();
                        let name = Tpm2bName::try_from(handle_bytes.as_slice())
                            .map_err(|_| TpmPolicyError::InvalidHandleType(ht_byte))?;
                        Cow::Owned(name)
                    }
                    _ => return Err(TpmPolicyError::InvalidHandleType(ht_byte)),
                }
            }
            _ => return Err(TpmPolicyError::InvalidHandleType(ht_byte)),
        };

        let policy_ref = copy_ref.unwrap_or_default();
        let cmd = TpmPolicySecretCommand {
            nonce_tpm: Tpm2bNonce::default(),
            cp_hash_a: Tpm2bDigest::default(),
            policy_ref,
            expiration: TpmInt32::new(0),
            handles: [h_val.into(), 0.into()],
        };

        command_list.push((TpmCommand::PolicySecret(cmd), TpmAuthCommands::new()));
        software_session.policy_secret(name.as_ref(), &policy_ref)?;
        Ok(software_session.get_digest())
    }

    fn compile_walk_or<'a>(
        &'a self,
        command_list: &mut Vec<(TpmCommand, TpmAuthCommands)>,
        software_session: &mut TpmPolicySession,
        context: &'a TpmPolicyContext,
    ) -> Result<Tpm2bDigest, TpmPolicyError> {
        let TpmPolicyExpression::Or(branches) = self else {
            return Err(TpmPolicyError::InvalidExpression);
        };

        if branches.len() < 2 {
            return Err(TpmPolicyError::MissingBranches);
        }
        if branches.len() > MAX_OR_BRANCHES {
            return Err(TpmPolicyError::TooManyBranches);
        }
        let mut digest_list = TpmlDigest::new();
        let mut paths = Vec::with_capacity(branches.len());
        for branch in branches {
            let mut path = Vec::new();
            software_session.policy_restart()?;
            let digest = branch.compile_walk(&mut path, software_session, context)?;
            if path.is_empty()
                || !path
                    .iter()
                    .all(|(cmd, _)| matches!(cmd, TpmCommand::PolicyPcr(_)))
            {
                return Err(TpmPolicyError::InvalidExpression);
            }
            paths.push(path);

            digest_list
                .try_push(digest)
                .map_err(|_| TpmPolicyError::TooManyBranches)?;
        }

        let or_cmd = TpmPolicyOrCommand {
            p_hash_list: digest_list,
            handles: [0.into()],
        };
        for path in paths {
            command_list.extend(path);
            command_list.push((TpmCommand::PolicyOr(or_cmd), TpmAuthCommands::new()));
        }
        software_session.policy_or(&or_cmd)?;

        Ok(software_session.get_digest())
    }
}
