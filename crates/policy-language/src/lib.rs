// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

//! TPM 2.0 policy expressions and their compiled commands and digests.
//!
//! Supply object Names and PCR values in a [`TpmPolicyContext`]. Parse an
//! expression with [`TpmPolicyExpression::parse`], then call
//! [`TpmPolicyExpression::compile`] to compute a [`TpmCompiledPolicy`]
//! without opening a device. Use [`TpmPolicyExpression::from_commands`]
//! to reconstruct an expression from a sequence of policy commands.

#![deny(clippy::all)]
#![deny(clippy::pedantic)]

mod error;
mod expression;

pub use error::TpmPolicyError;
pub use expression::{TpmCompiledPolicy, TpmPolicyExpression};

use std::{collections::HashMap, fmt, iter::Peekable, slice::Iter};

use tpm2_crypto::TpmHash;
use tpm2_protocol::{
    TpmMarshal, TpmSized, TpmWriter,
    basic::TpmHandle,
    constant::TPM_PCR_SELECT_MAX,
    data::{
        Tpm2bDigest, Tpm2bName, Tpm2bNonce, TpmAlgId, TpmCc, TpmHt, TpmlPcrSelection,
        TpmsPcrSelect, TpmsPcrSelection,
    },
    frame::{TpmPolicyOrCommand, TpmPolicyPcrCommand},
};

/// Pre-resolved data needed for policy execution.
///
/// This structure must be populated by the caller and passed to
/// [`TpmPolicyExpression::compile()`].
#[derive(Debug, Clone, Default)]
pub struct TpmPolicyContext {
    names: HashMap<TpmHandle, Tpm2bName>,
    pcrs: HashMap<TpmAlgId, HashMap<u32, Tpm2bDigest>>,
    pcr_count: usize,
}

/// Builder for [`TpmPolicyContext`].
#[derive(Debug, Clone, Default)]
pub struct TpmPolicyContextBuilder {
    names: HashMap<TpmHandle, Tpm2bName>,
    pcrs: HashMap<TpmAlgId, HashMap<u32, Tpm2bDigest>>,
}

impl TpmPolicyContext {
    /// Parses selections for a target with `pcr_count` PCRs per bank.
    /// No bank values are assumed: each PCR assertion must supply a digest
    /// before compilation.
    #[must_use]
    pub fn offline(pcr_count: usize) -> Self {
        Self {
            pcr_count,
            ..Self::default()
        }
    }
    /// Creates a new context builder.
    #[must_use]
    pub fn builder() -> TpmPolicyContextBuilder {
        TpmPolicyContextBuilder::new()
    }
    pub(crate) fn new(
        names: HashMap<TpmHandle, Tpm2bName>,
        pcrs: HashMap<TpmAlgId, HashMap<u32, Tpm2bDigest>>,
    ) -> Result<Self, TpmPolicyError> {
        let mut pcr_count = 0;

        for bank in pcrs.values() {
            if pcr_count == 0 {
                pcr_count = bank.len();
            }

            if pcr_count != bank.len() {
                return Err(TpmPolicyError::PcrCountMismatch);
            }
        }

        Ok(Self {
            names,
            pcrs,
            pcr_count,
        })
    }

    /// Borrows the Name associated with a handle, if present.
    #[must_use]
    pub fn name(&self, handle: TpmHandle) -> Option<&Tpm2bName> {
        self.names.get(&handle)
    }
}

impl TpmPolicyContextBuilder {
    /// Initializes a new context builder.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds or replaces a name for a handle.
    #[must_use]
    pub fn with_name(mut self, handle: impl Into<TpmHandle>, name: Tpm2bName) -> Self {
        self.names.insert(handle.into(), name);
        self
    }

    /// Adds or replaces names for handles.
    #[must_use]
    pub fn with_names<I>(mut self, names: I) -> Self
    where
        I: IntoIterator<Item = (TpmHandle, Tpm2bName)>,
    {
        self.names.extend(names);
        self
    }

    /// Adds or replaces a PCR bank.
    #[must_use]
    pub fn with_pcr_bank<I>(mut self, alg: TpmAlgId, pcrs: I) -> Self
    where
        I: IntoIterator<Item = (u32, Tpm2bDigest)>,
    {
        self.pcrs.insert(alg, pcrs.into_iter().collect());
        self
    }

    /// Builds a policy context.
    ///
    /// # Errors
    ///
    /// Returns [`TpmPolicyError::PcrCountMismatch`] if the PCR banks have
    /// different numbers of registers.
    pub fn build(self) -> Result<TpmPolicyContext, TpmPolicyError> {
        TpmPolicyContext::new(self.names, self.pcrs)
    }
}

/// Parses a PCR selection string (e.g., "sha1:0,1+sha256:7") into a
/// `TpmlPcrSelection` using context from the `TpmPolicyContext`.
fn parse_tpml_pcr_selection_str(
    selection_str: &str,
    context: &TpmPolicyContext,
) -> Result<TpmlPcrSelection, TpmPolicyError> {
    let mut list = TpmlPcrSelection::new();
    let pcr_select_size = context.pcr_count.div_ceil(8);
    if pcr_select_size > TPM_PCR_SELECT_MAX as usize {
        return Err(TpmPolicyError::PcrSelectionTooLarge);
    }

    for part in selection_str.split('+') {
        let (alg_str, indices_str) = part
            .split_once(':')
            .ok_or(TpmPolicyError::InvalidPcrSelection)?;

        let alg = alg_str
            .parse::<TpmHash>()
            .map_err(|_| TpmPolicyError::InvalidPcrDigestAlgorithm)?;

        if !context.pcrs.is_empty() && !context.pcrs.contains_key(&alg.into()) {
            return Err(TpmPolicyError::MissingPcrBank(alg));
        }

        let indices: Vec<u32> = indices_str
            .split(',')
            .map(str::parse)
            .collect::<Result<_, _>>()
            .map_err(|_| TpmPolicyError::InvalidPcrSelection)?;

        let mut pcr_select_bytes = vec![0u8; pcr_select_size];
        for &pcr_index in &indices {
            let pcr_index = pcr_index as usize;
            if pcr_index >= context.pcr_count {
                return Err(TpmPolicyError::PcrIndexTooLarge);
            }
            pcr_select_bytes[pcr_index / 8] |= 1 << (pcr_index % 8);
        }

        list.try_push(TpmsPcrSelection {
            hash: alg.into(),
            pcr_select: TpmsPcrSelect::try_from(pcr_select_bytes.as_slice())
                .map_err(|_| TpmPolicyError::PcrDigestTooLarge)?,
        })
        .map_err(|_| TpmPolicyError::PcrSelectionTooLarge)?;
    }
    Ok(list)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token<'a> {
    And,
    Or,
    LParen,
    RParen,
    Comma,
    Ident(&'a str),
}

impl fmt::Display for Token<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Token::And => write!(f, "'and'"),
            Token::Or => write!(f, "'or'"),
            Token::LParen => write!(f, "'('"),
            Token::RParen => write!(f, "')'"),
            Token::Comma => write!(f, "','"),
            Token::Ident(s) => write!(f, "'{s}'"),
        }
    }
}

fn tokenize(input: &str) -> Vec<Token<'_>> {
    let mut tokens = Vec::new();
    let mut chars = input.char_indices().peekable();

    while let Some((i, c)) = chars.next() {
        match c {
            '(' => tokens.push(Token::LParen),
            ')' => tokens.push(Token::RParen),
            ',' => tokens.push(Token::Comma),
            c if c.is_whitespace() => {}
            _ => {
                let start = i;
                let mut end = i + c.len_utf8();

                while let Some(&(_, next_char)) = chars.peek() {
                    if next_char.is_whitespace() || "(),".contains(next_char) {
                        break;
                    }
                    let (next_i, _) = chars.next().unwrap();
                    end = next_i + next_char.len_utf8();
                }

                let ident_slice = &input[start..end];
                match ident_slice {
                    "and" => tokens.push(Token::And),
                    "or" => tokens.push(Token::Or),
                    _ => tokens.push(Token::Ident(ident_slice)),
                }
            }
        }
    }
    tokens
}

fn parse_expression<'a>(
    tokens: &mut Peekable<Iter<'a, Token<'a>>>,
    context: &TpmPolicyContext,
) -> Result<TpmPolicyExpression, TpmPolicyError> {
    parse_or(tokens, context)
}

fn parse_binary_expression<'a, F, G>(
    tokens: &mut Peekable<Iter<'a, Token<'a>>>,
    mut operand_parser: F,
    operator: &Token,
    mut expression_combiner: G,
    context: &TpmPolicyContext,
) -> Result<TpmPolicyExpression, TpmPolicyError>
where
    F: FnMut(
        &mut Peekable<Iter<'a, Token<'a>>>,
        &TpmPolicyContext,
    ) -> Result<TpmPolicyExpression, TpmPolicyError>,
    G: FnMut(TpmPolicyExpression, TpmPolicyExpression) -> TpmPolicyExpression,
{
    let mut node = operand_parser(tokens, context)?;
    while tokens.peek() == Some(&operator) {
        tokens.next();
        let rhs = operand_parser(tokens, context)?;
        node = expression_combiner(node, rhs);
    }
    Ok(node)
}

fn parse_or<'a>(
    tokens: &mut Peekable<Iter<'a, Token<'a>>>,
    context: &TpmPolicyContext,
) -> Result<TpmPolicyExpression, TpmPolicyError> {
    parse_binary_expression(
        tokens,
        parse_and,
        &Token::Or,
        |lhs, rhs| match lhs {
            TpmPolicyExpression::Or(mut terms) => {
                terms.push(rhs);
                TpmPolicyExpression::Or(terms)
            }
            _ => TpmPolicyExpression::Or(vec![lhs, rhs]),
        },
        context,
    )
}

fn parse_and<'a>(
    tokens: &mut Peekable<Iter<'a, Token<'a>>>,
    context: &TpmPolicyContext,
) -> Result<TpmPolicyExpression, TpmPolicyError> {
    parse_binary_expression(
        tokens,
        parse_primary,
        &Token::And,
        |lhs, rhs| match lhs {
            TpmPolicyExpression::And(mut factors) => {
                factors.push(rhs);
                TpmPolicyExpression::And(factors)
            }
            _ => TpmPolicyExpression::And(vec![lhs, rhs]),
        },
        context,
    )
}

fn parse_primary<'a>(
    tokens: &mut Peekable<Iter<'a, Token<'a>>>,
    context: &TpmPolicyContext,
) -> Result<TpmPolicyExpression, TpmPolicyError> {
    let token = tokens.next().ok_or(TpmPolicyError::UnexpectedEnd)?;

    match token {
        Token::LParen => {
            let expr = parse_or(tokens, context)?;
            if tokens.next() != Some(&Token::RParen) {
                return Err(TpmPolicyError::ParenthesisMismatch);
            }
            Ok(expr)
        }
        Token::Ident(name) => match *name {
            "authvalue" => {
                if tokens.next() != Some(&Token::LParen) || tokens.next() != Some(&Token::RParen) {
                    return Err(TpmPolicyError::InvalidExpression);
                }
                Ok(TpmPolicyExpression::AuthValue)
            }
            "pcr" => Ok(parse_pcr_call(tokens, context)?),
            "secret" => Ok(parse_secret_call(tokens, context)?),
            _ => parse_literal(name),
        },
        _ => Err(TpmPolicyError::InvalidToken(token.to_string())),
    }
}

fn parse_literal(s: &str) -> Result<TpmPolicyExpression, TpmPolicyError> {
    if s.len() != 8 {
        return Err(TpmPolicyError::InvalidToken(s.to_string()));
    }

    let raw =
        u32::from_str_radix(s, 16).map_err(|_| TpmPolicyError::InvalidToken(s.to_string()))?;

    let ht_byte = (raw >> 24) as u8;
    TpmHt::try_from(ht_byte).map_err(|_| TpmPolicyError::InvalidHandleType(ht_byte))?;

    Ok(TpmPolicyExpression::Handle(TpmHandle::from(raw)))
}

fn parse_pcr_call<'a>(
    tokens: &mut Peekable<Iter<'a, Token<'a>>>,
    context: &TpmPolicyContext,
) -> Result<TpmPolicyExpression, TpmPolicyError> {
    match tokens.next() {
        Some(Token::LParen) => {}
        Some(actual_token) => {
            return Err(TpmPolicyError::InvalidToken(actual_token.to_string()));
        }
        None => {
            return Err(TpmPolicyError::UnexpectedEnd);
        }
    }

    let mut buf = String::new();
    loop {
        match tokens.next() {
            Some(Token::RParen) => break,
            Some(Token::Ident(s)) => buf.push_str(s),
            Some(Token::Comma) => buf.push(','),
            Some(tok @ (Token::And | Token::Or | Token::LParen)) => {
                return Err(TpmPolicyError::InvalidToken(tok.to_string()));
            }
            None => return Err(TpmPolicyError::UnexpectedEnd),
        }
    }

    if let Some((selection_part, digest_part)) = buf.rsplit_once(':')
        && let Ok(selections) = parse_tpml_pcr_selection_str(selection_part, context)
        && let Ok(digest_bytes) = hex::decode(digest_part)
        && let Ok(digest) = Tpm2bDigest::try_from(digest_bytes.as_slice())
    {
        return Ok(TpmPolicyExpression::Pcr {
            selections,
            digest: Some(digest),
        });
    }

    let selections = parse_tpml_pcr_selection_str(&buf, context)?;
    Ok(TpmPolicyExpression::Pcr {
        selections,
        digest: None,
    })
}

fn parse_secret_call<'a>(
    tokens: &mut Peekable<Iter<'a, Token<'a>>>,
    context: &TpmPolicyContext,
) -> Result<TpmPolicyExpression, TpmPolicyError> {
    match tokens.next() {
        Some(Token::LParen) => {}
        Some(actual_token) => {
            return Err(TpmPolicyError::InvalidToken(actual_token.to_string()));
        }
        None => {
            return Err(TpmPolicyError::UnexpectedEnd);
        }
    }

    let auth_handle =
        parse_or(tokens, context).map_err(|e| TpmPolicyError::InvalidToken(e.to_string()))?;

    let copy_ref = match tokens.peek() {
        Some(Token::Comma) => {
            tokens.next();

            let copy_ref_ident = match tokens.next() {
                Some(Token::Ident(s)) => s,
                Some(actual_token) => {
                    return Err(TpmPolicyError::InvalidToken(actual_token.to_string()));
                }
                None => {
                    return Err(TpmPolicyError::UnexpectedEnd);
                }
            };

            let (key, value) = copy_ref_ident
                .split_once(':')
                .ok_or_else(|| TpmPolicyError::InvalidToken((*copy_ref_ident).to_string()))?;

            if key != "copy_ref" {
                return Err(TpmPolicyError::InvalidToken((*copy_ref_ident).to_string()));
            }

            let bytes = hex::decode(value)
                .map_err(|_| TpmPolicyError::InvalidToken((*copy_ref_ident).to_string()))?;

            if bytes.is_empty() {
                None
            } else {
                let digest = Tpm2bDigest::try_from(bytes.as_slice())
                    .map_err(|_| TpmPolicyError::InvalidToken((*copy_ref_ident).to_string()))?;
                Some(digest)
            }
        }
        Some(Token::RParen) => None,
        Some(actual_token) => {
            return Err(TpmPolicyError::InvalidToken(actual_token.to_string()));
        }
        None => {
            return Err(TpmPolicyError::UnexpectedEnd);
        }
    };

    match tokens.next() {
        Some(Token::RParen) => {}
        Some(actual_token) => {
            return Err(TpmPolicyError::InvalidToken(actual_token.to_string()));
        }
        None => {
            return Err(TpmPolicyError::UnexpectedEnd);
        }
    }

    Ok(TpmPolicyExpression::Secret {
        auth_handle: Box::new(auth_handle),
        copy_ref,
    })
}

/// A session that simulates TPM policy digest calculations in software.
struct TpmPolicySession {
    digest: Tpm2bDigest,
    hash_alg: TpmHash,
    digest_size: usize,
}

impl TpmPolicySession {
    /// Creates a new software policy session.
    fn new(hash_alg: TpmAlgId) -> Result<Self, TpmPolicyError> {
        let hash_alg = TpmHash::try_from(hash_alg)?;
        let digest_size = hash_alg.size();
        let digest = Tpm2bDigest::try_from(vec![0; digest_size].as_slice())
            .map_err(TpmPolicyError::Marshal)?;
        Ok(Self {
            digest,
            hash_alg,
            digest_size,
        })
    }

    fn policy_auth_value(&mut self) -> Result<(), TpmPolicyError> {
        let code = (TpmCc::PolicyAuthValue as u32).to_be_bytes();
        let digest = self.hash_alg.digest(&[self.digest.as_ref(), &code])?;
        self.digest = Tpm2bDigest::try_from(digest.as_slice())?;
        Ok(())
    }

    /// Applies a `TPM2_PolicyPCR` action to the session.
    fn policy_pcr(&mut self, cmd: &TpmPolicyPcrCommand) -> Result<(), TpmPolicyError> {
        let mut pcrs_bytes = vec![0u8; TpmlPcrSelection::SIZE];
        let pcrs_bytes_len = {
            let mut writer = TpmWriter::new(&mut pcrs_bytes);
            cmd.pcrs
                .marshal(&mut writer)
                .map_err(TpmPolicyError::Marshal)?;
            writer.len()
        };
        pcrs_bytes.truncate(pcrs_bytes_len);

        let cc_bytes = (TpmCc::PolicyPcr as u32).to_be_bytes();
        let chunks: Vec<&[u8]> = vec![
            self.digest.as_ref(),
            &cc_bytes,
            &pcrs_bytes,
            cmd.pcr_digest.as_ref(),
        ];

        let new_digest_bytes = self
            .hash_alg
            .digest(&chunks)
            .map_err(TpmPolicyError::Crypto)?;
        self.digest =
            Tpm2bDigest::try_from(new_digest_bytes.as_slice()).map_err(TpmPolicyError::Marshal)?;
        Ok(())
    }

    /// Applies a `TPM2_PolicyOR` action to the session.
    fn policy_or(&mut self, cmd: &TpmPolicyOrCommand) -> Result<(), TpmPolicyError> {
        let mut digests_as_bytes = Vec::with_capacity(cmd.p_hash_list.len() * self.digest_size);
        for digest in cmd.p_hash_list.iter() {
            digests_as_bytes.extend_from_slice(digest.as_ref());
        }

        let zero_digest = Tpm2bDigest::try_from(vec![0; self.digest_size].as_slice())
            .map_err(TpmPolicyError::Marshal)?;
        self.digest = zero_digest;

        let cc_bytes = (TpmCc::PolicyOr as u32).to_be_bytes();
        let chunks: Vec<&[u8]> = vec![self.digest.as_ref(), &cc_bytes, digests_as_bytes.as_slice()];

        let new_digest_bytes = self
            .hash_alg
            .digest(&chunks)
            .map_err(TpmPolicyError::Crypto)?;
        self.digest =
            Tpm2bDigest::try_from(new_digest_bytes.as_slice()).map_err(TpmPolicyError::Marshal)?;
        Ok(())
    }

    /// Applies a `TPM2_PolicySecret` action to the session.
    fn policy_secret(
        &mut self,
        auth_handle_name: &Tpm2bName,
        policy_ref: &Tpm2bNonce,
    ) -> Result<(), TpmPolicyError> {
        let cc_bytes = (TpmCc::PolicySecret as u32).to_be_bytes();

        let first_chunks: Vec<&[u8]> =
            vec![self.digest.as_ref(), &cc_bytes, auth_handle_name.as_ref()];

        let first_digest_bytes = self
            .hash_alg
            .digest(&first_chunks)
            .map_err(TpmPolicyError::Crypto)?;
        let first_digest = Tpm2bDigest::try_from(first_digest_bytes.as_slice())
            .map_err(TpmPolicyError::Marshal)?;

        let second_chunks: Vec<&[u8]> = vec![first_digest.as_ref(), policy_ref.as_ref()];

        let new_digest_bytes = self
            .hash_alg
            .digest(&second_chunks)
            .map_err(TpmPolicyError::Crypto)?;
        self.digest =
            Tpm2bDigest::try_from(new_digest_bytes.as_slice()).map_err(TpmPolicyError::Marshal)?;
        Ok(())
    }

    /// Applies a `TPM2_PolicyRestart` action to the session.
    fn policy_restart(&mut self) -> Result<(), TpmPolicyError> {
        self.digest = Tpm2bDigest::try_from(vec![0; self.digest_size].as_slice())
            .map_err(TpmPolicyError::Marshal)?;
        Ok(())
    }

    /// Retrieves the final policy digest from the session.
    fn get_digest(&self) -> Tpm2bDigest {
        self.digest
    }
}

/// Conditionally wraps a list of expressions in `Expression::And`.
/// If the list contains exactly one item, it is returned directly.
fn build_and_branch(mut branch: Vec<TpmPolicyExpression>) -> TpmPolicyExpression {
    if branch.len() == 1 {
        match branch.pop() {
            Some(expr) => expr,
            None => TpmPolicyExpression::And(Vec::new()),
        }
    } else {
        TpmPolicyExpression::And(branch)
    }
}
