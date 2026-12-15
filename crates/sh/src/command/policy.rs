// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use crate::{cli::Task, task::TaskState};
use anyhow::{Context, Result, ensure};
use argh::FromArgs;
use openssl::{pkey::PKey, sign::Signer};
use std::{fs, io::Write, path::PathBuf};
use tpm2_crypto::TpmHash;
use tpm2_policy_language::{TpmPolicyContext, TpmPolicyExpression};
use tpm2_protocol::data::{Tpm2bDigest, Tpm2bNonce};
use zeroize::Zeroizing;

/// Compute or sign a policy digest without a TPM.
#[derive(FromArgs, Debug)]
#[argh(subcommand, name = "policy", help_triggers("-h", "--help", "help"))]
pub struct Policy {
    /// policy hash algorithm, e.g., sha256
    #[argh(positional)]
    hash: TpmHash,

    /// policy expression, e.g., 'pcr(sha256:11)'
    #[argh(positional)]
    expression: String,

    /// concatenated PCR values in hexadecimal, in selection order
    #[argh(option)]
    data: Option<String>,

    /// PEM private key for signing the digest and policyRef
    #[argh(option)]
    sign: Option<PathBuf>,

    /// literal policyRef text for --sign (default: empty)
    #[argh(option, long = "policy-ref")]
    reference: Option<String>,

    /// new binary output file (default: hexadecimal on standard output)
    #[argh(option, short = 'O')]
    output: Option<PathBuf>,
}

// Bind the values before compilation distributes AND terms over OR branches.
fn bind_pcrs(expr: &mut TpmPolicyExpression, hash: TpmHash, data: &mut &[u8]) -> Result<()> {
    match expr {
        TpmPolicyExpression::And(terms) | TpmPolicyExpression::Or(terms) => {
            for term in terms {
                bind_pcrs(term, hash, data)?;
            }
        }
        TpmPolicyExpression::Pcr { selections, digest } if digest.is_none() => {
            let mut size = 0;
            for bank in selections.iter() {
                let count: u32 = bank.pcr_select.iter().map(|b| b.count_ones()).sum();
                size += count as usize * TpmHash::try_from(bank.hash)?.size();
            }
            let values = data
                .split_off(..size)
                .context("missing PCR values: supply --data in selection order")?;
            *digest = Some(Tpm2bDigest::try_from(hash.digest(&[values])?.as_slice())?);
        }
        _ => {}
    }
    Ok(())
}

impl Task for Policy {
    fn is_local(&self) -> bool {
        true
    }

    fn run(&self, _: &mut TaskState, writer: &mut dyn Write, _: bool) -> Result<()> {
        ensure!(
            self.sign.is_some() || self.reference.is_none(),
            "--policy-ref requires --sign"
        );
        let context = TpmPolicyContext::offline(24);
        let mut expr = TpmPolicyExpression::parse(&self.expression, &context)?;
        let data =
            hex::decode(self.data.as_deref().unwrap_or_default()).context("invalid --data")?;
        let mut remaining = data.as_slice();
        bind_pcrs(&mut expr, self.hash, &mut remaining)?;
        ensure!(remaining.is_empty(), "unused PCR values in --data");
        let digest = expr.compile(self.hash.into(), &context)?.digest();
        let signature;
        let bytes = if let Some(path) = &self.sign {
            let reference = self.reference.as_deref().unwrap_or_default().as_bytes();
            let reference = Tpm2bNonce::try_from(reference).context("policyRef too long")?;
            let pem = Zeroizing::new(fs::read(path).context("reading signing key")?);
            let key = PKey::private_key_from_pem(&pem).context("invalid PEM private key")?;
            let mut signer = Signer::new(self.hash.into(), &key)?;
            signer.update(digest.as_ref())?;
            signer.update(reference.as_ref())?;
            signature = signer.sign_to_vec()?;
            signature.as_slice()
        } else {
            digest.as_ref()
        };
        if let Some(path) = &self.output {
            fs::File::create_new(path)?.write_all(bytes)?;
        } else {
            writeln!(writer, "{}", hex::encode(bytes))?;
        }
        Ok(())
    }
}
