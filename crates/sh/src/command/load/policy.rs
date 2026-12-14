// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Local verification of embedded policies for Linux trusted keys.

use anyhow::{Context, Result, bail, ensure};
use tpm2_crypto::TpmHash;
use tpm2_protocol::{
    TpmUnmarshal,
    constant::{MAX_DIGEST_SIZE, TPM_PCR_SELECT_MAX},
    data::{TpmAlgId, TpmCc, TpmlDigest, TpmtPublic},
};
use tpm2_tpmkey::TpmKeyPolicyCommand;

const MAX_COMMANDS: usize = 24;
const MAX_PCR_BANKS: u32 = 16;

/// State shared by all paths through a kernel policy.
pub(super) struct KernelPolicy {
    hash: TpmHash,
    locality: u8,
    uses_auth: bool,
}

impl KernelPolicy {
    /// Checks the embedded commands and returns whether they require `blobauth`.
    ///
    /// # Errors
    ///
    /// Rejects unsupported commands, malformed branches, and policies whose
    /// computed digest differs from the sealed object's `authPolicy`.
    pub(super) fn check(public: &TpmtPublic, commands: &[TpmKeyPolicyCommand]) -> Result<bool> {
        ensure!(
            commands.len() <= MAX_COMMANDS,
            "kernel TPMKey policies are limited to {MAX_COMMANDS} commands"
        );
        let hash = match public.name_alg {
            TpmAlgId::Sha1 | TpmAlgId::Sha256 | TpmAlgId::Sha384 | TpmAlgId::Sha512 => {
                TpmHash::try_from(public.name_alg)?
            }
            alg => bail!("unsupported kernel policy name algorithm: {alg:?}"),
        };
        let mut policy = Self {
            hash,
            locality: 0,
            uses_auth: false,
        };
        let mut root = None;
        let mut branches = Vec::new();
        for command in commands {
            let cc = command.cc();
            let body = command.body().as_slice();
            match cc {
                TpmCc::PolicyRestart => {
                    ensure!(body.is_empty(), "malformed PolicyRestart");
                    branches.push(None);
                }
                TpmCc::PolicyOr => policy.merge(&mut root, &mut branches, body)?,
                _ => {
                    ensure!(
                        branches.is_empty()
                            || matches!(cc, TpmCc::PolicyPcr | TpmCc::PolicyCounterTimer),
                        "kernel TPMKey branches do not support {cc:?}"
                    );
                    let current = branches.last_mut().unwrap_or(&mut root);
                    let previous = current.as_deref().unwrap_or_else(|| policy.zero());
                    *current = Some(policy.step(previous, cc, body)?);
                }
            }
        }
        ensure!(branches.is_empty(), "unclosed PolicyRestart branch");
        ensure!(
            root.as_deref() == Some(public.auth_policy.as_ref()),
            "embedded policy does not match the authPolicy of the sealed object"
        );
        Ok(policy.uses_auth)
    }

    fn zero(&self) -> &'static [u8] {
        &[0; MAX_DIGEST_SIZE][..self.hash.size()]
    }

    /// Checks either a single path against a digest list or a complete group
    /// of restart-delimited branches in list order. Nested groups reduce to
    /// one digest in their enclosing branch.
    fn merge(
        &self,
        root: &mut Option<Vec<u8>>,
        branches: &mut Vec<Option<Vec<u8>>>,
        body: &[u8],
    ) -> Result<()> {
        let (list, rest) = TpmlDigest::unmarshal(body).context("malformed PolicyOR")?;
        ensure!(
            rest.is_empty()
                && (2..=8).contains(&list.len())
                && list.iter().all(|d| d.as_ref().len() == self.hash.size()),
            "malformed PolicyOR digest list"
        );
        if branches.is_empty() {
            ensure!(
                list.iter().any(|d| Some(d.as_ref()) == root.as_deref()),
                "current policy digest is not in PolicyOR"
            );
        } else {
            let start = branches
                .len()
                .checked_sub(list.len())
                .context("missing PolicyOR branches")?;
            ensure!(
                branches[start..]
                    .iter()
                    .zip(list.iter())
                    .all(|(branch, d)| branch.as_deref() == Some(d.as_ref())),
                "PolicyOR branch digest mismatch"
            );
            branches.truncate(start);
            ensure!(
                branches.last().unwrap_or(root).is_none(),
                "PolicyOR branches would discard earlier assertions"
            );
        }
        let code = (TpmCc::PolicyOr as u32).to_be_bytes();
        let mut chunks = vec![self.zero(), &code];
        chunks.extend(list.iter().map(AsRef::as_ref));
        *branches.last_mut().unwrap_or(root) = Some(self.hash.digest(&chunks)?);
        Ok(())
    }

    fn step(&mut self, previous: &[u8], cc: TpmCc, body: &[u8]) -> Result<Vec<u8>> {
        let malformed = || anyhow::anyhow!("malformed {cc:?} in the embedded policy");
        let code = (cc as u32).to_be_bytes();
        match cc {
            TpmCc::PolicyPcr => {
                let (selection, digest) = self.pcr(body).ok_or_else(malformed)?;
                Ok(self.hash.digest(&[previous, &code, selection, digest])?)
            }
            TpmCc::PolicyCommandCode => {
                ensure!(body.len() == size_of::<u32>(), malformed());
                Ok(self.hash.digest(&[previous, &code, body])?)
            }
            TpmCc::PolicyLocality => {
                let [locality] = *body else {
                    return Err(malformed());
                };
                self.locality = match (self.locality, locality) {
                    (0, mask) => mask,
                    (a, b) if a < 32 && b < 32 => a & b,
                    (a, b) if a == b => a,
                    _ => bail!("incompatible PolicyLocality values"),
                };
                ensure!(self.locality != 0, "empty PolicyLocality mask");
                Ok(self.hash.digest(&[previous, &code, body])?)
            }
            TpmCc::PolicyCounterTimer => {
                let fields = 2 * size_of::<u16>();
                ensure!(
                    (fields..=fields + MAX_DIGEST_SIZE).contains(&body.len()),
                    malformed()
                );
                let args = self.hash.digest(&[body])?;
                Ok(self.hash.digest(&[previous, &code, &args])?)
            }
            TpmCc::PolicyAuthValue | TpmCc::PolicyPassword => {
                ensure!(body.is_empty(), malformed());
                self.uses_auth = true;
                let code = (TpmCc::PolicyAuthValue as u32).to_be_bytes();
                Ok(self.hash.digest(&[previous, &code])?)
            }
            _ => bail!("kernel TPMKey policies do not support {cc:?}"),
        }
    }

    /// Returns the selection and digest in policy hash order. Older files
    /// store a sized digest before the selection, as on the TPM wire.
    fn pcr<'a>(&self, body: &'a [u8]) -> Option<(&'a [u8], &'a [u8])> {
        let size = self.hash.size();
        let (prefix, rest) = body.split_first_chunk::<2>()?;
        let (selection, digest) = if usize::from(u16::from_be_bytes(*prefix)) == size {
            let (digest, selection) = rest.split_at_checked(size)?;
            (selection, digest)
        } else {
            body.split_at(body.len().checked_sub(size)?)
        };
        let (count, mut banks) = selection.split_first_chunk::<4>()?;
        let count = u32::from_be_bytes(*count);
        if !(1..=MAX_PCR_BANKS).contains(&count) {
            return None;
        }
        for _ in 0..count {
            let ([_, _, len], rest) = banks.split_first_chunk::<3>()?;
            if *len > TPM_PCR_SELECT_MAX {
                return None;
            }
            banks = rest.get(usize::from(*len)..)?;
        }
        banks.is_empty().then_some((selection, digest))
    }
}
