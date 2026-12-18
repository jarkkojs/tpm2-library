// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

//! Abstractions and logic for handling Platform Configuration Registers (PCRs).

use crate::error::device_err;

use anyhow::{Result, anyhow, ensure};
use std::{collections::HashMap, str::FromStr};
use tpm2_crypto::TpmHash;
use tpm2_policy_language::TpmPolicyContext;

use tpm2_device::TpmDevice;
use tpm2_protocol::{
    data::{Tpm2bDigest, TpmAlgId, TpmlPcrSelection, TpmsPcrSelection},
    frame::{TpmPcrReadCommand, TpmPcrReadResponse},
};

type Banks = HashMap<TpmAlgId, HashMap<u32, Tpm2bDigest>>;

#[derive(Debug)]
pub(crate) struct PcrSelection(pub TpmlPcrSelection);

impl FromStr for PcrSelection {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        let selection = TpmPolicyContext::offline(24).parse_pcr_selection(value)?;
        for (i, (bank, input)) in selection.iter().zip(value.split('+')).enumerate() {
            ensure!(
                matches!(
                    bank.hash,
                    TpmAlgId::Sha256 | TpmAlgId::Sha384 | TpmAlgId::Sha512
                ),
                "expected a SHA-256, SHA-384 or SHA-512 PCR bank"
            );
            ensure!(
                !selection.iter().take(i).any(|s| s.hash == bank.hash),
                "duplicate PCR bank"
            );
            ensure!(
                bank.pcr_select.indices().count() == input.split(',').count(),
                "duplicate PCR index"
            );
        }
        Ok(Self(selection))
    }
}

/// Reads all PCRs from the active banks.
///
/// # Errors
/// Returns an error if a TPM command fails or a PCR response is incomplete.
pub fn read_all_pcrs(device: &mut TpmDevice) -> Result<Banks> {
    let (algs, common_mask) = device.fetch_pcr_bank_list().map_err(device_err)?;
    let mut remaining_selection = TpmlPcrSelection::new();
    for hash in algs {
        remaining_selection.try_push(TpmsPcrSelection {
            hash,
            pcr_select: common_mask,
        })?;
    }
    PcrSelection(remaining_selection).read(device)
}

impl PcrSelection {
    pub fn value_size(&self) -> Result<usize> {
        self.0.iter().try_fold(0, |total, bank| {
            Ok(total + bank.pcr_select.indices().count() * TpmHash::try_from(bank.hash)?.size())
        })
    }

    pub fn values(&self, device: &mut TpmDevice) -> Result<Vec<u8>> {
        let banks = self.read(device)?;
        let mut bytes = Vec::with_capacity(self.value_size()?);
        for bank in self.0.iter() {
            let size = TpmHash::try_from(bank.hash)?.size();
            for index in bank.pcr_select.indices() {
                let value = banks[&bank.hash]
                    .get(&index)
                    .ok_or_else(|| anyhow!("PCR {index} missing"))?;
                ensure!(value.as_ref().len() == size, "invalid PCR {index} length");
                bytes.extend_from_slice(value);
            }
        }
        Ok(bytes)
    }

    fn read(&self, device: &mut TpmDevice) -> Result<Banks> {
        let mut remaining_selection = self.0;
        let mut counter = None;
        let mut results = Banks::with_capacity(self.0.len());
        for bank in self.0.iter() {
            results.insert(
                bank.hash,
                HashMap::with_capacity(bank.pcr_select.indices().count()),
            );
        }
        while !is_selection_empty(&remaining_selection) {
            let cmd = TpmPcrReadCommand {
                pcr_selection_in: remaining_selection,
                handles: [],
            };

            let resp = device.transmit(&cmd, &[]).map_err(device_err)?;
            let pcr_resp = resp.unmarshal::<TpmPcrReadResponse>()?;
            ensure!(
                *counter.get_or_insert(pcr_resp.pcr_update_counter) == pcr_resp.pcr_update_counter,
                "PCRs changed during read"
            );

            let mut value_iter = pcr_resp.pcr_values.iter();
            for selection_out in pcr_resp.pcr_selection_out.iter() {
                let bank_store = results
                    .get_mut(&selection_out.hash)
                    .ok_or_else(|| anyhow!("invalid algorithm: {:?}", selection_out.hash))?;

                for index in selection_out.pcr_select.indices() {
                    let digest = value_iter
                        .next()
                        .ok_or_else(|| anyhow!("PCR digest missing"))?;
                    ensure!(
                        bank_store.insert(index, *digest).is_none(),
                        "duplicate PCR digest"
                    );
                }
            }
            ensure!(value_iter.next().is_none(), "unexpected PCR digest");

            let next = remaining_after_read(&remaining_selection, &pcr_resp.pcr_selection_out)?;
            ensure!(next != remaining_selection, "PCR read made no progress");
            remaining_selection = next;
        }

        Ok(results)
    }
}

fn is_selection_empty(selection: &TpmlPcrSelection) -> bool {
    selection
        .iter()
        .all(|s| s.pcr_select.iter().all(|&b| b == 0))
}

fn remaining_after_read(
    remaining: &TpmlPcrSelection,
    read: &TpmlPcrSelection,
) -> Result<TpmlPcrSelection> {
    let mut next = TpmlPcrSelection::new();
    for mut target in remaining.iter().copied() {
        for bank in read.iter().filter(|bank| bank.hash == target.hash) {
            let mut unexpected = bank.pcr_select;
            unexpected.subtract(&target.pcr_select);
            ensure!(unexpected.iter().all(|&b| b == 0), "unexpected PCR index");
            target.pcr_select.subtract(&bank.pcr_select);
        }
        next.try_push(target)?;
    }
    Ok(next)
}
