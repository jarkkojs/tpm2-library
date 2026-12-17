// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

//! Abstractions and logic for handling Platform Configuration Registers (PCRs).

use crate::error::device_err;

use anyhow::{Result, anyhow, ensure};
use std::collections::HashMap;

use tpm2_device::TpmDevice;
use tpm2_protocol::{
    data::{Tpm2bDigest, TpmAlgId, TpmlPcrSelection, TpmsPcrSelection},
    frame::{TpmPcrReadCommand, TpmPcrReadResponse},
};

/// Reads all PCRs from the active banks.
///
/// This function handles response fragmentation (reading in chunks) to ensure
/// all PCRs are retrieved.
///
/// # Errors
///
/// Returns an error on device, capacity, or unmarshaling failure.
pub fn read_all_pcrs(
    device: &mut TpmDevice,
) -> Result<HashMap<TpmAlgId, HashMap<u32, Tpm2bDigest>>> {
    let (algs, common_mask) = device.fetch_pcr_bank_list().map_err(device_err)?;
    let mut remaining_selection = TpmlPcrSelection::new();
    let mut results = HashMap::with_capacity(algs.len());
    let count = common_mask.indices().count();
    for hash in algs {
        remaining_selection.try_push(TpmsPcrSelection {
            hash,
            pcr_select: common_mask,
        })?;
        results.insert(hash, HashMap::with_capacity(count));
    }

    while !is_selection_empty(&remaining_selection) {
        let cmd = TpmPcrReadCommand {
            pcr_selection_in: remaining_selection,
            handles: [],
        };

        let resp = device.transmit(&cmd, &[]).map_err(device_err)?;
        let pcr_resp = resp.unmarshal::<TpmPcrReadResponse>()?;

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
            target.pcr_select.subtract(&bank.pcr_select);
        }
        next.try_push(target)?;
    }
    Ok(next)
}
