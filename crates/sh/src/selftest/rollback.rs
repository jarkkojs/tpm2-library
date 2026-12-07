// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Journal of the changes made by the self-test, and their rollback.

use super::PCR;
use crate::{
    error::device_err,
    pcr::read_all_pcrs,
    task::{Auth, build_password_session},
};
use anyhow::{Context, Result, anyhow, bail};
use std::rc::Rc;
use std::{
    cell::{RefCell, RefMut},
    collections::{BTreeMap, BTreeSet, HashMap},
};
use tpm2_device::{TpmDevice, TpmDeviceError};
use tpm2_protocol::{
    basic::{TpmHandle, TpmUint32},
    data::{TpmHt, TpmRcBase, TpmRh, TpmsAuthCommand},
    frame::{
        TpmEvictControlCommand, TpmEvictControlResponse, TpmPcrResetCommand, TpmPcrResetResponse,
    },
};

/// The first persistent handle in the platform range.
const PLATFORM_PERSISTENT: u32 = 0x8180_0000;

fn borrow(device: &Rc<RefCell<TpmDevice>>) -> Result<RefMut<'_, TpmDevice>> {
    device
        .try_borrow_mut()
        .map_err(|_| anyhow!("device is busy"))
}

/// The state that the rollback restores.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Snapshot {
    /// Persistent handles and their names.
    persistent: BTreeMap<u32, Vec<u8>>,
    /// Transient handles.
    transient: BTreeSet<u32>,
    /// The value of the PCR in each bank.
    pcr: BTreeMap<u16, Vec<u8>>,
}

impl Snapshot {
    pub(super) fn take(device: &Rc<RefCell<TpmDevice>>) -> Result<Self> {
        let mut device = borrow(device)?;
        let mut persistent = BTreeMap::new();
        for handle in device
            .fetch_handles(TpmHt::Persistent)
            .map_err(device_err)?
        {
            let (_, name) = device.read_public(handle).map_err(device_err)?;
            persistent.insert(handle.value(), name.as_ref().to_vec());
        }
        let transient = device
            .fetch_handles(TpmHt::Transient)
            .map_err(device_err)?
            .into_iter()
            .map(TpmHandle::value)
            .collect();
        let pcr = read_all_pcrs(&mut device)?
            .into_iter()
            .filter_map(|(alg, bank)| {
                bank.get(&PCR)
                    .map(|digest| (alg.value(), digest.as_ref().to_vec()))
            })
            .collect();
        Ok(Self {
            persistent,
            transient,
            pcr,
        })
    }

    pub(super) fn has_persistent(&self, handle: u32) -> bool {
        self.persistent.contains_key(&handle)
    }

    /// Returns `true` if the PCR is in its reset state in every bank, so that
    /// `TPM2_PCR_Reset` restores it.
    pub(super) fn pcr_is_reset(&self) -> bool {
        !self.pcr.is_empty()
            && self
                .pcr
                .values()
                .all(|digest| digest.iter().all(|&byte| byte == 0))
    }

    /// Describes how `self` differs from the expected snapshot.
    fn diff(&self, expected: &Self, pcr: bool, errors: &mut Vec<String>) {
        for (handle, name) in &self.persistent {
            match expected.persistent.get(handle) {
                None => errors.push(format!("persistent {handle:08x} left behind")),
                Some(other) if other != name => {
                    errors.push(format!("persistent {handle:08x} was replaced"));
                }
                Some(_) => {}
            }
        }
        for handle in expected.persistent.keys() {
            if !self.persistent.contains_key(handle) {
                errors.push(format!("persistent {handle:08x} is missing"));
            }
        }
        for handle in self.transient.difference(&expected.transient) {
            errors.push(format!("transient {handle:08x} left behind"));
        }
        if pcr && self.pcr != expected.pcr {
            errors.push(format!("PCR {PCR} was not restored"));
        }
    }
}

/// The changes made by the self-test that are not yet rolled back.
///
/// Transient objects are not journaled: every transient handle missing from
/// the snapshot is flushed.
#[derive(Default)]
pub(super) struct Journal {
    persistent: Vec<(u32, Vec<u8>)>,
    keys: Vec<i32>,
    pcr: bool,
}

impl Journal {
    /// Journals the persistent handles missing from the snapshot.
    pub(super) fn adopt_persistent(
        &mut self,
        device: &Rc<RefCell<TpmDevice>>,
        baseline: &Snapshot,
    ) -> Result<()> {
        let now = Snapshot::take(device)?;
        for (handle, name) in now.persistent {
            let known = self.persistent.iter().any(|(other, _)| *other == handle);
            if !baseline.has_persistent(handle) && !known {
                self.persistent.push((handle, name));
            }
        }
        Ok(())
    }

    /// Journals a kernel key.
    pub(super) fn key(&mut self, serial: i32) {
        self.keys.push(serial);
    }

    /// Journals an extended PCR. Call this before extending it.
    pub(super) fn pcr(&mut self) {
        self.pcr = true;
    }

    /// Rolls back kernel keys, transient objects and the PCR, and checks the
    /// device against `expected`.
    ///
    /// Failed rollback actions stay journaled.
    ///
    /// # Errors
    ///
    /// Returns an error listing the failed actions and the differences.
    pub(super) fn rollback_case(
        &mut self,
        device: &Rc<RefCell<TpmDevice>>,
        auth: &HashMap<TpmHandle, Auth>,
        expected: &Snapshot,
    ) -> Result<()> {
        let mut errors = Vec::new();
        let pcr = self.pcr;
        self.undo_case(device, auth, expected, &mut errors);
        Self::verify(device, expected, pcr, &mut errors);
        Self::finish(&errors)
    }

    /// Rolls back every journaled change, and checks the device against
    /// `baseline`.
    ///
    /// # Errors
    ///
    /// Returns an error listing the failed actions and the differences.
    pub(super) fn rollback(
        &mut self,
        device: &Rc<RefCell<TpmDevice>>,
        auth: &HashMap<TpmHandle, Auth>,
        baseline: &Snapshot,
    ) -> Result<()> {
        let mut errors = Vec::new();
        let pcr = self.pcr;
        self.undo_case(device, auth, baseline, &mut errors);
        match borrow(device) {
            Ok(mut device) => self.persistent.retain(|(handle, name)| {
                match evict(&mut device, auth, *handle, name) {
                    Ok(()) => false,
                    Err(error) => {
                        errors.push(format!("persistent {handle:08x}: {error:#}"));
                        true
                    }
                }
            }),
            Err(error) => errors.push(format!("{error:#}")),
        }
        Self::verify(device, baseline, pcr, &mut errors);
        Self::finish(&errors)
    }

    fn undo_case(
        &mut self,
        device: &Rc<RefCell<TpmDevice>>,
        auth: &HashMap<TpmHandle, Auth>,
        expected: &Snapshot,
        errors: &mut Vec<String>,
    ) {
        self.keys.retain(|&serial| match invalidate_key(serial) {
            Ok(()) => false,
            Err(error) => {
                errors.push(format!("{error:#}"));
                true
            }
        });

        let mut device = match borrow(device) {
            Ok(device) => device,
            Err(error) => {
                errors.push(format!("{error:#}"));
                return;
            }
        };

        match device.fetch_handles(TpmHt::Transient) {
            Ok(handles) => {
                for handle in handles {
                    if expected.transient.contains(&handle.value()) {
                        continue;
                    }
                    if let Err(error) = device.flush_context(handle) {
                        errors.push(format!(
                            "transient {:08x}: {:#}",
                            handle.value(),
                            device_err(error)
                        ));
                    }
                }
            }
            Err(error) => errors.push(format!("{:#}", device_err(error))),
        }

        if self.pcr {
            match reset_pcr(&mut device, auth) {
                Ok(()) => self.pcr = false,
                Err(error) => errors.push(format!("PCR {PCR}: {error:#}")),
            }
        }
    }

    fn verify(
        device: &Rc<RefCell<TpmDevice>>,
        expected: &Snapshot,
        pcr: bool,
        errors: &mut Vec<String>,
    ) {
        match Snapshot::take(device) {
            Ok(now) => now.diff(expected, pcr, errors),
            Err(error) => errors.push(format!("{error:#}")),
        }
    }

    fn finish(errors: &[String]) -> Result<()> {
        if errors.is_empty() {
            Ok(())
        } else {
            Err(anyhow!(errors.join("; ")))
        }
    }
}

fn password_session(auth: &HashMap<TpmHandle, Auth>, handle: TpmHandle) -> Result<TpmsAuthCommand> {
    match auth.get(&handle) {
        Some(Auth::Password(password)) => build_password_session(password),
        Some(Auth::Session(_)) => bail!("{:08x}: session authorization", handle.value()),
        None => build_password_session(&[]),
    }
}

/// Evicts a persistent object, if it is still the journaled one.
fn evict(
    device: &mut TpmDevice,
    auth: &HashMap<TpmHandle, Auth>,
    handle: u32,
    name: &[u8],
) -> Result<()> {
    let persistent = TpmUint32::new(handle);
    match device.read_public(persistent) {
        Ok((_, current)) if current.as_ref() == name => {}
        Ok(_) => bail!("replaced by another object, left in place"),
        Err(TpmDeviceError::TpmRc(rc)) if rc.base() == TpmRcBase::Handle => return Ok(()),
        Err(error) => return Err(device_err(error)),
    }
    let hierarchy = if handle >= PLATFORM_PERSISTENT {
        TpmRh::Platform
    } else {
        TpmRh::Owner
    };
    let hierarchy = TpmUint32::new(hierarchy as u32);
    let cmd = TpmEvictControlCommand {
        persistent_handle: persistent,
        handles: [hierarchy, persistent],
    };
    device
        .transmit(&cmd, &[password_session(auth, hierarchy)?])
        .map_err(device_err)?
        .unmarshal::<TpmEvictControlResponse>()?;
    Ok(())
}

fn reset_pcr(device: &mut TpmDevice, auth: &HashMap<TpmHandle, Auth>) -> Result<()> {
    let pcr = TpmUint32::new(PCR);
    let cmd = TpmPcrResetCommand { handles: [pcr] };
    device
        .transmit(&cmd, &[password_session(auth, pcr)?])
        .map_err(device_err)?
        .unmarshal::<TpmPcrResetResponse>()?;
    Ok(())
}

/// Invalidates a kernel key, and checks that it can no longer be found.
fn invalidate_key(serial: i32) -> Result<()> {
    // SAFETY: KEYCTL_INVALIDATE and KEYCTL_DESCRIBE with a NULL buffer of zero
    // length take only integer arguments.
    let ret = unsafe {
        libc::syscall(
            libc::SYS_keyctl,
            libc::c_long::from(libc::KEYCTL_INVALIDATE),
            libc::c_long::from(serial),
        )
    };
    if ret < 0 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::ENOKEY) {
            return Err(error).with_context(|| format!("invalidate key {serial}"));
        }
    }
    let ret = unsafe {
        libc::syscall(
            libc::SYS_keyctl,
            libc::c_long::from(libc::KEYCTL_DESCRIBE),
            libc::c_long::from(serial),
            std::ptr::null_mut::<libc::c_char>(),
            0_usize,
        )
    };
    if ret >= 0 {
        bail!("key {serial} is still present");
    }
    Ok(())
}
