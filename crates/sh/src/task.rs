// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

mod authorize;
use std::{
    cell::RefCell,
    collections::{HashMap, HashSet},
    rc::Rc,
};

use crate::{command::common::fetch_device_names, error::device_err, handle::handle_type};

use anyhow::{Result, anyhow};
use tpm2_crypto::tpm_make_name;
use tpm2_device::{
    TpmDevice, TpmDeviceError, TpmHmacAuth, TpmHmacSession, TpmPassword, TpmPolicySession,
    TpmSession,
};
use tpm2_protocol::{
    TpmUnmarshal, TpmWriter,
    basic::{TpmHandle, TpmInt32, TpmUint32},
    constant::TPM_MAX_COMMAND_SIZE,
    data::{
        Tpm2bAuth, Tpm2bData, Tpm2bDigest, Tpm2bEncryptedSecret, Tpm2bName, Tpm2bNonce,
        Tpm2bNvPublic, Tpm2bPrivate, Tpm2bPublic, TpmAlgId, TpmCc, TpmHt, TpmRcBase, TpmRh, TpmSt,
        TpmsContext, TpmtPublic, TpmtSymDefObject,
    },
    frame::{
        TpmAuthCommands, TpmCommand as TpmCommandFrame, TpmCommandValue as TpmCommand,
        TpmEvictControlCommand, TpmEvictControlResponse, TpmFrame, TpmImportCommand,
        TpmImportResponse, TpmNvReadPublicCommand, TpmNvReadPublicResponse, TpmPolicySecretCommand,
        TpmPolicySecretResponse, TpmResponse,
    },
};
use tpm2_tpmkey::{TpmKeyAuthPolicy, TpmKeyPolicyCommand};
use tpm2_vtpm::{VtpmCache, VtpmPolicyCommand, VtpmPolicySecretCommand, vtpm_policy_command_from};

/// Interface for reporting progress of long-running TPM operations.
pub trait TaskStateProgress {
    fn start(&self);
    fn stop(&self);
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Auth {
    Password(Vec<u8>),
    Hmac(Tpm2bAuth),
    Policy(TpmHandle),
}

impl Default for Auth {
    fn default() -> Self {
        Self::Password(Vec::new())
    }
}

pub struct TaskState<'a> {
    pub device: Option<Rc<RefCell<TpmDevice>>>,
    /// The vTPM cache. When `None`, transient handles are physical handles.
    pub cache: Option<VtpmCache<'a>>,
    pub progress: Option<Box<dyn TaskStateProgress>>,
    hmac: Option<TpmHmacSession>,
    names: HashMap<TpmHandle, Tpm2bName>,
    /// Temporary policy sessions indexed by their virtual handle.
    pub sessions: HashMap<TpmHandle, TpmPolicySession>,
    /// Loaded virtual handles. Handles contained are a subset of
    /// `phys_handles`.
    pub virt_handles: HashMap<u32, TpmHandle>,
    /// Tracked physical handles. Handles contained are a superset of
    /// `virt_handles`.
    pub phys_handles: HashSet<TpmHandle>,
    /// Authentication values indexed by handle.
    pub auth_map: HashMap<TpmHandle, Auth>,
}

impl<'a> TaskState<'a> {
    /// Creates a new `TaskState` and performs initial cache sanitization.
    ///
    /// If a TPM device is available, this scans persistent entries in the vTPM
    /// cache and drops those that no longer exist in the TPM or whose public
    /// area has changed.
    ///
    /// # Errors
    ///
    /// Returns an error if reading public areas from the TPM fails, computing a
    /// name for a cached key fails, or a cache operation fails.
    pub fn new(
        device: Option<Rc<RefCell<TpmDevice>>>,
        cache: Option<VtpmCache<'a>>,
        progress: Option<Box<dyn TaskStateProgress>>,
        auth_map: HashMap<TpmHandle, Auth>,
    ) -> Result<Self> {
        let mut state = Self {
            device,
            cache,
            progress,
            sessions: HashMap::new(),
            hmac: None,
            names: HashMap::new(),
            virt_handles: HashMap::new(),
            phys_handles: HashSet::new(),
            auth_map,
        };

        if state.cache.is_some()
            && let Some(device_rc) = state.device.clone()
        {
            let mut dev = device_rc.borrow_mut();
            state.validate_persistent_handles(&mut dev)?;
        }

        Ok(state)
    }

    /// Removes a session from the task's state and flushes it from the TPM.
    ///
    /// # Errors
    ///
    /// Returns an error if the session does not exist or the flush fails.
    pub fn remove_session(&mut self, device: &mut TpmDevice, vhandle: TpmHandle) -> Result<()> {
        let session = self
            .sessions
            .remove(&vhandle)
            .ok_or_else(|| anyhow!("handle not found: {vhandle:08x}"))?;
        session.flush(device).map_err(device_err)?;
        Ok(())
    }

    /// Tracks a transient handle for automatic cleanup.
    ///
    /// If the handle is already tracked, the new instance (which is presumed
    /// to be active on the TPM) is flushed immediately to prevent a resource leak.
    ///
    /// # Errors
    ///
    /// Returns an error if the handle is already being tracked.
    pub fn track(&mut self, device: &mut TpmDevice, phys_handle: TpmHandle) -> Result<()> {
        if self.phys_handles.contains(&phys_handle) {
            let _ = device.flush_context(phys_handle);
            return Err(anyhow!("handle already tracked: {phys_handle}"));
        }
        self.phys_handles.insert(phys_handle);
        Ok(())
    }

    /// Publishes a tracked transient object and returns the handle that refers
    /// to it.
    ///
    /// With a vTPM cache, the object context is saved to the cache and the
    /// virtual handle is returned. Without a cache, the object is untracked so
    /// that it stays loaded and its physical handle is returned.
    ///
    /// # Errors
    ///
    /// Returns an error if saving the context or a cache operation fails.
    pub fn save_transient(
        &mut self,
        device: &mut TpmDevice,
        handle: TpmHandle,
        public: &TpmtPublic,
        parent_public: &TpmtPublic,
        policy: Option<&[Box<dyn VtpmPolicyCommand>]>,
    ) -> Result<TpmHandle> {
        let Some(cache) = self.cache.as_mut() else {
            self.untrack(handle);
            return Ok(handle);
        };
        let context = device.save_context(handle).map_err(device_err)?;
        Ok(cache.save_transient(context, public, parent_public, policy)?)
    }

    /// Returns the authorization for a handle, or the default empty password.
    #[must_use]
    pub fn auth_for(&self, handle: TpmHandle) -> Auth {
        self.auth_map.get(&handle).cloned().unwrap_or_default()
    }

    /// Removes a handle from the live handle tracking list.
    pub fn untrack(&mut self, handle: TpmHandle) {
        self.phys_handles.remove(&handle);
        self.names.remove(&handle);
        self.virt_handles.retain(|_, v| *v != handle);
    }

    /// Refreshes the cache by checking validity of the keys.
    ///
    /// # Errors
    ///
    /// Returns an error if a TPM context load or flush fails, or if removing a
    /// stale entry from the cache fails.
    pub fn refresh_cache(&mut self, device: &mut TpmDevice) -> Result<()> {
        let Some(cache) = self.cache.as_mut() else {
            return Ok(());
        };
        let vhandles: Vec<u32> = cache.key_iter().map(|(h, _)| h.value()).collect();
        let mut first_error: Option<anyhow::Error> = None;
        let mut handles_to_remove = Vec::new();

        for &vhandle in &vhandles {
            if handle_type(vhandle) == Some(TpmHt::Persistent) {
                continue;
            }

            if let Some(key) = cache.find_by_handle(TpmUint32::new(vhandle)) {
                match Self::refresh_key(device, vhandle, key.context().clone()) {
                    Ok(true) => {
                        cache.mark_dirty(TpmUint32::new(vhandle));
                    }
                    Ok(false) => handles_to_remove.push(vhandle),
                    Err(e) => {
                        log::warn!("{vhandle:08x}: {e}");
                        first_error.get_or_insert_with(|| device_err(e));
                        handles_to_remove.push(vhandle);
                    }
                }
            }
        }

        for vhandle in handles_to_remove {
            if let Err(e) = cache.remove(TpmUint32::new(vhandle)) {
                log::error!("{vhandle:08x}: {e}");
                first_error.get_or_insert_with(|| e.into());
            }
        }

        first_error.map_or(Ok(()), Err)
    }

    /// Resolves authorization for a given object.
    ///
    /// # Errors
    ///
    /// Returns an error if reading the policy fails, a TPM command fails, or a
    /// policy session cannot be created or run.
    pub fn resolve_auth(
        &mut self,
        device: &mut TpmDevice,
        handle: TpmHandle,
    ) -> Result<(TpmHandle, TpmAlgId, Auth)> {
        let (phys_handle, policy, name_alg) = self.fetch_policy(device, handle)?;

        if let Some(auth) = self.auth_map.get(&handle).cloned() {
            return Ok((phys_handle, name_alg, auth));
        }

        if !policy.is_empty() {
            let session = TpmPolicySession::builder()
                .with_auth_hash(name_alg)
                .open(device)
                .map_err(device_err)?;
            if let Err(e) = self.run_policy(device, &session, &policy) {
                if let Err(err) = session.flush(device) {
                    log::error!("{:08x}: {err}", session.handle());
                }
                return Err(e);
            }
            let vhandle = session.handle();
            self.sessions.insert(vhandle, session);
            return Ok((phys_handle, name_alg, Auth::Policy(vhandle)));
        }

        Ok((phys_handle, name_alg, Auth::default()))
    }

    /// Converts policy commands to [`TpmKeyPolicyCommand`] entries for a key file.
    ///
    /// # Errors
    ///
    /// Returns an error if the TPM transmission fails or a response is invalid.
    pub fn save_key_policy(
        &self,
        device: &mut TpmDevice,
        commands: Vec<(TpmCommand, TpmAuthCommands)>,
    ) -> Result<(Vec<TpmKeyPolicyCommand>, Vec<TpmKeyAuthPolicy>)> {
        let mut paths = Vec::new();
        let mut policy = Vec::new();
        let mut prefix = None;
        for cmd in self.save_vtpm_policy(device, commands)? {
            let step = TpmKeyPolicyCommand::new(cmd.cc(), cmd.body());
            if step.cc() == TpmCc::PolicyOr {
                paths.push(TpmKeyAuthPolicy::new(None, std::mem::take(&mut policy)));
                prefix = Some(step);
            } else {
                policy.push(step);
            }
        }
        if let Some(prefix) = prefix {
            policy.insert(0, prefix);
        }
        Ok((policy, paths))
    }

    /// Runs the `TPM2_Import` command to load a duplicate blob into the TPM.
    ///
    /// # Errors
    ///
    /// Returns an error if the TPM transaction fails or the response is invalid.
    #[allow(clippy::too_many_arguments)]
    pub fn import_key(
        &mut self,
        device: &mut TpmDevice,
        parent_handle: TpmHandle,
        public: &Tpm2bPublic,
        duplicate: &Tpm2bPrivate,
        in_sym_seed: &Tpm2bEncryptedSecret,
        encryption_key: &Tpm2bData,
        symmetric_alg: &TpmtSymDefObject,
        auth: &Auth,
    ) -> Result<Tpm2bPrivate> {
        let import_cmd = TpmImportCommand {
            encryption_key: *encryption_key,
            object_public: public.clone(),
            duplicate: *duplicate,
            in_sym_seed: *in_sym_seed,
            symmetric_alg: *symmetric_alg,
            handles: [parent_handle.value().into()],
        };

        let resp = self.execute(device, &import_cmd, Some(auth))?;
        let import_resp = resp.unmarshal::<TpmImportResponse>()?;

        Ok(import_resp.out_private)
    }

    /// Loads a TPM context from a handle.
    ///
    /// # Errors
    ///
    /// Returns an error if the target handle cannot be found, the context load
    /// fails, or the loaded handle is already tracked.
    pub fn load_key_by_handle(
        &mut self,
        device: &mut TpmDevice,
        target: TpmHandle,
    ) -> Result<TpmHandle> {
        let target_vhandle = target.value();

        if let Some(&phandle) = self.virt_handles.get(&target_vhandle) {
            return Ok(phandle);
        }

        if handle_type(target_vhandle) == Some(TpmHt::Persistent) {
            return Ok(TpmUint32::new(target_vhandle));
        }

        let Some(cache) = &self.cache else {
            return Ok(target);
        };

        let key = cache
            .find_by_handle(TpmUint32::new(target_vhandle))
            .ok_or_else(|| anyhow!("handle not found: {target_vhandle:08x}"))?;
        let loaded_phandle = device
            .load_context(key.context().clone())
            .map_err(device_err)?;
        self.track(device, loaded_phandle)?;
        self.virt_handles.insert(target_vhandle, loaded_phandle);
        Ok(loaded_phandle)
    }

    /// Loads a TPM context from a `Tpm2bName`, recursively loading its ancestors first
    ///
    /// Without a vTPM cache, the name is looked up from the persistent and
    /// transient handles of the TPM.
    ///
    /// # Errors
    ///
    /// Returns an error if the name cannot be found or the context load fails.
    pub fn load_key_by_name(
        &mut self,
        device: &mut TpmDevice,
        name: &Tpm2bName,
    ) -> Result<TpmHandle> {
        if let Some(cache) = &self.cache {
            if let Some(key) = cache.find_by_name(name) {
                let vhandle = key.handle().value();
                return self.load_key_by_handle(device, TpmUint32::new(vhandle));
            }
        } else {
            for class in [TpmHt::Persistent, TpmHt::Transient] {
                let names = fetch_device_names(device, class)?;
                if let Some((&handle, _)) = names.iter().find(|(_, n)| *n == name) {
                    return Ok(handle);
                }
            }
        }

        Err(anyhow!(
            "handle name not found: {}",
            hex::encode(name.as_ref())
        ))
    }

    /// Executes a TPM command with an optional authorization.
    ///
    /// # Errors
    ///
    /// Returns an error if a referenced session handle is missing, building an
    /// auth session fails, or the TPM transmission fails.
    pub fn execute<'device, C: TpmFrame + AsRef<[TpmHandle]>>(
        &mut self,
        device: &'device mut TpmDevice,
        command: &C,
        auth: Option<&Auth>,
    ) -> Result<&'device TpmResponse> {
        if let Some(p) = &self.progress {
            p.start();
        }

        let result = match auth {
            Some(Auth::Policy(vhandle)) => self
                .sessions
                .get_mut(vhandle)
                .ok_or_else(|| anyhow!("handle not found: {vhandle:08x}"))
                .and_then(|session| {
                    device
                        .transmit_authorized(command, session)
                        .map_err(device_err)
                }),
            Some(Auth::Hmac(value)) => self.execute_hmac(device, command, value),
            Some(Auth::Password(password)) => device
                .transmit_authorized(command, &mut TpmPassword(password))
                .map_err(device_err),
            None => device.transmit(command, &[]).map_err(device_err),
        };

        if let Some(p) = &self.progress {
            p.stop();
        }

        result
    }

    fn execute_hmac<'device>(
        &mut self,
        device: &'device mut TpmDevice,
        command: &(impl TpmFrame + AsRef<[TpmHandle]>),
        auth_value: &Tpm2bAuth,
    ) -> Result<&'device TpmResponse> {
        let mut names = Vec::new();
        for &handle in command.as_ref() {
            if let Some(name) = self.names.get(&handle) {
                names.push(*name);
            } else if matches!(
                handle_type(handle.value()),
                Some(TpmHt::Transient | TpmHt::Persistent)
            ) {
                let (public, name) = device.read_public(handle).map_err(device_err)?;
                self.remember_object_name(handle, &public, name)?;
                names.push(name);
            }
        }
        let session = match &mut self.hmac {
            Some(session) => session,
            None => self
                .hmac
                .insert(TpmHmacSession::builder().open(device).map_err(device_err)?),
        };
        let input = TpmHmacAuth {
            auth_value,
            names: &names,
        };
        device
            .transmit_authorized_with(command, session, &input)
            .map_err(device_err)
    }

    pub(crate) fn remember_object_name(
        &mut self,
        handle: TpmHandle,
        public: &TpmtPublic,
        name: Tpm2bName,
    ) -> Result<()> {
        if tpm_make_name(public)? != name {
            return Err(anyhow!("object Name mismatch: {handle:08x}"));
        }
        self.names.insert(handle, name);
        Ok(())
    }

    pub(crate) fn read_nv_public(
        &mut self,
        device: &mut TpmDevice,
        handle: TpmHandle,
    ) -> Result<Tpm2bNvPublic> {
        let cmd = TpmNvReadPublicCommand { handles: [handle] };
        let public = self
            .execute(device, &cmd, None)?
            .unmarshal::<TpmNvReadPublicResponse>()?;
        if public.nv_public.nv_index != handle {
            return Err(anyhow!("NV index mismatch: {handle:08x}"));
        }
        self.names.insert(handle, public.nv_name);
        Ok(public.nv_public)
    }

    /// Evicts a persistent object or makes a transient object persistent.
    ///
    /// # Errors
    ///
    /// Returns an error if the transmission fails or the TPM returns an
    /// unexpected response.
    pub fn evict_control(
        &mut self,
        device: &mut TpmDevice,
        object_to_evict: TpmHandle,
        persistent_handle: TpmHandle,
    ) -> Result<()> {
        let auth_handle: TpmHandle = if (persistent_handle.value() & 0x00FF_FFFF) <= 0x007F_FFFF {
            (TpmRh::Owner as u32).into()
        } else {
            (TpmRh::Platform as u32).into()
        };

        let auth = self.auth_for(auth_handle);

        let cmd = TpmEvictControlCommand {
            persistent_handle,
            handles: [auth_handle, object_to_evict],
        };

        let resp = self.execute(device, &cmd, Some(&auth))?;
        resp.unmarshal::<TpmEvictControlResponse>()?;
        self.names.remove(&persistent_handle);
        Ok(())
    }

    /// Converts an ephemeral list of TPM policy commands into a storable vTPM policy.
    ///
    /// # Errors
    ///
    /// Returns an error if reading a public area, computing a name, or creating
    /// a vTPM policy command fails.
    pub(crate) fn save_vtpm_policy(
        &self,
        device: &mut TpmDevice,
        commands: Vec<(TpmCommand, TpmAuthCommands)>,
    ) -> Result<Vec<Box<dyn VtpmPolicyCommand>>> {
        if commands.is_empty() {
            return Ok(Vec::new());
        }

        let mut vtpm_policy = Vec::with_capacity(commands.len());
        for (cmd, auths) in commands {
            let object_name = if let TpmCommand::PolicySecret(inner) = &cmd {
                if let Some(key) = self
                    .cache
                    .as_ref()
                    .and_then(|cache| cache.find_by_handle(inner.handles[0]))
                {
                    tpm_make_name(key.public())?
                } else {
                    let (_, name) = device.read_public(inner.handles[0]).map_err(device_err)?;
                    name
                }
            } else {
                Tpm2bName::default()
            };

            let frame = marshal_command_frame(&cmd, &auths)?;
            let command_frame = TpmCommandFrame::cast(&frame)?;
            vtpm_policy.push(vtpm_policy_command_from(command_frame, &object_name)?);
        }

        Ok(vtpm_policy)
    }

    /// Best-effort validation of persistent handles in the vTPM cache.
    ///
    /// For each cached entry whose vhandle is in the persistent handle range,
    /// this:
    ///    * checks whether the TPM still has an object at that handle
    ///    * compares the cached public area against the TPM's view by name
    ///      (`Tpm2bName`)
    ///    * removes the cache entry when the handle is gone or the name changes.
    ///
    /// # Errors
    ///
    /// Returns an error if computing the cached name fails or removing an entry
    /// from the cache fails.
    fn validate_persistent_handles(&mut self, device: &mut TpmDevice) -> Result<()> {
        let Some(cache) = self.cache.as_mut() else {
            return Ok(());
        };
        let mut persistent_vhandles = Vec::new();
        for (vhandle, _) in cache.key_iter() {
            if handle_type(vhandle.value()) == Some(TpmHt::Persistent) {
                persistent_vhandles.push(vhandle);
            }
        }

        for vhandle in persistent_vhandles {
            let Some(key) = cache.find_by_handle(vhandle) else {
                continue;
            };

            match device.read_public(vhandle) {
                Ok((_public, name_on_tpm)) => {
                    let cached_name = tpm_make_name(key.public())?;

                    if cached_name != name_on_tpm {
                        log::debug!("dropping stale persistent entry {vhandle:08x}: name mismatch");
                        cache.remove(vhandle)?;
                    }
                }
                Err(e) => {
                    log::debug!(
                        "dropping stale persistent entry {vhandle:08x}: read_public failed: {e}"
                    );
                    cache.remove(vhandle)?;
                }
            }
        }

        Ok(())
    }

    fn refresh_key(
        device: &mut TpmDevice,
        vhandle: u32,
        context: TpmsContext,
    ) -> Result<bool, TpmDeviceError> {
        match device.load_context(context) {
            Ok(handle) => match device.flush_context(handle) {
                Ok(()) => Ok(true),
                Err(e) => Err(e),
            },
            Err(TpmDeviceError::TpmRc(rc)) => match rc.base() {
                TpmRcBase::ReferenceH0
                | TpmRcBase::Integrity
                | TpmRcBase::Hierarchy
                | TpmRcBase::Value
                | TpmRcBase::Handle => {
                    log::debug!("{vhandle:08x}: {rc}");
                    Ok(false)
                }
                _ => Err(TpmDeviceError::TpmRc(rc)),
            },
            Err(e) => Err(e),
        }
    }

    /// Fetches policy details (policy blob, name algorithm, and empty auth
    /// status) for a handle.
    ///
    /// This loads the context associated with the handle first.
    ///
    /// If the handle is a vTPM handle, details are fetched from the cache.
    /// Otherwise, details are read from the device.
    ///
    /// # Errors
    ///
    /// Returns an error if loading the context fails, the handle cannot be
    /// found, or reading the public area fails.
    #[allow(clippy::type_complexity)]
    fn fetch_policy(
        &mut self,
        device: &mut TpmDevice,
        handle: TpmHandle,
    ) -> Result<(TpmHandle, Vec<Box<dyn VtpmPolicyCommand>>, TpmAlgId)> {
        let phys_handle = self.load_key_by_handle(device, handle)?;
        let hmac = matches!(self.auth_map.get(&handle), Some(Auth::Hmac(_)));
        if let Some(cache) = &self.cache
            && handle_type(handle.value()) == Some(TpmHt::Transient)
        {
            let vhandle = handle.value();
            let key = cache
                .find_by_handle(TpmUint32::new(vhandle))
                .ok_or_else(|| anyhow!("handle not found: {vhandle:08x}"))?;
            if hmac {
                self.names.insert(phys_handle, tpm_make_name(key.public())?);
            }
            Ok((phys_handle, key.policy().to_vec(), key.public().name_alg))
        } else {
            let (public, name) = device.read_public(phys_handle).map_err(device_err)?;
            if hmac {
                self.remember_object_name(phys_handle, &public, name)?;
            }
            Ok((phys_handle, Vec::new(), public.name_alg))
        }
    }

    fn run_policy(
        &mut self,
        device: &mut TpmDevice,
        session: &TpmPolicySession,
        policy: &[Box<dyn VtpmPolicyCommand>],
    ) -> Result<()> {
        let policy = authorize::run_paths(device, session, policy)?;
        for cmd in policy {
            if cmd.cc() == TpmCc::PolicySecret {
                self.run_policy_secret(device, session.handle(), cmd.as_ref())?;
            } else {
                session
                    .run(device, [(cmd.to_command()?, TpmAuthCommands::new())])
                    .map_err(device_err)?;
            }
        }
        Ok(())
    }

    fn run_policy_secret(
        &mut self,
        device: &mut TpmDevice,
        session: TpmHandle,
        vtpm_cmd: &dyn VtpmPolicyCommand,
    ) -> Result<()> {
        let body = vtpm_cmd.body();
        let (vtpm_secret_cmd, rest) = VtpmPolicySecretCommand::unmarshal(&body)?;

        if !rest.is_empty() {
            return Err(anyhow!("malformed data"));
        }

        let name = vtpm_secret_cmd.object_name;
        let (live_handle, auth) = if name.is_empty() {
            let hint = vtpm_secret_cmd.object_handle_hint;
            if self.auth_map.contains_key(&hint) {
                return Err(anyhow!(
                    "PolicySecret requires a Name for explicit authorization"
                ));
            }
            log::warn!("PolicySecret uses handle hint {hint:08x} without an object Name");
            (hint, Auth::default())
        } else {
            let handle = self.load_key_by_name(device, &name)?;
            self.names.insert(handle, name);
            let vhandle = self
                .cache
                .as_ref()
                .and_then(|cache| cache.find_by_name(&name))
                .map_or(handle, tpm2_vtpm::VtpmKey::handle);
            (handle, self.auth_for(vhandle))
        };

        let tpm_cmd = TpmPolicySecretCommand {
            nonce_tpm: Tpm2bNonce::default(),
            cp_hash_a: Tpm2bDigest::default(),
            policy_ref: vtpm_secret_cmd.policy_ref,
            expiration: TpmInt32::new(0),
            handles: [live_handle, session],
        };
        self.execute(device, &tpm_cmd, Some(&auth))?
            .unmarshal::<TpmPolicySecretResponse>()?;
        Ok(())
    }
}

impl Drop for TaskState<'_> {
    fn drop(&mut self) {
        if let Some(device_rc) = self.device.clone()
            && let Ok(mut dev) = device_rc.try_borrow_mut()
        {
            let handles_to_flush: Vec<TpmHandle> = self.phys_handles.drain().collect();
            for handle in handles_to_flush {
                if let Err(err) = dev.flush_context(handle) {
                    log::error!("{handle}: {err}");
                }
            }
            if let Some(session) = &self.hmac
                && let Err(e) = session.flush(&mut dev)
            {
                log::error!("{:08x}: {e}", session.handle());
            }
            for session in self.sessions.values() {
                if let Err(e) = session.flush(&mut dev) {
                    log::error!("{:08x}: {e}", session.handle());
                }
            }
        }
        if let Some(cache) = &mut self.cache {
            cache.teardown();
        }
    }
}

fn marshal_command_frame(command: &TpmCommand, auths: &TpmAuthCommands) -> Result<Vec<u8>> {
    let mut buf = vec![0_u8; TPM_MAX_COMMAND_SIZE];
    let tag = if auths.is_empty() {
        TpmSt::NoSessions
    } else {
        TpmSt::Sessions
    };

    let len = {
        let mut writer = TpmWriter::new(&mut buf);
        command.marshal_frame(tag, auths, &mut writer)?;
        writer.len()
    };

    buf.truncate(len);
    Ok(buf)
}
