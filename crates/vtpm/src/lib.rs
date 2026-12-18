// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

//! Keep TPM 2.0 object contexts across invocations of a program.
//!
//! [`VtpmCache`] maps Names and virtual handles to [`VtpmKey`] records. The
//! caller saves and reloads contexts on the TPM. Use [`VtpmCache::flush`]
//! before publishing a handle so that write failures reach the caller.
//!
//! [`VtpmCache::new`] opens a cache without reconciling persistent objects.
//! [`VtpmCache::from_snapshot`] removes missing or replaced objects and their
//! descendants. Pass it only a complete snapshot of the TPM's persistent
//! handles and Names. This cache does not emulate a TPM.

#![deny(clippy::all)]
#![deny(clippy::pedantic)]

mod policy;

pub use policy::*;

use std::{
    borrow::Cow,
    collections::{BTreeSet, HashMap, HashSet, hash_map::Entry},
    fs::{self, File},
    io::{self, Read, Write},
    mem::size_of,
    path::{Path, PathBuf},
    process,
};
use tpm2_crypto::{TpmCryptoError, tpm_make_name};
use tpm2_protocol::{
    TpmError, TpmMarshal, TpmSized, TpmUnmarshal, TpmWriter,
    basic::{TpmBuffer, TpmHandle, TpmUint32, TpmUint64},
    data::{Tpm2bName, TpmAlgId, TpmHt, TpmRh, TpmsContext, TpmtPublic},
};
use zeroize::Zeroizing;

const VERSION: u32 = 0x0000_0003;
const TRANSIENT_START: u32 = 0x8000_0000;
const TRANSIENT_END: u32 = 0x80FF_FFFF;
const TRANSIENT_COUNT: u32 = 0x0100_0000;

/// Maximum size of a serialized cache record.
///
/// Bounds `public` (4096), `parent` (4096), `context` (~4114) and the policy
/// list, so a corrupt or hostile cache file cannot exhaust memory on load.
const MAX_RECORD_SIZE: usize = 16 * 1024;

#[derive(Debug, Clone)]
pub struct VtpmKey {
    version: TpmUint32,
    handle: TpmHandle,
    public: TpmtPublic,
    parent: TpmtPublic,
    context: TpmsContext,
    policy: Vec<Box<dyn VtpmPolicyCommand>>,
}

/// Writes `bytes` to `path` atomically.
///
/// The data is written to a uniquely named temporary file in the same directory,
/// flushed and synced to stable storage, and then renamed over `path`. A crash
/// at any point therefore leaves either the previous contents or the complete
/// new contents, never a partial record.
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), VtpmError> {
    let directory = path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .map_or_else(|| "cache".into(), |name| name.to_string_lossy());
    let temp_path: PathBuf = directory.join(format!(".{file_name}.{}.tmp", process::id()));

    let write_result = (|| -> io::Result<()> {
        let mut file = File::create(&temp_path)?;
        file.write_all(bytes)?;
        file.sync_all()
    })();

    if let Err(e) = write_result {
        let _ = fs::remove_file(&temp_path);
        return Err(e.into());
    }

    if let Err(e) = fs::rename(&temp_path, path) {
        let _ = fs::remove_file(&temp_path);
        return Err(e.into());
    }

    Ok(())
}

impl VtpmKey {
    /// Returns the virtual or persistent handle used to index this record.
    #[must_use]
    pub fn handle(&self) -> TpmHandle {
        self.handle
    }

    /// Borrows the object's public area.
    #[must_use]
    pub fn public(&self) -> &TpmtPublic {
        &self.public
    }

    /// Borrows the parent public area recorded with the object.
    #[must_use]
    pub fn parent(&self) -> &TpmtPublic {
        &self.parent
    }

    /// Borrows the saved TPM context.
    #[must_use]
    pub fn context(&self) -> &TpmsContext {
        &self.context
    }

    /// Borrows the object's policy commands in execution order.
    #[must_use]
    pub fn policy(&self) -> &[Box<dyn VtpmPolicyCommand>] {
        &self.policy
    }

    fn load(
        path: &Path,
        expected_handle: TpmHandle,
        buffer: &mut Vec<u8>,
    ) -> Result<Self, VtpmError> {
        let file = File::open(path)?;
        buffer.clear();
        buffer.reserve_exact(MAX_RECORD_SIZE + 2);
        file.take(MAX_RECORD_SIZE as u64 + 1).read_to_end(buffer)?;
        if buffer.len() > MAX_RECORD_SIZE {
            return Err(VtpmError::RecordTooLarge(buffer.len()));
        }
        let (version, tail) = TpmUint32::unmarshal(buffer).map_err(|_| VtpmError::StaleHandle)?;

        if version.value() != VERSION {
            return Err(VtpmError::StaleHandle);
        }

        let (handle, tail) = TpmHandle::unmarshal(tail).map_err(VtpmError::Unmarshal)?;

        if handle != expected_handle {
            return Err(VtpmError::StaleHandle);
        }

        let (public, tail) = TpmtPublic::unmarshal(tail).map_err(VtpmError::Unmarshal)?;
        let (parent, tail) = TpmtPublic::unmarshal(tail).map_err(VtpmError::Unmarshal)?;
        let (context, tail) = TpmsContext::unmarshal(tail).map_err(VtpmError::Unmarshal)?;

        let (policy, tail) = vtpm_unmarshal_policy_list(tail)?;

        if !tail.is_empty() {
            return Err(VtpmError::Unmarshal(TpmError::TrailingData {
                offset: buffer.len() - tail.len(),
                actual: tail.len(),
            }));
        }

        Ok(Self {
            version,
            handle,
            public,
            parent,
            context,
            policy,
        })
    }

    fn new(
        handle: TpmHandle,
        public: &TpmtPublic,
        parent: &TpmtPublic,
        context: TpmsContext,
        policy: Cow<'_, [Box<dyn VtpmPolicyCommand>]>,
    ) -> Result<Self, VtpmError> {
        if policy.len() > MAX_POLICY_COMMANDS {
            return Err(VtpmError::TooManyPolicies(policy.len()));
        }
        let key = Self {
            version: TpmUint32::new(VERSION),
            handle,
            public: public.clone(),
            parent: parent.clone(),
            context,
            policy: policy.into_owned(),
        };
        key.serialized_len()?;
        Ok(key)
    }

    /// Returns the exact serialized length of this cache record.
    fn serialized_len(&self) -> Result<usize, VtpmError> {
        let mut len = TpmSized::len(&self.version)
            + TpmSized::len(&self.handle)
            + TpmSized::len(&self.public)
            + TpmSized::len(&self.parent)
            + TpmSized::len(&self.context)
            + size_of::<u32>();
        for command in &self.policy {
            len = len.saturating_add(command.len());
        }
        if len > MAX_RECORD_SIZE {
            return Err(VtpmError::RecordTooLarge(len));
        }
        Ok(len)
    }

    fn save(&self, path: &Path) -> Result<(), VtpmError> {
        let mut buf = vec![0u8; self.serialized_len()?];
        let len = {
            let mut writer = TpmWriter::new(&mut buf);
            self.version
                .marshal(&mut writer)
                .map_err(VtpmError::Marshal)?;
            self.handle
                .marshal(&mut writer)
                .map_err(VtpmError::Marshal)?;
            self.public
                .marshal(&mut writer)
                .map_err(VtpmError::Marshal)?;
            self.parent
                .marshal(&mut writer)
                .map_err(VtpmError::Marshal)?;
            self.context
                .marshal(&mut writer)
                .map_err(VtpmError::Marshal)?;

            vtpm_marshal_policy_list(&self.policy, &mut writer)?;
            writer.len()
        };

        buf.truncate(len);
        write_atomic(path, &buf)
    }

    fn delete(&self, cache_dir: &Path) -> Result<(), VtpmError> {
        let virtual_handle = self.handle.value();
        let path = cache_dir.join(format!("{virtual_handle:08x}.bin"));
        if let Err(e) = fs::remove_file(path)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            return Err(e.into());
        }
        Ok(())
    }
}

/// Error type for VTPM cache operations and TPM serialization.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum VtpmError {
    /// A cryptographic operation failed.
    #[error("crypto")]
    Crypto(#[from] TpmCryptoError),

    /// Handle not found in the cache.
    #[error("handle not found: {:#010x}", .0.value())]
    HandleNotFound(TpmHandle),

    /// Command code in a policy command is not a valid `TPM_CC`.
    #[error("invalid command code: {0}")]
    InvalidCc(tpm2_protocol::data::TpmCc),

    /// Handle type byte is not valid.
    #[error("invalid handle type: 0x{0:02x}")]
    InvalidHandleType(u8),

    /// A policy command body is malformed or invalid for that command.
    #[error("invalid policy: {0}")]
    InvalidPolicy(tpm2_protocol::data::TpmCc),

    /// An I/O operation failed.
    #[error("I/O")]
    Io(#[from] io::Error),

    /// Marshaling a TPM protocol encoded object failed.
    #[error("marshal")]
    Marshal(#[source] TpmError),

    /// A parent key could not be found in the cache or persistent handles.
    #[error("parent not found")]
    ParentNotFound,

    /// A cache record exceeds the maximum accepted serialized size.
    #[error("record too large: {0} bytes")]
    RecordTooLarge(usize),

    /// A cached handle is stale or incompatible.
    #[error("stale handle")]
    StaleHandle,

    /// No free VTPM handle slots are available.
    #[error("too many handles")]
    TooManyHandles,

    /// A cache record declares more policy commands than allowed.
    #[error("too many policies: {0}")]
    TooManyPolicies(usize),

    /// Unmarshaling a TPM protocol encoded object failed.
    #[error("unmarshal")]
    Unmarshal(#[source] TpmError),
}

#[derive(Debug)]
pub struct VtpmCache<'a> {
    /// Map from virtual handles to cached keys.
    contexts: HashMap<TpmHandle, VtpmKey>,

    /// Map from `Tpm2bName` to live handles.
    handles: HashMap<Tpm2bName, TpmHandle>,

    /// Reverse index from virtual handles to the name they published in
    /// `handles`. Two contexts may share a public area, and therefore a name, so
    /// removals must only drop a mapping that still points back at the handle
    /// being removed.
    names: HashMap<TpmHandle, Tpm2bName>,

    /// Set of virtual handles, which must be persisted.
    dirty: BTreeSet<TpmHandle>,

    /// Cache root directory.
    cache_dir: &'a Path,

    /// Next available virtual handle.
    next_virtual_handle: u32,
}

impl<'a> VtpmCache<'a> {
    /// Creates a new cache and loads existing contexts from disk.
    ///
    /// The `handles` map contains persistent TPM handles indexed by their `Tpm2bName`.
    ///
    /// # Errors
    ///
    /// Returns [`Io`](crate::VtpmError::Io) when reading the cache directory
    /// or cache files fails.
    /// Returns [`Marshal`](crate::VtpmError::Marshal) when cleaning up a stale
    /// context fails.
    /// Returns [`InvalidHandleType`](crate::VtpmError::InvalidHandleType) if
    /// the provided handles map contains non-persistent handles.
    pub fn new(
        cache_dir: &'a Path,
        handles: HashMap<Tpm2bName, TpmHandle>,
    ) -> Result<Self, VtpmError> {
        for handle in handles.values() {
            Self::check_persistent(*handle)?;
        }

        fs::create_dir_all(cache_dir)?;
        let mut cache = Self {
            contexts: HashMap::new(),
            names: HashMap::new(),
            handles,
            dirty: BTreeSet::new(),
            cache_dir,
            next_virtual_handle: TRANSIENT_START,
        };
        cache.load()?;

        if let Some(max_handle) = cache.contexts.keys().max() {
            let next = max_handle.value().wrapping_add(1);
            cache.next_virtual_handle = if next > TRANSIENT_END {
                TRANSIENT_START
            } else {
                next
            };
        }

        Ok(cache)
    }

    /// Opens a cache using a complete snapshot of persistent handles and Names.
    /// Unlike [`Self::new`], this removes records for missing or replaced
    /// persistent objects and their descendants. Never pass a partial snapshot.
    ///
    /// # Errors
    ///
    /// Returns an error for non-persistent handles or if opening the cache or
    /// removing stale records fails.
    pub fn from_snapshot(
        cache_dir: &'a Path,
        snapshot: HashMap<TpmHandle, Tpm2bName>,
    ) -> Result<Self, VtpmError> {
        for &handle in snapshot.keys() {
            Self::check_persistent(handle)?;
        }
        let mut cache = Self::new(cache_dir, HashMap::new())?;
        let stale: Vec<_> = cache
            .names
            .iter()
            .filter_map(|(&handle, name)| {
                (handle.value() >> 24 == TpmHt::Persistent as u32
                    && snapshot.get(&handle) != Some(name))
                .then_some(handle)
            })
            .collect();
        for handle in stale {
            log::debug!("dropping stale persistent entry {handle:08x}");
            cache.remove(handle)?;
        }
        for (handle, name) in snapshot {
            cache.handles.entry(name).or_insert(handle);
        }
        Ok(cache)
    }

    fn check_persistent(handle: TpmHandle) -> Result<(), VtpmError> {
        let ht = (handle.value() >> 24) as u8;
        if ht != TpmHt::Persistent as u8 {
            return Err(VtpmError::InvalidHandleType(ht));
        }
        Ok(())
    }

    fn cache_dir(&self) -> &Path {
        self.cache_dir
    }

    /// Publishes `name` as the lookup key for `virtual_handle`.
    ///
    /// Any name previously published by this handle is retired first, so a
    /// handle whose public area changed never leaves a dangling mapping behind.
    fn publish_name(&mut self, virtual_handle: TpmHandle, name: Tpm2bName) {
        self.unpublish_name(virtual_handle);
        self.handles.insert(name, virtual_handle);
        self.names.insert(virtual_handle, name);
    }

    /// Retires the name published by `virtual_handle`.
    ///
    /// The `handles` entry is only dropped when it still resolves to this
    /// handle. Contexts that share a public area therefore cannot delete each
    /// other's mapping, and persistent handles supplied to [`Self::new`] are
    /// left untouched.
    fn unpublish_name(&mut self, virtual_handle: TpmHandle) {
        let Some(name) = self.names.remove(&virtual_handle) else {
            return;
        };

        if self.handles.get(&name) == Some(&virtual_handle) {
            self.handles.remove(&name);
        }
    }

    /// Returns the cached object published under this TPM Name.
    #[must_use]
    pub fn find_by_name(&self, target_name: &Tpm2bName) -> Option<&VtpmKey> {
        self.contexts.get(self.handles.get(target_name)?)
    }

    /// Finds a VTPM key corresponding to a virtual handle.
    #[must_use]
    pub fn find_by_handle(&self, handle: TpmHandle) -> Option<&VtpmKey> {
        self.contexts.get(&handle)
    }

    /// Finds the ancestor chain for a given VTPM handle.
    ///
    /// Traverses up the parent hierarchy from the target `virtual_handle`, checking
    /// both the cache and persistent TPM handles, until it finds the root. The
    /// root can be a persistent physical handle or a non-persistent primary key
    /// stored in the VTPM cache.
    ///
    /// Returns a list of [`TpmHandle`]s representing the path from the
    /// root *down* to the target, ready for loading.
    ///
    /// # Errors
    ///
    /// Returns [`Marshal`](crate::VtpmError::Marshal) when serializing a
    /// public key fails.
    /// Returns [`HandleNotFound`](crate::VtpmError::HandleNotFound) when the
    /// `target_virtual_handle` does not exist in the cache.
    /// Returns [`ParentNotFound`](crate::VtpmError::ParentNotFound) when an
    /// intermediate parent cannot be found in the cache or as a persistent
    /// handle, or when the cached parent links form a cycle.
    pub fn fetch_ancestors(&self, target_handle: TpmHandle) -> Result<Vec<TpmHandle>, VtpmError> {
        let mut current_virtual_handle = target_handle;
        let mut chain = Vec::new();
        let mut visited = HashSet::new();

        let ht = (target_handle.value() >> 24) as u8;
        if ht == TpmHt::Persistent as u8 && self.handles.values().any(|&h| h == target_handle) {
            return Ok(vec![target_handle]);
        }

        loop {
            if !visited.insert(current_virtual_handle) {
                return Err(VtpmError::ParentNotFound);
            }

            let Some(key) = self.find_by_handle(current_virtual_handle) else {
                return Err(VtpmError::HandleNotFound(current_virtual_handle));
            };
            chain.push(current_virtual_handle);

            if key.parent.object_type == TpmAlgId::Null {
                break;
            }

            if let Some((&parent_virtual_handle, _)) = self
                .contexts
                .iter()
                .find(|(_, parent_key)| parent_key.public == key.parent)
            {
                current_virtual_handle = parent_virtual_handle;
            } else {
                let parent_name = tpm_make_name(&key.parent)?;
                let parent = self
                    .handles
                    .get(&parent_name)
                    .ok_or(VtpmError::ParentNotFound)?;
                chain.push(*parent);
                break;
            }
        }

        chain.reverse();
        Ok(chain)
    }

    /// Removes a cached object and its descendants in breadth-first order.
    ///
    /// # Errors
    ///
    /// Returns [`Io`](crate::VtpmError::Io) when removing a cache file fails.
    /// Returns [`VtpmError::Crypto`] if computing a parent Name fails.
    pub fn remove(&mut self, handle: TpmHandle) -> Result<Vec<TpmHandle>, VtpmError> {
        if !self.contexts.contains_key(&handle) {
            return Ok(Vec::new());
        }

        let mut children = HashMap::<Tpm2bName, Vec<TpmHandle>>::new();
        for (child, key) in self.key_iter() {
            if child != handle && key.parent.object_type != TpmAlgId::Null {
                children
                    .entry(tpm_make_name(&key.parent)?)
                    .or_default()
                    .push(child);
            }
        }

        // Use the Name to find candidates and compare public areas before deletion.
        let mut handles = vec![handle];
        let mut index = 0;
        while let Some(&next) = handles.get(index) {
            let key = &self.contexts[&next];
            if let Some(candidates) = children.get_mut(&self.names[&next]) {
                handles.extend(
                    candidates.extract_if(.., |child| self.contexts[child].parent == key.public),
                );
            }
            key.delete(self.cache_dir())?;
            self.contexts.remove(&next);
            self.dirty.remove(&next);
            self.unpublish_name(next);
            index += 1;
        }
        Ok(handles)
    }

    /// Flushes all dirty contexts to disk.
    ///
    /// # Errors
    ///
    /// Propagates any failure that occurs while saving dirty contexts.
    pub fn flush(&mut self) -> Result<(), VtpmError> {
        self.save()
    }

    /// Writes dirty contexts to disk and logs any error.
    ///
    /// Dropping the cache calls this method. Use [`Self::flush`] to handle
    /// write errors directly.
    pub fn teardown(&mut self) {
        if let Err(e) = self.flush() {
            log::error!("teardown: {e:#}");
        }
    }

    /// Caches a transient object's context and returns its virtual handle.
    ///
    /// The new [`VtpmKey`] is written to disk on the next [`Self::flush`].
    ///
    /// # Errors
    ///
    /// Returns [`VtpmError::TooManyHandles`] if no virtual handle is free.
    /// Returns [`TooManyPolicies`](crate::VtpmError::TooManyPolicies) or
    /// [`RecordTooLarge`](crate::VtpmError::RecordTooLarge) when the record
    /// would exceed the limits enforced on load.
    /// Returns [`VtpmError::Crypto`] if computing the object's Name fails.
    pub fn save_transient(
        &mut self,
        context: TpmsContext,
        public: &TpmtPublic,
        parent_public: &TpmtPublic,
        policy: Option<&[Box<dyn VtpmPolicyCommand>]>,
    ) -> Result<TpmHandle, VtpmError> {
        self.save_transient_with_policy(
            context,
            public,
            parent_public,
            Cow::Borrowed(policy.unwrap_or_default()),
        )
    }

    /// Like [`Self::save_transient`], but accepts an owned policy without cloning it.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::save_transient`].
    pub fn save_transient_with_policy(
        &mut self,
        context: TpmsContext,
        public: &TpmtPublic,
        parent_public: &TpmtPublic,
        policy: Cow<'_, [Box<dyn VtpmPolicyCommand>]>,
    ) -> Result<TpmHandle, VtpmError> {
        let mut key = VtpmKey::new(
            TpmUint32::new(TRANSIENT_START),
            public,
            parent_public,
            context,
            policy,
        )?;
        let name = tpm_make_name(&key.public)?;

        for i in 0..TRANSIENT_COUNT {
            let virtual_handle = self.next_virtual_handle.wrapping_add(i);

            let virtual_handle = if virtual_handle > TRANSIENT_END {
                TRANSIENT_START + (virtual_handle - TRANSIENT_END - 1)
            } else {
                virtual_handle
            };

            let virtual_handle = TpmHandle::new(virtual_handle);
            if let Entry::Vacant(e) = self.contexts.entry(virtual_handle) {
                key.handle = virtual_handle;
                e.insert(key);
                self.publish_name(virtual_handle, name);
                self.dirty.insert(virtual_handle);

                let next = virtual_handle.value().wrapping_add(1);
                self.next_virtual_handle = if next > TRANSIENT_END {
                    TRANSIENT_START
                } else {
                    next
                };

                return Ok(virtual_handle);
            }
        }
        Err(VtpmError::TooManyHandles)
    }

    /// Caches metadata for a persistent key.
    ///
    /// The context is initialized to defaults, as persistent keys reside
    /// in the TPM's NVRAM.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidHandleType`](crate::VtpmError::InvalidHandleType)
    /// if `handle` is not a persistent handle.
    /// Returns [`TooManyPolicies`](crate::VtpmError::TooManyPolicies) or
    /// [`RecordTooLarge`](crate::VtpmError::RecordTooLarge) when the record
    /// would exceed the limits enforced on load.
    /// Returns [`Crypto`](crate::VtpmError::Crypto) if name
    /// calculation fails.
    pub fn save_persistent(
        &mut self,
        handle: TpmHandle,
        public: &TpmtPublic,
        parent_public: &TpmtPublic,
        policy: Option<&[Box<dyn VtpmPolicyCommand>]>,
    ) -> Result<(), VtpmError> {
        self.save_persistent_with_policy(
            handle,
            public,
            parent_public,
            Cow::Borrowed(policy.unwrap_or_default()),
        )
    }

    /// Like [`Self::save_persistent`], but accepts an owned policy without cloning it.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::save_persistent`].
    pub fn save_persistent_with_policy(
        &mut self,
        handle: TpmHandle,
        public: &TpmtPublic,
        parent_public: &TpmtPublic,
        policy: Cow<'_, [Box<dyn VtpmPolicyCommand>]>,
    ) -> Result<(), VtpmError> {
        Self::check_persistent(handle)?;

        let key = VtpmKey::new(
            handle,
            public,
            parent_public,
            TpmsContext {
                sequence: TpmUint64::new(0),
                saved_handle: TpmHandle::default(),
                hierarchy: TpmRh::Owner,
                context_blob: TpmBuffer::default(),
            },
            policy,
        )?;

        let name = tpm_make_name(&key.public)?;

        self.contexts.insert(handle, key);
        self.publish_name(handle, name);
        self.dirty.insert(handle);

        Ok(())
    }

    /// Marks a context as dirty.
    pub fn mark_dirty(&mut self, handle: TpmHandle) {
        self.dirty.insert(handle);
    }

    /// Returns an iterator over the key contexts.
    pub fn key_iter(&self) -> impl Iterator<Item = (TpmHandle, &VtpmKey)> {
        self.contexts.iter().map(|(&handle, key)| (handle, key))
    }

    fn load(&mut self) -> Result<(), VtpmError> {
        let entries = match fs::read_dir(self.cache_dir()) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        let mut buffer = Zeroizing::new(Vec::new());

        for entry in entries {
            let path = entry?.path();
            if path.extension().and_then(|s| s.to_str()) != Some("bin") {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            let Ok(virtual_handle) = u32::from_str_radix(stem, 16) else {
                log::warn!("invalid vtpm handle: {}", path.display());
                continue;
            };

            let ht = (virtual_handle >> 24) as u8;
            if ht == TpmHt::Transient as u8 || ht == TpmHt::Persistent as u8 {
                match VtpmKey::load(&path, TpmHandle::new(virtual_handle), &mut buffer) {
                    Ok(key) => {
                        let name = tpm_make_name(&key.public)?;
                        self.publish_name(key.handle, name);
                        self.contexts.insert(key.handle, key);
                    }
                    Err(err @ VtpmError::Io(_)) => return Err(err),
                    Err(e) => {
                        // Self-heal: a record that fails to load (stale,
                        // corrupt, trailing bytes or oversized) is unusable
                        // and would keep failing on every start, so remove it.
                        log::warn!("{}: {}", path.display(), e);
                        if let Err(remove_err) = fs::remove_file(&path) {
                            log::warn!(
                                "failed to remove invalid vtpm file {}: {}",
                                path.display(),
                                remove_err
                            );
                        }
                    }
                }
            } else if ht == TpmHt::HmacSession as u8 || ht == TpmHt::PolicySession as u8 {
                log::debug!("removing stale session file: {}", path.display());
                if let Err(e) = fs::remove_file(&path) {
                    log::warn!("failed to remove stale session {}: {}", path.display(), e);
                }
            } else {
                log::warn!("invalid type prefix: {}", path.display());
            }
        }
        Ok(())
    }

    fn save(&mut self) -> Result<(), VtpmError> {
        while let Some(&handle) = self.dirty.first() {
            if let Some(context) = self.contexts.get(&handle) {
                let path = self.cache_dir().join(format!("{handle:08x}.bin"));
                context.save(&path)?;
            }
            // Leave failed and unvisited entries dirty for the next flush.
            self.dirty.pop_first();
        }
        Ok(())
    }
}

impl Drop for VtpmCache<'_> {
    fn drop(&mut self) {
        self.teardown();
    }
}
