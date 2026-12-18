// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::{Emulator, Object, ObjectStore, Primary};
use anyhow::{Context, Result, anyhow, ensure};
use openssl::{ec::EcKey, nid::Nid, pkey::PKey, sha::sha256};
use std::{io::Read, rc::Rc};
use tpm2_protocol::data::TpmRh;
use zeroize::Zeroizing;

impl ObjectStore {
    pub(in crate::emulator) const MAX_STATE: usize = 16 * 1024;
    const HEADER: &[u8] = b"TPM2SH\0\x01";
    const HIERARCHIES: [TpmRh; 3] = [TpmRh::Owner, TpmRh::Endorsement, TpmRh::Platform];

    pub(in crate::emulator) fn initialize() -> Result<Self> {
        let mut store = Self::default();
        for hierarchy in Self::HIERARCHIES {
            let primary = Primary::generate(hierarchy)
                .map_err(|rc| anyhow!("cannot generate hierarchy key: {rc}"))?;
            store.primaries.insert(hierarchy, Rc::new(primary));
        }
        store.dirty = true;
        Ok(store)
    }

    pub(in crate::emulator) fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(Self::MAX_STATE));
        bytes.extend_from_slice(Self::HEADER);
        for hierarchy in Self::HIERARCHIES {
            let primary = self
                .primaries
                .get(&hierarchy)
                .context("missing hierarchy key")?;
            let key = Zeroizing::new(primary.key.ec_key()?.private_key_to_der()?);
            bytes.extend(u16::try_from(key.len())?.to_be_bytes());
            bytes.extend_from_slice(&key);
            bytes.extend_from_slice(primary.proof.as_ref());
            bytes.extend_from_slice(primary.seed.as_ref());
        }
        for (handle, object) in &self.persistent {
            let payload = object
                .payload()
                .map_err(|rc| anyhow!("cannot save object: {rc}"))?;
            bytes.extend(handle.to_be_bytes());
            bytes.extend(object.hierarchy().value().to_be_bytes());
            bytes.extend(u16::try_from(payload.len())?.to_be_bytes());
            bytes.extend(payload);
        }
        let digest = sha256(&bytes);
        bytes.extend(digest);
        ensure!(bytes.len() <= Self::MAX_STATE, "emulator state too large");
        Ok(bytes)
    }

    fn record<'a>(input: &mut &'a [u8]) -> Result<&'a [u8]> {
        let mut length = [0; 2];
        input.read_exact(&mut length)?;
        input
            .split_off(..usize::from(u16::from_be_bytes(length)))
            .context("truncated record")
    }

    pub(in crate::emulator) fn decode(bytes: &[u8]) -> Result<Self> {
        ensure!(bytes.len() <= Self::MAX_STATE, "emulator state too large");
        let (body, digest) = bytes.split_last_chunk::<32>().context("truncated state")?;
        ensure!(sha256(body) == *digest, "state checksum mismatch");
        let mut input = body
            .strip_prefix(Self::HEADER)
            .context("unsupported state format")?;
        let mut store = Self::default();
        for hierarchy in Self::HIERARCHIES {
            let der = Self::record(&mut input)?;
            let key = EcKey::private_key_from_der(der)?;
            ensure!(
                key.group().curve_name() == Some(Nid::X9_62_PRIME256V1),
                "unexpected primary curve"
            );
            key.check_key()?;
            ensure!(
                Zeroizing::new(key.private_key_to_der()?).as_slice() == der,
                "invalid primary encoding"
            );
            let mut proof = Zeroizing::new([0; Emulator::DIGEST_SIZE]);
            let mut seed = Zeroizing::new([0; Emulator::DIGEST_SIZE]);
            input.read_exact(proof.as_mut())?;
            input.read_exact(seed.as_mut())?;
            let primary = Primary {
                hierarchy,
                key: PKey::from_ec_key(key)?,
                proof,
                seed,
            };
            store.primaries.insert(hierarchy, Rc::new(primary));
        }
        while !input.is_empty() {
            ensure!(
                store.persistent.len() < Self::PERSISTENT_LIMIT as usize,
                "too many persistent objects"
            );
            let mut word = [0; 4];
            input.read_exact(&mut word)?;
            let handle = u32::from_be_bytes(word);
            let authority =
                Self::authority(handle).map_err(|rc| anyhow!("invalid persistent handle: {rc}"))?;
            input.read_exact(&mut word)?;
            let hierarchy = TpmRh::try_from(u32::from_be_bytes(word))?;
            let primary = store
                .primaries
                .get(&hierarchy)
                .context("unknown hierarchy")?;
            ensure!(
                (hierarchy == TpmRh::Platform) == (authority == TpmRh::Platform),
                "wrong hierarchy for persistent handle"
            );
            let object = Object::restore(primary, Self::record(&mut input)?)
                .map_err(|rc| anyhow!("invalid object {handle:08x}: {rc}"))?;
            ensure!(
                store.persistent.insert(handle, object).is_none(),
                "duplicate handle {handle:08x}"
            );
        }
        Ok(store)
    }
}
