// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::Emulator;
use crate::io::write_object;
use openssl::{
    rand::rand_bytes,
    symm::{Cipher, decrypt, encrypt},
};
use tpm2_crypto::{KDF_LABEL_INTEGRITY, KDF_LABEL_STORAGE, TpmCryptoError, TpmHash};
use tpm2_protocol::{
    TpmUnmarshal,
    data::{Tpm2bDigest, Tpm2bIv, TpmRc, TpmRcBase, TpmRcIndex},
};
use zeroize::Zeroizing;

pub(super) struct WrappingKey<'a> {
    hash: TpmHash,
    binding: &'a [u8],
    storage: Zeroizing<Vec<u8>>,
    integrity: Zeroizing<Vec<u8>>,
}

impl<'a> WrappingKey<'a> {
    pub(super) const INTEGRITY: TpmRc =
        Emulator::indexed(TpmRcBase::Integrity, TpmRcIndex::Parameter(1));

    pub(super) fn derive(hash: TpmHash, seed: &[u8], binding: &'a [u8]) -> Result<Self, TpmRc> {
        let derive = |label, context: &[u8], bits| {
            hash.kdfa(seed, label, context, &[], bits)
                .map(Zeroizing::new)
                .map_err(|_| Emulator::FAILURE)
        };
        Ok(Self {
            hash,
            binding,
            storage: derive(KDF_LABEL_STORAGE, binding, 128)?,
            integrity: derive(KDF_LABEL_INTEGRITY, &[], hash.size() * 8)?,
        })
    }

    pub(super) fn wrap(&self, plaintext: &[u8]) -> Result<Vec<u8>, TpmRc> {
        let mut iv = [0; 16];
        rand_bytes(&mut iv).map_err(|_| Emulator::FAILURE)?;
        let ciphertext = encrypt(
            Cipher::aes_128_cfb128(),
            &self.storage,
            Some(&iv),
            plaintext,
        )
        .map_err(|_| Emulator::FAILURE)?;
        let iv = Tpm2bIv::try_from(iv.as_slice()).map_err(|_| Emulator::FAILURE)?;
        let iv = write_object(&iv).map_err(|_| Emulator::FAILURE)?;
        let mac = self
            .hash
            .hmac(&self.integrity, &[&iv, &ciphertext, self.binding])
            .map_err(|_| Emulator::FAILURE)?;
        let mac = Tpm2bDigest::try_from(mac.as_slice()).map_err(|_| Emulator::FAILURE)?;
        let mut wrapped = write_object(&mac).map_err(|_| Emulator::FAILURE)?;
        wrapped.extend(iv);
        wrapped.extend(ciphertext);
        Ok(wrapped)
    }

    pub(super) fn unwrap(&self, wrapped: &[u8]) -> Result<Zeroizing<Vec<u8>>, TpmRc> {
        let (mac, body) = Tpm2bDigest::unmarshal(wrapped).map_err(|_| Self::INTEGRITY)?;
        self.hash
            .hmac_verify(&self.integrity, &[body, self.binding], &mac)
            .map_err(|err| match err {
                TpmCryptoError::MacMismatch => Self::INTEGRITY,
                _ => Emulator::FAILURE,
            })?;
        let (iv, ciphertext) = Tpm2bIv::unmarshal(body).map_err(|_| Self::INTEGRITY)?;
        if iv.len() != 16 {
            return Err(Self::INTEGRITY);
        }
        decrypt(
            Cipher::aes_128_cfb128(),
            &self.storage,
            Some(&iv),
            ciphertext,
        )
        .map(Zeroizing::new)
        .map_err(|_| Emulator::FAILURE)
    }
}
