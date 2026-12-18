// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen
//! TPM 2.0 RSA cryptographic operations.

use super::TpmPublicTemplate;
use crate::{TpmCryptoError, TpmExternalKey, TpmHash, TpmPublicAreaField};
use openssl::{
    bn::BigNum,
    hash::MessageDigest,
    md::Md,
    pkey::{PKey, Private},
    pkey_ctx::PkeyCtx,
    rand::rand_bytes,
    rsa::{Padding, Rsa, RsaRef},
};
use tpm2_protocol::{
    basic::{TpmUint16, TpmUint32},
    constant::MAX_DIGEST_SIZE,
    data::{
        Tpm2bDigest, Tpm2bEncryptedSecret, Tpm2bPrivateKeyRsa, Tpm2bPublicKeyRsa, TpmAlgId,
        TpmsRsaParms, TpmtPublic, TpmuPublicId, TpmuPublicParms,
    },
};

/// RSA public key parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TpmRsaExternalKey {
    public_key: Tpm2bPublicKeyRsa,
    exponent: TpmUint32,
    key_bits: TpmUint16,
}

impl TpmRsaExternalKey {
    /// Creates RSA public key parameters after validating the modulus shape.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidKeyBits`](crate::TpmCryptoError::InvalidKeyBits) when
    /// `key_bits` is zero or not byte-aligned.
    /// Returns [`InvalidRsaModulus`](crate::TpmCryptoError::InvalidRsaModulus)
    /// when the modulus length does not match `key_bits`.
    /// Returns [`InvalidRsaExponent`](crate::TpmCryptoError::InvalidRsaExponent)
    /// when the exponent is not zero, odd, and at least three.
    pub fn try_new(
        public_key: Tpm2bPublicKeyRsa,
        exponent: TpmUint32,
        key_bits: TpmUint16,
    ) -> Result<Self, TpmCryptoError> {
        let key_bits_value = key_bits.value();
        if key_bits_value == 0 || !key_bits_value.is_multiple_of(8) {
            return Err(TpmCryptoError::InvalidKeyBits(key_bits_value));
        }

        if public_key.as_ref().len() != usize::from(key_bits_value / 8) {
            return Err(TpmCryptoError::InvalidRsaModulus(
                public_key.as_ref().to_vec(),
            ));
        }

        let exponent_value = exponent.value();
        if exponent_value != 0 && (exponent_value < 3 || exponent_value.is_multiple_of(2)) {
            return Err(TpmCryptoError::InvalidRsaExponent(exponent));
        }

        Ok(Self {
            public_key,
            exponent,
            key_bits,
        })
    }

    /// Returns the public key modulus.
    #[must_use]
    pub fn public_key(&self) -> &Tpm2bPublicKeyRsa {
        &self.public_key
    }

    /// Returns the public exponent.
    #[must_use]
    pub fn exponent(&self) -> TpmUint32 {
        self.exponent
    }

    /// Returns the key size in bits.
    #[must_use]
    pub fn key_bits(&self) -> TpmUint16 {
        self.key_bits
    }
}

impl TryFrom<&TpmtPublic> for TpmRsaExternalKey {
    type Error = TpmCryptoError;

    fn try_from(public: &TpmtPublic) -> Result<Self, Self::Error> {
        if public.object_type != TpmAlgId::Rsa {
            return Err(TpmCryptoError::InvalidPublicArea {
                object_type: public.object_type,
                field: TpmPublicAreaField::ObjectType,
            });
        }

        let params = match &public.parameters {
            TpmuPublicParms::Rsa(params) => Ok(params),
            _ => Err(TpmCryptoError::InvalidPublicArea {
                object_type: public.object_type,
                field: TpmPublicAreaField::Parameters,
            }),
        }?;

        let n = match &public.unique {
            TpmuPublicId::Rsa(n) => Ok(*n),
            _ => Err(TpmCryptoError::InvalidPublicArea {
                object_type: public.object_type,
                field: TpmPublicAreaField::Unique,
            }),
        }?;

        let exponent_u32 = u32::from(params.exponent);
        let e = if exponent_u32 == 65537 {
            0
        } else {
            exponent_u32
        };

        Self::try_new(n, TpmUint32::new(e), params.key_bits)
    }
}

impl TryFrom<&PKey<Private>> for TpmRsaExternalKey {
    type Error = TpmCryptoError;

    fn try_from(pkey: &PKey<Private>) -> Result<Self, Self::Error> {
        Self::from_rsa(pkey.rsa()?.as_ref())
    }
}

impl TpmRsaExternalKey {
    /// Extracts the public parameters and private prime from a decoded RSA key.
    ///
    /// # Errors
    ///
    /// Returns an error if the public parameters are invalid or the private
    /// prime is missing or too large for the TPM.
    pub fn from_private_key(
        rsa: &RsaRef<Private>,
    ) -> Result<(Self, Tpm2bPrivateKeyRsa), TpmCryptoError> {
        let public = Self::from_rsa(rsa)?;
        let prime = rsa.p().ok_or(TpmCryptoError::MissingRsaPrivatePrime)?;
        Ok((public, crate::private_component(prime)?))
    }

    fn from_rsa(rsa: &RsaRef<Private>) -> Result<Self, TpmCryptoError> {
        let n_bytes = rsa.n().to_vec();
        let n = Tpm2bPublicKeyRsa::try_from(n_bytes.as_slice())
            .map_err(|_| TpmCryptoError::InvalidRsaModulus(n_bytes))?;

        let e_bn = rsa.e();
        if e_bn.is_negative() || e_bn.num_bits() > 32 {
            return Err(TpmCryptoError::InvalidRsaKey);
        }
        let e_bytes = e_bn.to_vec();
        let mut e_buf = [0u8; 4];
        e_buf[4 - e_bytes.len()..].copy_from_slice(&e_bytes);
        let e = u32::from_be_bytes(e_buf);
        let e = if e == 65537 { 0 } else { e };

        let key_bits = u16::try_from(rsa.size() * 8).map_err(|_| TpmCryptoError::InvalidRsaKey)?;

        Self::try_new(n, TpmUint32::new(e), TpmUint16::new(key_bits))
    }
}

impl TpmExternalKey for TpmRsaExternalKey {
    type Sensitive = Tpm2bPrivateKeyRsa;

    fn from_der(bytes: &[u8]) -> Result<(Self, Self::Sensitive), TpmCryptoError> {
        let key = PKey::private_key_from_der(bytes)?;
        Self::from_private_key(key.rsa()?.as_ref())
    }

    fn to_public(&self, template: &TpmPublicTemplate) -> TpmtPublic {
        TpmtPublic {
            object_type: TpmAlgId::Rsa,
            name_alg: template.name_alg(),
            object_attributes: template.object_attributes(),
            auth_policy: template.auth_policy(),
            parameters: TpmuPublicParms::Rsa(TpmsRsaParms {
                symmetric: template.symmetric(),
                scheme: template.rsa_scheme(),
                key_bits: self.key_bits,
                exponent: self.exponent,
            }),
            unique: TpmuPublicId::Rsa(self.public_key),
        }
    }

    fn to_seed(
        &self,
        name_alg: TpmHash,
    ) -> Result<(Tpm2bDigest, Tpm2bEncryptedSecret), TpmCryptoError> {
        let seed_size = name_alg.size();
        let mut seed_buf = [0u8; MAX_DIGEST_SIZE];
        rand_bytes(&mut seed_buf[..seed_size]).map_err(TpmCryptoError::Openssl)?;
        let seed =
            Tpm2bDigest::try_from(&seed_buf[..seed_size]).map_err(TpmCryptoError::Unmarshal)?;

        let encrypted_seed_bytes = self.oaep(name_alg, seed.as_ref())?;

        let encrypted_seed = Tpm2bEncryptedSecret::try_from(encrypted_seed_bytes.as_slice())
            .map_err(TpmCryptoError::Unmarshal)?;

        Ok((seed, encrypted_seed))
    }
}

impl TpmRsaExternalKey {
    /// Performs RSA-OAEP.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidHash`](crate::TpmCryptoError::InvalidHash)
    /// when the hash algorithm is not recognized.
    /// Returns [`Openssl`](crate::TpmCryptoError::Openssl) when libcrypto fails.
    fn oaep(&self, name_alg: TpmHash, seed: &[u8]) -> Result<Vec<u8>, TpmCryptoError> {
        const OAEP_LABEL: &[u8] = b"DUPLICATE\0";

        let md = Into::<MessageDigest>::into(name_alg);

        let oaep_md = Md::from_nid(md.type_())
            .ok_or_else(|| TpmCryptoError::InvalidMessageDigestNid(md.type_()))?;

        let n = BigNum::from_slice(self.public_key.as_ref()).map_err(TpmCryptoError::Openssl)?;
        let exponent_value = match self.exponent.value() {
            0 => 65537,
            value => value,
        };
        let e = BigNum::from_u32(exponent_value).map_err(TpmCryptoError::Openssl)?;
        let rsa = Rsa::from_public_components(n, e).map_err(TpmCryptoError::Openssl)?;
        let pkey = PKey::from_rsa(rsa).map_err(TpmCryptoError::Openssl)?;

        let mut ctx = PkeyCtx::new(&pkey).map_err(TpmCryptoError::Openssl)?;

        ctx.encrypt_init().map_err(TpmCryptoError::Openssl)?;
        ctx.set_rsa_padding(Padding::PKCS1_OAEP)
            .map_err(TpmCryptoError::Openssl)?;
        ctx.set_rsa_oaep_md(oaep_md)
            .map_err(TpmCryptoError::Openssl)?;
        ctx.set_rsa_mgf1_md(oaep_md)
            .map_err(TpmCryptoError::Openssl)?;

        ctx.set_rsa_oaep_label(OAEP_LABEL)
            .map_err(TpmCryptoError::Openssl)?;

        let mut encrypted_seed = vec![0; pkey.size()];
        let len = ctx
            .encrypt(seed, Some(encrypted_seed.as_mut_slice()))
            .map_err(TpmCryptoError::Openssl)?;

        encrypted_seed.truncate(len);
        Ok(encrypted_seed)
    }
}
