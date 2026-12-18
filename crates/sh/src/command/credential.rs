// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use crate::command::sign::Scheme;
use crate::io::{read_public_file, write_object};
use anyhow::{Result, bail, ensure};
use openssl::{
    bn::BigNum,
    ec::{EcGroup, EcKey},
    pkey::{PKey, Public},
    rsa::Rsa,
};
use std::path::Path;
use tpm2_crypto::{TpmEccExternalKey, TpmRsaExternalKey};
use tpm2_protocol::data::{
    TpmAlgId, TpmEccCurve, TpmaObject, TpmtPublic, TpmuAsymScheme, TpmuPublicParms,
};
use tpm2_protocol::{TpmSized, TpmUnmarshal, data::Tpm2bPublic};

pub(super) struct AttestationKey {
    pub key: PKey<Public>,
    pub scheme: Scheme,
}

impl AttestationKey {
    pub fn read(path: &Path) -> Result<Self> {
        let bytes = read_public_file(path, Tpm2bPublic::SIZE)?;
        let (public, rest) = Tpm2bPublic::unmarshal(&bytes)?;
        ensure!(
            rest.is_empty() && write_object(&public)? == bytes,
            "invalid AK encoding"
        );
        Self::try_from(&public.inner)
    }

    pub fn validate_parameters(alg: TpmAlgId, parameters: &TpmuPublicParms) -> Result<Scheme> {
        ensure!(
            matches!(alg, TpmAlgId::Sha256 | TpmAlgId::Sha384 | TpmAlgId::Sha512),
            "AK requires SHA-256, SHA-384 or SHA-512"
        );
        let (algorithm, details) = match parameters {
            TpmuPublicParms::Rsa(rsa) => {
                ensure!(
                    matches!(rsa.key_bits.value(), 2048 | 3072 | 4096)
                        && matches!(rsa.exponent.value(), 0 | 65537)
                        && rsa.symmetric.algorithm == TpmAlgId::Null
                        && matches!(rsa.scheme.scheme, TpmAlgId::Rsassa | TpmAlgId::Rsapss),
                    "expected an RSA-2048/3072/4096 AK with rsassa or rsapss"
                );
                (rsa.scheme.scheme, rsa.scheme.details)
            }
            TpmuPublicParms::Ecc(ecc) => {
                ensure!(
                    matches!(
                        ecc.curve_id,
                        TpmEccCurve::NistP256 | TpmEccCurve::NistP384 | TpmEccCurve::NistP521
                    ) && ecc.symmetric.algorithm == TpmAlgId::Null
                        && ecc.kdf.scheme == TpmAlgId::Null
                        && ecc.scheme.scheme == TpmAlgId::Ecdsa,
                    "expected a NIST P-256/384/521 AK with ecdsa"
                );
                (ecc.scheme.scheme, ecc.scheme.details)
            }
            _ => bail!("expected an RSA or ECC AK"),
        };
        ensure!(
            matches!(details, TpmuAsymScheme::Hash(hash) if hash.hash_alg == alg),
            "AK scheme hash must match its Name algorithm"
        );
        Scheme::new(algorithm, alg.try_into()?)
    }
}

impl TryFrom<&TpmtPublic> for AttestationKey {
    type Error = anyhow::Error;

    fn try_from(public: &TpmtPublic) -> Result<Self> {
        let required = TpmaObject::FIXED_TPM
            | TpmaObject::FIXED_PARENT
            | TpmaObject::SENSITIVE_DATA_ORIGIN
            | TpmaObject::RESTRICTED
            | TpmaObject::SIGN_ENCRYPT;
        let optional =
            TpmaObject::USER_WITH_AUTH | TpmaObject::ADMIN_WITH_POLICY | TpmaObject::NO_DA;
        let attrs = public.object_attributes;
        ensure!(
            attrs.contains(required) && (required | optional).contains(attrs),
            "expected a TPM-generated restricted signing AK"
        );
        let scheme = Self::validate_parameters(public.name_alg, &public.parameters)?;
        ensure!(
            (public.auth_policy.as_ref().is_empty()
                && !attrs.contains(TpmaObject::ADMIN_WITH_POLICY)
                && attrs.contains(TpmaObject::USER_WITH_AUTH))
                || public.auth_policy.as_ref().len() == scheme.hash().size(),
            "invalid AK policy"
        );
        let key = match public.object_type {
            TpmAlgId::Rsa => {
                let rsa = TpmRsaExternalKey::try_from(public)?;
                let n = BigNum::from_slice(rsa.public_key().as_ref())?;
                ensure!(
                    n.is_odd() && n.num_bits() == i32::from(rsa.key_bits().value()),
                    "invalid AK modulus"
                );
                PKey::from_rsa(Rsa::from_public_components(n, BigNum::from_u32(65537)?)?)?
            }
            TpmAlgId::Ecc => {
                let ecc = TpmEccExternalKey::try_from(public)?;
                let group = EcGroup::from_curve_name(ecc.curve().try_into()?)?;
                let x = BigNum::from_slice(ecc.unique().x.as_ref())?;
                let y = BigNum::from_slice(ecc.unique().y.as_ref())?;
                let key = EcKey::from_public_key_affine_coordinates(&group, &x, &y)?;
                key.check_key()?;
                PKey::from_ec_key(key)?
            }
            _ => bail!("invalid AK type"),
        };
        Ok(Self { key, scheme })
    }
}
