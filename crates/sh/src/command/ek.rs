// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use anyhow::{Context, Result, bail, ensure};
use openssl::{
    nid::Nid,
    pkey::Id,
    x509::{X509, X509Ref},
};
use tpm2_crypto::{TpmEccExternalKey, TpmRsaExternalKey};
use tpm2_protocol::data::TpmuPublicId;
use x509_cert::der::pem;

pub(super) enum EndorsementKey {
    Rsa(Box<TpmRsaExternalKey>),
    Ecc(TpmEccExternalKey),
}

impl EndorsementKey {
    fn from_certificate(cert: &X509Ref) -> Result<Self> {
        let key = cert.public_key()?;
        match key.id() {
            Id::RSA => {
                let rsa = key.rsa()?;
                ensure!(
                    rsa.n().num_bits() == 2048 && rsa.n().is_odd() && rsa.e().to_vec() == [1, 0, 1],
                    "expected an RSA-2048 EK with exponent 65537"
                );
                Ok(Self::Rsa(Box::new(TpmRsaExternalKey::try_from(&key)?)))
            }
            Id::EC => {
                let ec = key.ec_key()?;
                ensure!(
                    ec.group().curve_name() == Some(Nid::X9_62_PRIME256V1),
                    "expected a P-256 EK"
                );
                ec.check_key()?;
                Ok(Self::Ecc(TpmEccExternalKey::try_from(&key)?))
            }
            _ => bail!("expected an RSA or ECC EK"),
        }
    }

    pub(super) fn certified_id(der: &[u8]) -> Result<TpmuPublicId> {
        let cert = Self::certificate(der).context("invalid EK certificate in NV")?;
        Ok(match Self::from_certificate(&cert)? {
            Self::Rsa(key) => TpmuPublicId::Rsa(*key.public_key()),
            Self::Ecc(key) => TpmuPublicId::Ecc(*key.unique()),
        })
    }

    fn certificate(input: &[u8]) -> Result<X509> {
        let decoded;
        let der = if input.starts_with(&[0x30]) {
            input
        } else {
            let pem = input.trim_ascii();
            ensure!(
                pem.starts_with(b"-----BEGIN CERTIFICATE-----"),
                "expected a PEM or DER certificate"
            );
            let (_, bytes) = pem::decode_vec(pem).map_err(x509_cert::der::Error::from)?;
            decoded = bytes;
            &decoded
        };
        let cert = X509::from_der(der)?;
        ensure!(
            cert.to_der()? == der,
            "invalid or trailing certificate data"
        );
        Ok(cert)
    }
}
