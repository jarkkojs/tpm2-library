// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use crate::io::read_public_file;
use anyhow::{Context, Result, bail, ensure};
use openssl::{
    nid::Nid,
    pkey::Id,
    ssl::SslFiletype,
    stack::Stack,
    x509::{
        X509, X509Ref, X509StoreContext,
        store::{X509Lookup, X509StoreBuilder},
        verify::{X509VerifyFlags, X509VerifyParam},
    },
};
use std::path::Path;
use tpm2_crypto::{TpmEccExternalKey, TpmRsaExternalKey};
use tpm2_protocol::data::TpmuPublicId;
use x509_cert::{
    Certificate, TbsCertificate, Version,
    der::{
        Decode, Reader,
        asn1::{Any, ObjectIdentifier, SetOfVec, Utf8StringRef},
        pem,
    },
    ext::pkix::{
        AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages,
        SubjectAltName, SubjectDirectoryAttributes, name::GeneralName,
    },
};

pub(super) enum EndorsementKey {
    Rsa(Box<TpmRsaExternalKey>),
    Ecc(TpmEccExternalKey),
}

impl EndorsementKey {
    const EK_CERTIFICATE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.23.133.8.1");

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

    pub(super) fn verify(
        ek: &Path,
        ca: &Path,
        intermediates: Option<&Path>,
        crl: Option<&Path>,
    ) -> Result<Self> {
        let input = read_public_file(ek, 64 * 1024)?;
        let cert = Self::certificate(&input).context("invalid EK certificate")?;
        Self::verify_chain(&cert, ca, intermediates, crl)?;
        let leaf =
            Certificate::from_der(&cert.to_der()?).context("invalid EK certificate encoding")?;
        let key = Self::from_certificate(&cert)?;
        key.verify_profile(&leaf.tbs_certificate)?;
        Ok(key)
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

    fn authorities(path: &Path) -> Result<Vec<X509>> {
        let bytes = read_public_file(path, 1024 * 1024)?;
        if bytes.starts_with(&[0x30]) {
            return Ok(vec![Self::certificate(&bytes)?]);
        }
        let certs = str::from_utf8(&bytes)?
            .trim_ascii()
            .split_inclusive("-----END CERTIFICATE-----")
            .map(|block| Self::certificate(block.as_bytes()))
            .collect::<Result<Vec<_>>>()?;
        ensure!(!certs.is_empty(), "empty authority bundle");
        Ok(certs)
    }

    fn verify_chain(
        cert: &X509Ref,
        ca: &Path,
        intermediates: Option<&Path>,
        crl: Option<&Path>,
    ) -> Result<()> {
        let mut store = X509StoreBuilder::new()?;
        let mut params = X509VerifyParam::new()?;
        params.set_auth_level(2);
        let mut flags = X509VerifyFlags::X509_STRICT | X509VerifyFlags::CHECK_SS_SIGNATURE;
        if let Some(path) = crl {
            let path = path.to_str().context("CRL path must be UTF-8")?;
            store
                .add_lookup(X509Lookup::file())?
                .load_crl_file(path, SslFiletype::PEM)
                .context("cannot load PEM certificate revocation lists")?;
            flags |= X509VerifyFlags::CRL_CHECK | X509VerifyFlags::CRL_CHECK_ALL;
        }
        params.set_flags(flags)?;
        store.set_param(&params)?;
        for root in Self::authorities(ca).context("invalid manufacturer root bundle")? {
            store.add_cert(root)?;
        }
        let mut issuers = Stack::new()?;
        if let Some(path) = intermediates {
            for issuer in Self::authorities(path).context("invalid intermediate bundle")? {
                issuers.push(issuer)?;
            }
        }
        let mut ctx = X509StoreContext::new()?;
        ctx.init(&store.build(), cert, &issuers, |ctx| {
            if !ctx.verify_cert()? {
                return Ok(Err(anyhow::anyhow!(
                    "EK certificate chain at depth {}: {}",
                    ctx.error_depth(),
                    ctx.error()
                )));
            }
            Ok(Self::verify_issuers(ctx.chain()))
        })?
    }

    fn verify_issuers(chain: Option<&openssl::stack::StackRef<X509>>) -> Result<()> {
        const ANY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.37.0");
        let chain = chain.context("missing verified EK certificate chain")?;
        ensure!(chain.len() >= 2, "EK certificate must be issued by a CA");
        for issuer in chain.iter().skip(1) {
            let ca = Certificate::from_der(&issuer.to_der()?)?.tbs_certificate;
            if let Some((_, usage)) = ca.get::<ExtendedKeyUsage>()? {
                ensure!(
                    usage.0.contains(&Self::EK_CERTIFICATE) || usage.0.contains(&ANY_USAGE),
                    "issuer does not permit EK certificates"
                );
            }
        }
        Ok(())
    }

    fn verify_profile(&self, cert: &TbsCertificate) -> Result<()> {
        ensure!(
            cert.version == Version::V3,
            "expected an X.509 v3 EK certificate"
        );
        let serial = cert.serial_number.as_bytes();
        ensure!(
            serial.first().is_some_and(|&b| b < 0x80) && serial != [0],
            "EK serial number must be positive"
        );
        let (critical, constraints) = cert
            .get::<BasicConstraints>()?
            .context("missing EK basic constraints")?;
        ensure!(
            critical && !constraints.ca && constraints.path_len_constraint.is_none(),
            "expected a non-CA EK certificate with critical basic constraints"
        );
        let (critical, aki) = cert
            .get::<AuthorityKeyIdentifier>()?
            .context("missing EK authority key identifier")?;
        ensure!(
            !critical
                && aki
                    .key_identifier
                    .is_some_and(|id| !id.as_bytes().is_empty()),
            "invalid EK authority key identifier"
        );
        let (critical, usage) = cert.get::<KeyUsage>()?.context("missing EK key usage")?;
        ensure!(critical, "EK key usage must be critical");
        if let Some((critical, eku)) = cert.get::<ExtendedKeyUsage>()? {
            ensure!(
                !critical && eku.0.contains(&Self::EK_CERTIFICATE),
                "invalid EK extended key usage"
            );
        }
        let expected = match self {
            Self::Rsa(_) => KeyUsages::KeyEncipherment,
            Self::Ecc(_) => KeyUsages::KeyAgreement,
        };
        ensure!(usage.0 == expected, "invalid usage for a decryption EK");
        Self::verify_identity(cert)?;
        Self::verify_specification(cert)
    }

    fn verify_identity(cert: &TbsCertificate) -> Result<()> {
        const MANUFACTURER: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.23.133.2.1");
        const MODEL: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.23.133.2.2");
        const VERSION: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.23.133.2.3");
        let (critical, san) = cert
            .get::<SubjectAltName>()?
            .context("missing EK subject alternative name")?;
        ensure!(
            critical || !cert.subject.0.is_empty(),
            "empty EK subject requires a critical SAN"
        );
        let mut names = san.0.iter().filter_map(|name| match name {
            GeneralName::DirectoryName(name) => Some(name),
            _ => None,
        });
        let name = names.next().context("missing TPM directory name")?;
        ensure!(names.next().is_none(), "ambiguous TPM directory name");
        for oid in [MANUFACTURER, MODEL, VERSION] {
            let mut attributes = name
                .0
                .iter()
                .flat_map(|rdn| rdn.0.iter())
                .filter(|attr| attr.oid == oid);
            let attr = attributes
                .next()
                .with_context(|| format!("missing TPM attribute {oid}"))?;
            ensure!(attributes.next().is_none(), "duplicate TPM attribute {oid}");
            let text = attr.value.decode_as::<Utf8StringRef>()?;
            let value = text.as_str();
            ensure!(
                !value.trim().is_empty() && !value.contains('\0'),
                "invalid TPM attribute {oid}"
            );
            if oid != MODEL {
                ensure!(
                    value.strip_prefix("id:").is_some_and(
                        |hex| hex.len() == 8 && hex.bytes().all(|b| b.is_ascii_hexdigit())
                    ),
                    "invalid TPM identifier {oid}"
                );
            }
        }
        Ok(())
    }

    fn verify_specification(cert: &TbsCertificate) -> Result<()> {
        const SPECIFICATION: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.23.133.2.16");
        let Some((critical, attrs)) = cert.get::<SubjectDirectoryAttributes>()? else {
            return Ok(());
        };
        ensure!(!critical, "critical EK subject directory attributes");
        let mut specs = attrs.0.iter().filter(|attr| attr.oid == SPECIFICATION);
        let spec = specs.next().context("missing TPM specification")?;
        let values = spec.value.decode_as::<SetOfVec<Any>>()?;
        ensure!(
            specs.next().is_none() && values.len() == 1,
            "ambiguous TPM specification"
        );
        let value = values.get(0).context("missing TPM specification value")?;
        let family = value.sequence(|reader| {
            let family = reader.decode::<Utf8StringRef>()?;
            reader.decode::<u32>()?;
            reader.decode::<u32>()?;
            Ok(family)
        })?;
        ensure!(
            family.as_str() == "2.0",
            "expected a TPM 2.0 EK certificate"
        );
        Ok(())
    }
}
