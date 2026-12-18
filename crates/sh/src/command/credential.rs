// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use crate::command::sign::Scheme;
use anyhow::{Result, bail, ensure};
use tpm2_protocol::data::{TpmAlgId, TpmEccCurve, TpmuAsymScheme, TpmuPublicParms};

pub(super) struct AttestationKey;

impl AttestationKey {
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
