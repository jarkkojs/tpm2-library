// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Jarkko Sakkinen

//! Property tests. The population seed is printed by every test and can be
//! pinned with `TPM2_TEST_SEED` to reproduce a failing run.

#![deny(clippy::all)]
#![deny(clippy::pedantic)]

use hegel::{
    Settings, TestCase,
    generators::{self as gs, BinaryGenerator},
};
use std::{
    collections::hash_map::RandomState,
    hash::{BuildHasher, Hasher},
    sync::OnceLock,
};
use tpm2_protocol::{
    TpmMarshal, TpmSized, TpmWriter,
    basic::{TpmHandle, TpmUint16},
    constant::{MAX_PRIVATE_SIZE, MAX_RSA_KEY_BYTES},
    data::{
        Tpm2bDigest, Tpm2bEccParameter, Tpm2bEncryptedSecret, Tpm2bPrivate, Tpm2bPublic,
        Tpm2bPublicKeyRsa, Tpm2bPublicWire, TpmAlgId, TpmCc, TpmEccCurve, TpmsEccParms,
        TpmsEccPoint, TpmsKeyedhashParms, TpmsRsaParms, TpmtPublic, TpmuPublicId, TpmuPublicParms,
    },
};
use tpm2_tpmkey::{TpmKeyAuthPolicy, TpmKeyError, TpmKeyFile, TpmKeyPolicyCommand, TpmKeyType};

const SEED_VAR: &str = "TPM2_TEST_SEED";
const CASES: u64 = 1024;

fn seed() -> u64 {
    static SEED: OnceLock<u64> = OnceLock::new();
    *SEED.get_or_init(|| match std::env::var(SEED_VAR) {
        Ok(value) => {
            let value = value.trim();
            value
                .strip_prefix("0x")
                .map_or_else(
                    || value.parse().ok(),
                    |hex| u64::from_str_radix(hex, 16).ok(),
                )
                .unwrap_or_else(|| panic!("{SEED_VAR}: invalid seed '{value}'"))
        }
        Err(_) => RandomState::new().build_hasher().finish(),
    })
}

fn config(cases: u64) -> Settings {
    let seed = seed();
    eprintln!("population {cases}, seed {seed:#018x} (rerun with {SEED_VAR}={seed:#018x})");
    Settings::new()
        .test_cases(cases)
        .seed(Some(seed))
        .database(None)
}

/// Policy command codes accepted by the TPMKEY policy encoding.
const POLICY_CC: [TpmCc; 25] = [
    TpmCc::PolicyNv,
    TpmCc::PolicySecret,
    TpmCc::PolicySigned,
    TpmCc::PolicyAuthorize,
    TpmCc::PolicyAuthValue,
    TpmCc::PolicyCommandCode,
    TpmCc::PolicyCounterTimer,
    TpmCc::PolicyCpHash,
    TpmCc::PolicyLocality,
    TpmCc::PolicyNameHash,
    TpmCc::PolicyOr,
    TpmCc::PolicyTicket,
    TpmCc::PolicyPcr,
    TpmCc::PolicyRestart,
    TpmCc::PolicyPhysicalPresence,
    TpmCc::PolicyDuplicationSelect,
    TpmCc::PolicyGetDigest,
    TpmCc::PolicyPassword,
    TpmCc::PolicyNvWritten,
    TpmCc::PolicyTemplate,
    TpmCc::PolicyAuthorizeNv,
    TpmCc::PolicyAcSendSelect,
    TpmCc::PolicyCapability,
    TpmCc::PolicyParameters,
    TpmCc::PolicyTransportSpdm,
];

const OTHER_CC: [TpmCc; 6] = [
    TpmCc::Startup,
    TpmCc::SelfTest,
    TpmCc::Create,
    TpmCc::Load,
    TpmCc::Unseal,
    TpmCc::GetRandom,
];

fn bytes(range: std::ops::RangeInclusive<usize>) -> BinaryGenerator {
    gs::binary().min_size(*range.start()).max_size(*range.end())
}

#[hegel::composite]
fn public(tc: &TestCase, alg: TpmAlgId) -> TpmtPublic {
    let rsa = tc.draw(bytes(0..=MAX_RSA_KEY_BYTES));
    let x = tc.draw(bytes(0..=66));
    let y = tc.draw(bytes(0..=64));
    let (parameters, unique) = match alg {
        TpmAlgId::Rsa => (
            TpmuPublicParms::Rsa(TpmsRsaParms {
                key_bits: TpmUint16::new(2048),
                ..TpmsRsaParms::default()
            }),
            TpmuPublicId::Rsa(Tpm2bPublicKeyRsa::try_from(rsa.as_slice()).unwrap()),
        ),
        TpmAlgId::Ecc => (
            TpmuPublicParms::Ecc(TpmsEccParms {
                curve_id: TpmEccCurve::NistP256,
                ..TpmsEccParms::default()
            }),
            TpmuPublicId::Ecc(TpmsEccPoint {
                x: Tpm2bEccParameter::try_from(x.as_slice()).unwrap(),
                y: Tpm2bEccParameter::try_from(&y[..y.len().min(66)]).unwrap(),
            }),
        ),
        _ => (
            TpmuPublicParms::KeyedHash(TpmsKeyedhashParms::default()),
            TpmuPublicId::KeyedHash(Tpm2bDigest::try_from(y.as_slice()).unwrap()),
        ),
    };
    TpmtPublic {
        object_type: alg,
        name_alg: TpmAlgId::Sha256,
        parameters,
        unique,
        ..TpmtPublic::default()
    }
}

#[hegel::composite]
fn policy_command(tc: &TestCase, codes: &'static [TpmCc]) -> TpmKeyPolicyCommand {
    let cc = tc.draw(gs::sampled_from(codes));
    let body = tc.draw(bytes(0..=64));
    TpmKeyPolicyCommand::new(cc, body)
}

#[hegel::composite]
fn auth_policy(tc: &TestCase) -> TpmKeyAuthPolicy {
    let name = tc.draw(gs::optional(
        gs::text().exclude_characters("\n").max_size(16),
    ));
    let policy = tc.draw(gs::vecs(policy_command(&POLICY_CC)).max_size(3));
    TpmKeyAuthPolicy::new(name, policy)
}

#[hegel::composite]
fn key(tc: &TestCase) -> TpmKeyFile {
    let kind = tc.draw(gs::sampled_from(vec![
        TpmKeyType::Loadable,
        TpmKeyType::Importable,
        TpmKeyType::SealedData,
    ]));
    let algs = match kind {
        TpmKeyType::SealedData => vec![TpmAlgId::KeyedHash],
        _ => vec![TpmAlgId::Rsa, TpmAlgId::Ecc, TpmAlgId::KeyedHash],
    };
    let public = tc.draw(public(tc.draw(gs::sampled_from(algs))));
    let private = tc.draw(bytes(0..=MAX_PRIVATE_SIZE));
    let secret = match kind {
        TpmKeyType::Loadable => None,
        TpmKeyType::Importable => Some(tc.draw(bytes(1..=MAX_RSA_KEY_BYTES))),
        _ => tc.draw(gs::optional(bytes(1..=MAX_RSA_KEY_BYTES))),
    };
    let policy = tc.draw(gs::vecs(policy_command(&POLICY_CC)).max_size(3));
    let auth_policy = tc.draw(gs::vecs(auth_policy()).max_size(2));
    let description = tc.draw(gs::text().exclude_characters("\n").max_size(32));
    let empty_auth = tc.draw(gs::booleans());
    let rsa_parent = tc.draw(gs::booleans());
    let handle = tc.draw(gs::integers::<u32>());
    let parent = if rsa_parent {
        0x4000_0000 | (handle & 0x00ff_ffff)
    } else {
        handle
    };

    let mut key = TpmKeyFile::new()
        .with_kind(kind)
        .with_public(Tpm2bPublic::from(public))
        .with_private(Tpm2bPrivate::try_from(private.as_slice()).unwrap())
        .with_policy(&policy)
        .with_auth_policy(auth_policy)
        .with_description(description)
        .with_empty_auth(empty_auth)
        .with_rsa_parent(rsa_parent)
        .with_parent(TpmHandle::new(parent));
    if let Some(secret) = secret {
        key = key.with_secret(&Tpm2bEncryptedSecret::try_from(secret.as_slice()).unwrap());
    }
    key
}

fn marshal<T: TpmMarshal + TpmSized>(value: &T) -> Vec<u8> {
    let mut buf = vec![0; value.len()];
    let mut writer = TpmWriter::new(&mut buf);
    value.marshal(&mut writer).unwrap();
    buf
}

#[hegel::test(config(CASES))]
fn keys_round_trip_through_der_and_pem(tc: TestCase) {
    let key = tc.draw(key());
    let der = key.to_der().unwrap();
    let decoded = TpmKeyFile::from_der(&der).unwrap();
    assert_eq!(&decoded, &key);
    assert_eq!(decoded.to_der().unwrap(), der);

    let pem = key.to_pem().unwrap();
    assert!(pem.starts_with("-----BEGIN TSS2 PRIVATE KEY-----\n"));
    assert_eq!(&TpmKeyFile::from_pem(pem.as_bytes()).unwrap(), &key);

    let public = Tpm2bPublicWire::cast(key.public()).unwrap();
    assert_eq!(public.inner().unwrap().object_type, key.public_alg());
}

#[hegel::test(config(CASES))]
fn decoder_is_total(tc: TestCase) {
    let key = tc.draw(key());
    let der = key.to_der().unwrap();
    let index = tc.draw(gs::integers::<usize>().max_value(der.len() - 1));
    let value = tc.draw(gs::integers::<u8>());
    let cut = tc.draw(gs::integers::<usize>().max_value(der.len() - 1));

    let mut corrupt = der.clone();
    corrupt[index] = value;
    let truncated = &der[..cut];

    for input in [corrupt.as_slice(), truncated] {
        if let Ok(decoded) = TpmKeyFile::from_der(input) {
            let reencoded = decoded.to_der().unwrap();
            assert_eq!(TpmKeyFile::from_der(&reencoded).unwrap(), decoded);
        }
    }
    assert!(TpmKeyFile::from_der(truncated).is_err());
}

#[hegel::test(config(CASES))]
fn secret_constraints_follow_key_type(tc: TestCase) {
    let key = tc.draw(key());
    let secret = tc.draw(bytes(1..=MAX_RSA_KEY_BYTES));
    let secret = Tpm2bEncryptedSecret::try_from(secret.as_slice()).unwrap();
    let with_secret = key.clone().with_secret(&secret);
    assert_eq!(with_secret.secret().to_vec(), marshal(&secret));

    if key.kind() == TpmKeyType::Loadable {
        assert!(matches!(
            with_secret.to_der(),
            Err(TpmKeyError::UnexpectedSecret)
        ));
    } else {
        let decoded = TpmKeyFile::from_der(&with_secret.to_der().unwrap()).unwrap();
        assert_eq!(decoded.secret(), with_secret.secret());
    }

    if key.kind() == TpmKeyType::Importable {
        let without = TpmKeyFile::new()
            .with_kind(TpmKeyType::Importable)
            .with_public(Tpm2bPublic::default());
        assert!(matches!(without.to_der(), Err(TpmKeyError::MissingSecret)));
    }
}

#[hegel::test(config(CASES))]
fn rsa_parent_requires_permanent_handle(tc: TestCase) {
    let key = tc.draw(key());
    let handle = tc.draw(gs::integers::<u32>());
    let key = key
        .with_rsa_parent(true)
        .with_parent(TpmHandle::new(handle));
    if handle >> 24 == 0x40 {
        assert!(key.to_der().is_ok());
    } else {
        assert!(matches!(key.to_der(), Err(TpmKeyError::InvalidPolicy)));
    }
}

#[hegel::test(config(CASES))]
fn encoder_and_decoder_agree_on_policy_codes(tc: TestCase) {
    let key = tc.draw(key());
    let policy = tc.draw(gs::vecs(policy_command(&OTHER_CC)).min_size(1).max_size(3));
    let branch = tc.draw(gs::booleans());
    let key = if branch {
        key.with_auth_policy(vec![TpmKeyAuthPolicy::new(None, policy.clone())])
    } else {
        key.with_policy(&policy)
    };

    let cc = policy[0].cc();
    assert!(matches!(key.to_der(), Err(TpmKeyError::InvalidCc(code)) if code == cc as u32));
}

#[hegel::test(config(CASES))]
fn public_and_private_bytes_are_validated(tc: TestCase) {
    let data = tc.draw(bytes(0..=96));
    let public = tc.draw(public(TpmAlgId::KeyedHash));
    let expected_public =
        Tpm2bPublicWire::cast(&data).and_then(|wire| wire.inner().map(|p| p.object_type));
    match TpmKeyFile::new().with_public_bytes(&data) {
        Ok(key) => {
            assert_eq!(key.public(), data.as_slice());
            assert_eq!(Ok(key.public_alg()), expected_public);
        }
        Err(TpmKeyError::Unmarshal(err)) => assert_eq!(Err(err), expected_public),
        Err(err) => panic!("unexpected error {err:?}"),
    }

    let encoded = marshal(&Tpm2bPublic::from(public));
    let key = TpmKeyFile::new().with_public_bytes(&encoded).unwrap();
    assert_eq!(key.public_alg(), TpmAlgId::KeyedHash);

    let declared = data
        .first_chunk::<2>()
        .map(|size| usize::from(u16::from_be_bytes(*size)));
    let valid_private =
        declared.is_some_and(|size| size <= MAX_PRIVATE_SIZE && size + 2 == data.len());
    assert_eq!(
        TpmKeyFile::new().with_private_bytes(&data).is_ok(),
        valid_private
    );
}
