// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Jarkko Sakkinen

//! Property tests. The population seed is printed by every test and can be
//! pinned with `TPM2_TEST_SEED` to reproduce a failing run.

#![deny(clippy::all)]
#![deny(clippy::pedantic)]

use hegel::{
    Settings, TestCase,
    generators::{self as gs, Generator},
    one_of, tuples,
};
use std::{
    collections::{HashMap, HashSet, hash_map::RandomState},
    fs,
    hash::{BuildHasher, Hasher},
    sync::OnceLock,
};
use tempfile::tempdir;
use tpm2_crypto::tpm_make_name;
use tpm2_protocol::{
    TpmMarshal, TpmSized, TpmWriter,
    basic::{TpmHandle, TpmUint16, TpmUint64},
    data::{
        Tpm2b, Tpm2bDigest, Tpm2bName, Tpm2bPublicKeyRsa, TpmAlgId, TpmCc, TpmRh, TpmsContext,
        TpmsRsaParms, TpmtPublic, TpmuPublicId, TpmuPublicParms,
    },
};
use tpm2_vtpm::{VtpmCache, VtpmError, VtpmPolicyCommand, vtpm_policy_command_from_parts};

const SEED_VAR: &str = "TPM2_TEST_SEED";
const CASES: u64 = 1024;
const MAX_POLICY_COUNT: usize = 16;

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

fn marshal<T: TpmMarshal + TpmSized>(value: &T) -> Vec<u8> {
    let mut buf = vec![0; value.len()];
    let mut writer = TpmWriter::new(&mut buf);
    value.marshal(&mut writer).unwrap();
    buf
}

fn rsa_public(id: u16) -> TpmtPublic {
    let modulus = [id.to_be_bytes().as_slice(), &[0xa5; 30]].concat();
    TpmtPublic {
        object_type: TpmAlgId::Rsa,
        name_alg: TpmAlgId::Sha256,
        parameters: TpmuPublicParms::Rsa(TpmsRsaParms {
            key_bits: TpmUint16::new(2048),
            ..TpmsRsaParms::default()
        }),
        unique: TpmuPublicId::Rsa(Tpm2bPublicKeyRsa::try_from(modulus.as_slice()).unwrap()),
        ..TpmtPublic::default()
    }
}

fn null_public() -> TpmtPublic {
    TpmtPublic {
        object_type: TpmAlgId::Null,
        ..TpmtPublic::default()
    }
}

#[hegel::composite]
fn context(tc: &TestCase) -> TpmsContext {
    let sequence = tc.draw(gs::integers::<u64>());
    let saved = tc.draw(gs::integers::<u32>());
    let blob = tc.draw(gs::binary().max_size(256));
    TpmsContext {
        sequence: TpmUint64::new(sequence),
        saved_handle: TpmHandle::new(saved),
        hierarchy: TpmRh::Owner,
        context_blob: Tpm2b::try_from(blob.as_slice()).unwrap(),
    }
}

#[hegel::composite]
fn digest(tc: &TestCase) -> Vec<u8> {
    let digest = tc.draw(gs::binary().max_size(64));
    marshal(&Tpm2bDigest::try_from(digest.as_slice()).unwrap())
}

/// Valid `(cc, body)` pairs for cached policy commands.
#[hegel::composite]
fn policy_part(tc: &TestCase) -> (TpmCc, Vec<u8>) {
    tc.draw(one_of!(
        gs::sampled_from(vec![
            TpmCc::PolicyAuthValue,
            TpmCc::PolicyPassword,
            TpmCc::PolicyGetDigest,
            TpmCc::PolicyRestart,
            TpmCc::PolicyPhysicalPresence,
        ])
        .map(|cc| (cc, Vec::new())),
        tuples!(
            gs::sampled_from(vec![
                TpmCc::PolicyCpHash,
                TpmCc::PolicyNameHash,
                TpmCc::PolicyTemplate,
            ]),
            digest(),
        ),
        gs::sampled_from(vec![TpmCc::Startup, TpmCc::PolicyPcr, TpmCc::Unseal])
            .map(|code| (TpmCc::PolicyCommandCode, marshal(&code))),
        gs::booleans().map(|set| (TpmCc::PolicyNvWritten, vec![u8::from(set)])),
        tuples!(gs::integers::<u32>(), gs::binary().max_size(34), digest()).map(
            |(hint, name, policy_ref)| {
                let mut body = hint.to_be_bytes().to_vec();
                body.extend(marshal(&Tpm2bName::try_from(name.as_slice()).unwrap()));
                body.extend(policy_ref);
                (TpmCc::PolicySecret, body)
            }
        ),
    ))
}

#[hegel::composite]
fn policy(tc: &TestCase, max: usize) -> Vec<Box<dyn VtpmPolicyCommand>> {
    tc.draw(gs::vecs(policy_part()).max_size(max))
        .into_iter()
        .map(|(cc, body)| vtpm_policy_command_from_parts(cc, &body).unwrap())
        .collect()
}

/// Parent selector for a generated key.
#[derive(Debug, Clone, Copy)]
enum Parent {
    Null,
    Key(usize),
    Persistent,
}

#[derive(Debug, Clone)]
struct Spec {
    parent: Parent,
    context: TpmsContext,
    policy: Vec<Box<dyn VtpmPolicyCommand>>,
}

/// A forest of keys whose parents always precede their children.
#[hegel::composite]
fn forest(tc: &TestCase) -> Vec<Spec> {
    let count = tc.draw(gs::integers::<usize>().min_value(1).max_value(7));
    (0..count)
        .map(|i| {
            let parent = match tc.draw(gs::integers::<u8>().max_value(7)) {
                0 | 1 => Parent::Null,
                2 => Parent::Persistent,
                _ if i == 0 => Parent::Null,
                _ => Parent::Key(tc.draw(gs::integers::<usize>().max_value(i - 1))),
            };
            Spec {
                parent,
                context: tc.draw(context()),
                policy: tc.draw(policy(4)),
            }
        })
        .collect()
}

const PERSISTENT_ROOT: u32 = 0x8100_0001;

fn parent_public(spec: &Spec) -> TpmtPublic {
    match spec.parent {
        Parent::Null => null_public(),
        Parent::Key(parent) => rsa_public(u16::try_from(parent).unwrap()),
        Parent::Persistent => rsa_public(0xffff),
    }
}

fn physical_handles() -> HashMap<Tpm2bName, TpmHandle> {
    HashMap::from([(
        tpm_make_name(&rsa_public(0xffff)).unwrap(),
        TpmHandle::new(PERSISTENT_ROOT),
    )])
}

fn descendants(specs: &[Spec], root: usize) -> HashSet<usize> {
    let mut set = HashSet::from([root]);
    loop {
        let before = set.len();
        for (i, spec) in specs.iter().enumerate() {
            if let Parent::Key(parent) = spec.parent
                && set.contains(&parent)
            {
                set.insert(i);
            }
        }
        if set.len() == before {
            return set;
        }
    }
}

#[hegel::test(config(CASES / 4))]
fn cache_persists_and_resolves_keys(tc: TestCase) {
    let specs = tc.draw(forest());
    let root = tc.draw(gs::integers::<usize>().max_value(specs.len() - 1));
    let dir = tempdir().unwrap();
    let mut handles = Vec::new();
    {
        let mut cache = VtpmCache::new(dir.path(), physical_handles()).unwrap();
        for (i, spec) in specs.iter().enumerate() {
            let public = rsa_public(u16::try_from(i).unwrap());
            let handle = cache
                .save_transient(
                    spec.context.clone(),
                    &public,
                    &parent_public(spec),
                    Some(&spec.policy),
                )
                .unwrap();
            assert_eq!(handle.value() >> 24, 0x80);
            handles.push(handle);
        }
        cache.flush().unwrap();
    }

    let mut cache = VtpmCache::new(dir.path(), physical_handles()).unwrap();
    assert_eq!(cache.key_iter().count(), specs.len());
    assert_eq!(handles.iter().collect::<HashSet<_>>().len(), specs.len());

    for (i, spec) in specs.iter().enumerate() {
        let public = rsa_public(u16::try_from(i).unwrap());
        let key = cache.find_by_handle(handles[i]).unwrap();
        assert_eq!(key.public(), &public);
        assert_eq!(key.parent(), &parent_public(spec));
        assert_eq!(key.context(), &spec.context);
        assert_eq!(key.policy(), spec.policy.as_slice());

        let found = cache
            .find_by_name(&tpm_make_name(&public).unwrap())
            .unwrap();
        assert_eq!(found.handle(), handles[i]);

        let mut expected = Vec::new();
        let mut current = i;
        loop {
            expected.insert(0, handles[current]);
            match specs[current].parent {
                Parent::Key(parent) => current = parent,
                Parent::Persistent => {
                    expected.insert(0, TpmHandle::new(PERSISTENT_ROOT));
                    break;
                }
                Parent::Null => break,
            }
        }
        assert_eq!(cache.fetch_ancestors(handles[i]).unwrap(), expected);
    }

    let expected: HashSet<TpmHandle> = descendants(&specs, root)
        .into_iter()
        .map(|i| handles[i])
        .collect();
    let deleted: HashSet<TpmHandle> = cache.remove(handles[root]).unwrap().into_iter().collect();
    assert_eq!(&deleted, &expected);
    drop(cache);

    let cache = VtpmCache::new(dir.path(), physical_handles()).unwrap();
    let remaining: HashSet<TpmHandle> = cache.key_iter().map(|(h, _)| h).collect();
    let all: HashSet<TpmHandle> = handles.iter().copied().collect();
    assert_eq!(
        remaining,
        all.difference(&expected).copied().collect::<HashSet<_>>()
    );
    for handle in &expected {
        assert!(cache.find_by_handle(*handle).is_none());
    }
}

#[hegel::test(config(CASES / 4))]
fn fetch_ancestors_terminates_on_any_parent_graph(tc: TestCase) {
    let parents = tc.draw(
        gs::vecs(gs::integers::<u8>().max_value(9))
            .min_size(1)
            .max_size(5),
    );
    let unknown = tc.draw(gs::booleans());
    let dir = tempdir().unwrap();
    let mut cache = VtpmCache::new(dir.path(), physical_handles()).unwrap();
    let count = parents.len();
    let mut handles = Vec::new();
    for (i, parent) in parents.iter().enumerate() {
        let parent = match usize::from(*parent) {
            p if p < count => rsa_public(u16::try_from(p).unwrap()),
            p if p == count && unknown => rsa_public(0xfff0),
            p if p == count => rsa_public(0xffff),
            _ => null_public(),
        };
        let public = rsa_public(u16::try_from(i).unwrap());
        handles.push(
            cache
                .save_transient(
                    TpmsContext {
                        sequence: TpmUint64::new(0),
                        saved_handle: TpmHandle::new(0),
                        hierarchy: TpmRh::Owner,
                        context_blob: Tpm2b::default(),
                    },
                    &public,
                    &parent,
                    None,
                )
                .unwrap(),
        );
    }

    for handle in &handles {
        match cache.fetch_ancestors(*handle) {
            Ok(chain) => {
                assert_eq!(chain.last(), Some(handle));
                let unique: HashSet<_> = chain.iter().collect();
                assert_eq!(unique.len(), chain.len());
                for pair in chain.windows(2) {
                    if pair[0].value() == PERSISTENT_ROOT {
                        continue;
                    }
                    let parent = cache.find_by_handle(pair[0]).unwrap();
                    let child = cache.find_by_handle(pair[1]).unwrap();
                    assert_eq!(child.parent(), parent.public());
                }
            }
            Err(err) => assert!(matches!(err, VtpmError::ParentNotFound), "{err:?}"),
        }
    }
}

#[hegel::test(config(CASES / 4))]
fn cached_records_never_exceed_load_limits(tc: TestCase) {
    let policy = tc.draw(policy(MAX_POLICY_COUNT + 4));
    let context = tc.draw(context());
    let persistent = tc.draw(gs::booleans());
    let dir = tempdir().unwrap();
    let public = rsa_public(1);
    let count = policy.len();
    let handle = {
        let mut cache = VtpmCache::new(dir.path(), HashMap::new()).unwrap();
        let result = if persistent {
            cache
                .save_persistent(
                    TpmHandle::new(PERSISTENT_ROOT),
                    &public,
                    &null_public(),
                    Some(&policy),
                )
                .map(|()| TpmHandle::new(PERSISTENT_ROOT))
        } else {
            cache.save_transient(context, &public, &null_public(), Some(&policy))
        };
        if count > MAX_POLICY_COUNT {
            assert!(
                matches!(result, Err(VtpmError::TooManyPolicies(n)) if n == count),
                "{result:?}"
            );
            assert!(cache.key_iter().next().is_none());
            return;
        }
        let handle = result.unwrap();
        cache.flush().unwrap();
        handle
    };

    let cache = VtpmCache::new(dir.path(), HashMap::new()).unwrap();
    let key = cache.find_by_handle(handle).unwrap();
    assert_eq!(key.policy(), policy.as_slice());
}

#[hegel::test(config(CASES / 4))]
fn corrupt_records_are_discarded(tc: TestCase) {
    let specs = tc.draw(forest());
    let noise = tc.draw(gs::binary().max_size(63));
    let dir = tempdir().unwrap();
    let mut handles = Vec::new();
    {
        let mut cache = VtpmCache::new(dir.path(), HashMap::new()).unwrap();
        for (i, spec) in specs.iter().enumerate() {
            let public = rsa_public(u16::try_from(i).unwrap());
            handles.push(
                cache
                    .save_transient(
                        spec.context.clone(),
                        &public,
                        &null_public(),
                        Some(&spec.policy),
                    )
                    .unwrap(),
            );
        }
    }

    let victim = handles[tc.draw(gs::integers::<usize>().max_value(handles.len() - 1))];
    let path = dir.path().join(format!("{:08x}.bin", victim.value()));
    let record = fs::read(&path).unwrap();
    let cut = tc.draw(gs::integers::<usize>().max_value(record.len() - 1));
    let mut corrupt = record[..cut].to_vec();
    if corrupt.is_empty() {
        corrupt = noise;
    }
    fs::write(&path, &corrupt).unwrap();
    fs::write(dir.path().join("02000000.bin"), b"session").unwrap();

    let cache = VtpmCache::new(dir.path(), HashMap::new()).unwrap();
    assert!(cache.find_by_handle(victim).is_none());
    assert!(!path.exists());
    assert!(!dir.path().join("02000000.bin").exists());
    assert_eq!(cache.key_iter().count(), handles.len() - 1);
}

#[hegel::test(config(CASES))]
fn policy_parts_are_validated(tc: TestCase) {
    let cc = tc.draw(gs::sampled_from(vec![
        TpmCc::PolicyAuthValue,
        TpmCc::PolicyRestart,
        TpmCc::PolicyCpHash,
        TpmCc::PolicyNvWritten,
        TpmCc::PolicyCommandCode,
        TpmCc::PolicySecret,
        TpmCc::PolicyOr,
        TpmCc::PolicyPcr,
        TpmCc::PolicyCounterTimer,
        TpmCc::Startup,
        TpmCc::PolicyLocality,
    ]));
    let body = tc.draw(gs::binary().max_size(79));
    let (valid_cc, valid_body) = tc.draw(policy_part());
    if let Ok(command) = vtpm_policy_command_from_parts(cc, &body) {
        assert_eq!(command.cc(), cc);
        assert_eq!(command.body(), body.clone());
        assert_eq!(command.len(), 8 + body.len());
        if cc != TpmCc::PolicySecret {
            assert!(command.to_command().is_ok());
        }
    }

    let command = vtpm_policy_command_from_parts(valid_cc, &valid_body).unwrap();
    assert_eq!(command.body(), valid_body.clone());
    assert_eq!(command.len(), 8 + valid_body.len());
    let command = command.to_command().unwrap();
    assert_eq!(tpm2_protocol::frame::TpmFrame::cc(&command), valid_cc);
}
