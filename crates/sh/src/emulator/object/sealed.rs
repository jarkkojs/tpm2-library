// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::{
    Authorization, Emulator, Object, ObjectStore, PcrBank, Primary, PrimaryId,
    wrapping::WrappingKey,
};
use crate::io::write_object;
use openssl::{memcmp, rand::rand_bytes};
use tpm2_crypto::{TpmHash, tpm_make_name};
use tpm2_protocol::{
    TpmUnmarshal,
    constant::MAX_DIGEST_SIZE,
    data::{
        Tpm2bAuth, Tpm2bCreationData, Tpm2bDigest, Tpm2bPrivate, Tpm2bPublic, Tpm2bSensitive,
        Tpm2bSensitiveData, TpmAlgId, TpmRc, TpmRcBase, TpmRcIndex, TpmaLocality, TpmaObject,
        TpmsCreationData, TpmtPublic, TpmtSensitive, TpmuPublicId, TpmuPublicParms,
        TpmuSensitiveComposite,
    },
    frame::{TpmCreateCommand, TpmCreateResponse, TpmReadPublicResponse, TpmUnsealResponse},
};
use zeroize::Zeroizing;

pub(super) struct Sealed {
    pub(super) parent: PrimaryId,
    pub(super) public: TpmReadPublicResponse,
    pub(super) private: Box<[u8]>,
    auth: Zeroizing<[u8; MAX_DIGEST_SIZE]>,
    data: Zeroizing<Vec<u8>>,
}

impl Sealed {
    fn validate(public: &TpmtPublic) -> Result<TpmHash, TpmRc> {
        let hash = Emulator::hash(public.name_alg, 2)?;
        let fixed = TpmaObject::FIXED_TPM | TpmaObject::FIXED_PARENT;
        let attrs = public.object_attributes;
        let (kernel, shell) = if public.auth_policy.is_empty() {
            (TpmaObject::USER_WITH_AUTH, TpmaObject::USER_WITH_AUTH)
        } else {
            if public.auth_policy.len() != hash.size() {
                return Err(Object::PUBLIC);
            }
            (
                TpmaObject::empty(),
                TpmaObject::ADMIN_WITH_POLICY | (attrs & TpmaObject::USER_WITH_AUTH),
            )
        };
        if ![kernel, kernel | fixed, shell | fixed | TpmaObject::NO_DA].contains(&attrs)
            || public.object_type != TpmAlgId::KeyedHash
            || !matches!(&public.parameters, TpmuPublicParms::KeyedHash(parms) if parms.scheme.scheme == TpmAlgId::Null)
        {
            return Err(Object::PUBLIC);
        }
        Ok(hash)
    }

    fn password(value: &Tpm2bAuth) -> Zeroizing<[u8; MAX_DIGEST_SIZE]> {
        let mut padded = Zeroizing::new([0; MAX_DIGEST_SIZE]);
        padded[..value.len()].copy_from_slice(value);
        padded
    }

    pub(super) fn unseal(&self, auth: &Authorization) -> Result<TpmUnsealResponse, TpmRc> {
        let public = &self.public.out_public;
        let index = TpmRcIndex::Session(1);
        match auth {
            Authorization::Password(password) => {
                if !public
                    .object_attributes
                    .contains(TpmaObject::USER_WITH_AUTH)
                {
                    return Err(TpmRc::Fmt0(TpmRcBase::AuthUnavailable));
                }
                if !memcmp::eq(self.auth.as_ref(), Self::password(password).as_ref()) {
                    return Err(Emulator::indexed(TpmRcBase::BadAuth, index));
                }
            }
            Authorization::Policy { digest, .. } => {
                if public.auth_policy != *digest {
                    return Err(Emulator::indexed(TpmRcBase::PolicyFail, index));
                }
            }
        }
        Ok(TpmUnsealResponse {
            handles: [],
            out_data: Tpm2bSensitiveData::try_from(self.data.as_slice())
                .map_err(|_| Emulator::FAILURE)?,
        })
    }
}

impl Primary {
    pub(super) fn create(
        &self,
        request: &TpmCreateCommand,
        pcrs: &PcrBank,
        locality: u8,
    ) -> Result<TpmCreateResponse, TpmRc> {
        let input = &request.in_sensitive.inner;
        let mut out_public = request.in_public.clone();
        let hash = Sealed::validate(&out_public)?;
        if input.user_auth.len() > hash.size() || input.data.is_empty() {
            return Err(Emulator::SIZE);
        }
        if !matches!(&out_public.unique, TpmuPublicId::KeyedHash(digest) if digest.is_empty()) {
            return Err(Object::PUBLIC);
        }
        let parent = &self.public;
        let creation = TpmsCreationData {
            pcr_select: request.creation_pcr,
            pcr_digest: pcrs.digest(&request.creation_pcr, 4, hash)?,
            locality: TpmaLocality::from_bits_truncate(1 << locality),
            parent_name_alg: parent.out_public.name_alg,
            parent_name: parent.name,
            parent_qualified_name: parent.qualified_name,
            outside_info: request.outside_info,
        };
        let creation_hash = ObjectStore::creation_hash(&creation, hash)?;
        let mut seed = Zeroizing::new([0; Emulator::MAX_DIGEST_SIZE]);
        let seed = &mut seed[..hash.size()];
        rand_bytes(seed).map_err(|_| Emulator::FAILURE)?;
        let unique = hash
            .digest_tpm2b(&[seed, &input.data])
            .map_err(|_| Emulator::FAILURE)?;
        out_public.unique = TpmuPublicId::KeyedHash(unique);
        let name = tpm_make_name(&out_public).map_err(|_| Emulator::FAILURE)?;
        let sensitive = Tpm2bSensitive {
            inner: TpmtSensitive {
                sensitive_type: TpmAlgId::KeyedHash,
                auth_value: input.user_auth,
                seed_value: Tpm2bDigest::try_from(&*seed).map_err(|_| Emulator::FAILURE)?,
                sensitive: TpmuSensitiveComposite::Bits(input.data),
            },
        };
        let plaintext = Zeroizing::new(write_object(&sensitive).map_err(|_| Emulator::FAILURE)?);
        let wrapped =
            WrappingKey::derive(self.id.hash, self.seed.as_ref(), &name)?.wrap(&plaintext)?;
        Ok(TpmCreateResponse {
            handles: [],
            out_private: Tpm2bPrivate::try_from(wrapped.as_slice())
                .map_err(|_| Emulator::FAILURE)?,
            out_public,
            creation_data: Tpm2bCreationData { inner: creation },
            creation_hash,
            creation_ticket: self.ticket(&name, &creation_hash)?,
        })
    }

    pub(super) fn load(&self, public: Tpm2bPublic, private: &[u8]) -> Result<Sealed, TpmRc> {
        let hash = Sealed::validate(&public)?;
        let public = Object::describe(public.inner, &self.public.qualified_name)?;
        let plaintext =
            WrappingKey::derive(self.id.hash, self.seed.as_ref(), &public.name)?.unwrap(private)?;
        let (sensitive, rest) =
            Tpm2bSensitive::unmarshal(&plaintext).map_err(|_| WrappingKey::INTEGRITY)?;
        if !rest.is_empty() {
            return Err(WrappingKey::INTEGRITY);
        }
        let sensitive = sensitive.inner;
        let TpmuSensitiveComposite::Bits(data) = sensitive.sensitive else {
            return Err(WrappingKey::INTEGRITY);
        };
        if sensitive.seed_value.len() != hash.size() || sensitive.auth_value.len() > hash.size() {
            return Err(WrappingKey::INTEGRITY);
        }
        let unique = hash
            .digest_tpm2b(&[&sensitive.seed_value, &data])
            .map_err(|_| Emulator::FAILURE)?;
        if public.out_public.unique != TpmuPublicId::KeyedHash(unique) {
            return Err(WrappingKey::INTEGRITY);
        }
        Ok(Sealed {
            parent: self.id,
            public,
            private: private.into(),
            auth: Sealed::password(&sensitive.auth_value),
            data: Zeroizing::new(data.to_vec()),
        })
    }
}
