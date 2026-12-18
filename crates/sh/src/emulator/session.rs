// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::{Emulator, PcrBank};
use crate::io::write_object;
use openssl::rand::rand_bytes;
use std::collections::BTreeMap;
use tpm2_crypto::TpmHash;
use tpm2_protocol::{
    data::{
        Tpm2bAuth, Tpm2bDigest, Tpm2bNonce, TpmAlgId, TpmCc, TpmHt, TpmRc, TpmRcBase, TpmRcIndex,
        TpmRh, TpmSe, TpmaSession, TpmsAuthCommand, TpmsAuthResponse,
    },
    frame::{
        TpmPolicyGetDigestCommand, TpmPolicyGetDigestResponse, TpmPolicyPcrCommand,
        TpmPolicyPcrResponse, TpmStartAuthSessionCommand, TpmStartAuthSessionResponse,
    },
};

pub(super) enum Authorization {
    Password(Tpm2bAuth),
    Policy {
        handle: u32,
        digest: Tpm2bDigest,
        attributes: TpmaSession,
    },
}

struct PolicySession {
    trial: bool,
    nonce_len: usize,
    digest: Tpm2bDigest,
    pcr_counter: Option<u32>,
}

impl PolicySession {
    fn initial_digest() -> Result<Tpm2bDigest, TpmRc> {
        Tpm2bDigest::try_from(&[0; Emulator::DIGEST_SIZE][..]).map_err(|_| Emulator::FAILURE)
    }

    fn nonce(&self) -> Result<Tpm2bNonce, TpmRc> {
        let mut bytes = [0; Emulator::DIGEST_SIZE];
        let nonce = &mut bytes[..self.nonce_len];
        rand_bytes(nonce).map_err(|_| Emulator::FAILURE)?;
        Tpm2bNonce::try_from(&*nonce).map_err(|_| Emulator::FAILURE)
    }

    fn check_pcrs(&self, pcrs: &PcrBank) -> Result<(), TpmRc> {
        if self
            .pcr_counter
            .is_some_and(|counter| counter != pcrs.counter())
        {
            return Err(TpmRc::Fmt0(TpmRcBase::PcrChanged));
        }
        Ok(())
    }
}

#[derive(Default)]
pub(super) struct SessionStore {
    loaded: BTreeMap<u32, PolicySession>,
}

impl SessionStore {
    pub(super) const LIMIT: u32 = 3;
    const BASE: u32 = (TpmHt::PolicySession as u32) << 24;
    const HANDLE: TpmRc = Emulator::indexed(TpmRcBase::Handle, TpmRcIndex::Handle(1));

    pub(super) fn count(&self) -> Result<u32, TpmRc> {
        u32::try_from(self.loaded.len()).map_err(|_| Emulator::FAILURE)
    }

    pub(super) fn handles(&self) -> impl Iterator<Item = (u32, u32)> + '_ {
        let selector = (TpmHt::LOADED_SESSION as u32) << 24;
        self.loaded
            .keys()
            .map(move |&handle| (selector + (handle - Self::BASE), handle))
    }

    pub(super) fn flush(&mut self, handle: u32) -> bool {
        self.loaded.remove(&handle).is_some()
    }

    pub(super) fn start(
        &mut self,
        request: &TpmStartAuthSessionCommand,
    ) -> Result<TpmStartAuthSessionResponse, TpmRc> {
        if request.handles[0].value() != TpmRh::Null.value() {
            return Err(Self::HANDLE);
        }
        if request.handles[1].value() != TpmRh::Null.value() {
            return Err(Emulator::indexed(TpmRcBase::Handle, TpmRcIndex::Handle(2)));
        }
        if !(16..=Emulator::DIGEST_SIZE).contains(&request.nonce_caller.len()) {
            return Err(Emulator::SIZE);
        }
        if !request.encrypted_salt.is_empty() {
            return Err(Emulator::indexed(
                TpmRcBase::Value,
                TpmRcIndex::Parameter(2),
            ));
        }
        if !matches!(request.session_type, TpmSe::Policy | TpmSe::Trial) {
            return Err(Emulator::indexed(
                TpmRcBase::Value,
                TpmRcIndex::Parameter(3),
            ));
        }
        if request.symmetric.algorithm != TpmAlgId::Null {
            return Err(Emulator::indexed(
                TpmRcBase::Symmetric,
                TpmRcIndex::Parameter(4),
            ));
        }
        if request.auth_hash != TpmAlgId::Sha256 {
            return Err(Emulator::indexed(TpmRcBase::Hash, TpmRcIndex::Parameter(5)));
        }
        let handle = (Self::BASE..Self::BASE + Self::LIMIT)
            .find(|key| !self.loaded.contains_key(key))
            .ok_or(TpmRc::Warn(TpmRcBase::SessionMemory))?;
        let session = PolicySession {
            trial: request.session_type == TpmSe::Trial,
            nonce_len: request.nonce_caller.len(),
            digest: PolicySession::initial_digest()?,
            pcr_counter: None,
        };
        let nonce_tpm = session.nonce()?;
        self.loaded.insert(handle, session);
        Ok(TpmStartAuthSessionResponse {
            handles: [handle.into()],
            nonce_tpm,
        })
    }

    pub(super) fn policy_pcr(
        &mut self,
        request: &TpmPolicyPcrCommand,
        pcrs: &PcrBank,
    ) -> Result<TpmPolicyPcrResponse, TpmRc> {
        let session = self
            .loaded
            .get_mut(&request.handles[0].value())
            .ok_or(Self::HANDLE)?;
        session.check_pcrs(pcrs)?;
        let current = pcrs.digest(&request.pcrs, 2, TpmHash::Sha256)?;
        let expected = if request.pcr_digest.is_empty() {
            current
        } else {
            if request.pcr_digest.len() != Emulator::DIGEST_SIZE {
                return Err(Emulator::SIZE);
            }
            if !session.trial && request.pcr_digest != current {
                return Err(Emulator::VALUE);
            }
            request.pcr_digest
        };
        let selection = write_object(&request.pcrs).map_err(|_| Emulator::FAILURE)?;
        session.digest = TpmHash::Sha256
            .digest_tpm2b(&[
                &session.digest,
                &TpmCc::PolicyPcr.value().to_be_bytes(),
                &selection,
                &expected,
            ])
            .map_err(|_| Emulator::FAILURE)?;
        if !session.trial {
            session.pcr_counter = Some(pcrs.counter());
        }
        Ok(TpmPolicyPcrResponse::default())
    }

    pub(super) fn get_digest(
        &self,
        request: &TpmPolicyGetDigestCommand,
    ) -> Result<TpmPolicyGetDigestResponse, TpmRc> {
        let session = self
            .loaded
            .get(&request.handles[0].value())
            .ok_or(Self::HANDLE)?;
        Ok(TpmPolicyGetDigestResponse {
            handles: [],
            policy_digest: session.digest,
        })
    }

    pub(super) fn authorize(
        &self,
        auth: &TpmsAuthCommand,
        pcrs: &PcrBank,
    ) -> Result<Authorization, TpmRc> {
        let index = TpmRcIndex::Session(1);
        let handle = auth.session_handle.value();
        let session = self
            .loaded
            .get(&handle)
            .ok_or(Emulator::indexed(TpmRcBase::Handle, index))?;
        if session.trial {
            return Err(Emulator::indexed(TpmRcBase::Attributes, index));
        }
        if !auth.hmac.is_empty() {
            return Err(Emulator::indexed(TpmRcBase::BadAuth, index));
        }
        if auth.nonce.len() > Emulator::DIGEST_SIZE {
            return Err(Emulator::indexed(TpmRcBase::Nonce, index));
        }
        session.check_pcrs(pcrs)?;
        Ok(Authorization::Policy {
            handle,
            digest: session.digest,
            attributes: auth.session_attributes,
        })
    }

    pub(super) fn finish(&mut self, auth: &Authorization) -> Result<TpmsAuthResponse, TpmRc> {
        let Authorization::Policy {
            handle, attributes, ..
        } = auth
        else {
            return Ok(TpmsAuthResponse {
                session_attributes: TpmaSession::CONTINUE_SESSION,
                ..TpmsAuthResponse::default()
            });
        };
        let session = self.loaded.get_mut(handle).ok_or(Emulator::FAILURE)?;
        let nonce = session.nonce()?;
        if attributes.contains(TpmaSession::CONTINUE_SESSION) {
            session.digest = PolicySession::initial_digest()?;
            session.pcr_counter = None;
        } else {
            self.flush(*handle);
        }
        Ok(TpmsAuthResponse {
            nonce,
            session_attributes: *attributes,
            ..TpmsAuthResponse::default()
        })
    }
}
