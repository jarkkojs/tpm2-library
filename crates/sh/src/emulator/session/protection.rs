// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::{Emulator, ObjectStore, Session};
use tpm2_crypto::{TpmCryptoError, TpmHash};
use tpm2_protocol::{
    constant::{MAX_DIGEST_SIZE, MAX_HANDLES},
    data::{Tpm2bNonce, TpmCc, TpmHt, TpmRc, TpmaSession, TpmsAuthCommand, TpmsAuthResponse},
    frame::{TpmCommand, TpmResponse},
};
use zeroize::Zeroizing;

pub(super) struct Protection {
    hash: TpmHash,
    value: Zeroizing<[u8; 2 * MAX_DIGEST_SIZE]>,
    len: usize,
    caller: Tpm2bNonce,
    tpm: Tpm2bNonce,
    attributes: TpmaSession,
}

impl Protection {
    pub(super) fn new(session: &Session, auth: &TpmsAuthCommand, auth_value: &[u8]) -> Self {
        let mut value = Zeroizing::new([0; 2 * MAX_DIGEST_SIZE]);
        let len = auth_value.len();
        value[..len].copy_from_slice(auth_value);
        Self {
            hash: session.hash(),
            value,
            len,
            caller: auth.nonce,
            tpm: session.nonce_tpm,
            attributes: auth.session_attributes,
        }
    }

    fn key(&self) -> &[u8] {
        &self.value[..self.len.max(1)]
    }

    pub(super) fn verify(
        &self,
        cmd: &TpmCommand,
        cc: TpmCc,
        objects: &ObjectStore,
        mac: &[u8],
        failure: TpmRc,
    ) -> Result<(), TpmRc> {
        let handles = cmd.handles().map_err(Emulator::parameter_error)?;
        let (handles, tail) = handles.as_chunks::<4>();
        if !tail.is_empty() || handles.len() > MAX_HANDLES {
            return Err(Emulator::SIZE);
        }
        let code = cc.value().to_be_bytes();
        let mut chunks: [&[u8]; MAX_HANDLES + 2] = [&[]; MAX_HANDLES + 2];
        chunks[0] = &code;
        for (name, handle) in chunks[1..].iter_mut().zip(handles) {
            *name = match TpmHt::try_from(handle[0]) {
                Ok(TpmHt::Transient | TpmHt::Persistent) => {
                    objects.name(u32::from_be_bytes(*handle).into())?
                }
                Ok(TpmHt::Pcr | TpmHt::Permanent) => handle,
                _ => return Err(Emulator::VALUE),
            };
        }
        chunks[handles.len() + 1] = cmd.parameters().map_err(Emulator::parameter_error)?;
        let cp = self
            .hash
            .digest_tpm2b(&chunks[..handles.len() + 2])
            .map_err(|_| Emulator::FAILURE)?;
        self.hash
            .hmac_verify(
                self.key(),
                &[&cp, &self.caller, &self.tpm, &[self.attributes.bits()]],
                mac,
            )
            .map_err(|err| match err {
                TpmCryptoError::MacMismatch => failure,
                _ => Emulator::FAILURE,
            })
    }

    pub(super) fn finish(
        &self,
        cc: TpmCc,
        response: &TpmsAuthResponse,
        frame: &mut [u8],
    ) -> Result<(), TpmRc> {
        let (parameters, auth) = TpmResponse::cast(frame)
            .and_then(|r| r.parameters_and_auth(cc))
            .map_err(|_| Emulator::FAILURE)?;
        let len = parameters.len();
        let start = frame.len() - auth.len() - len;
        let (parameters, auth) = frame[start..].split_at_mut(len);
        let rp = self
            .hash
            .digest_tpm2b(&[&0_u32.to_be_bytes(), &cc.value().to_be_bytes(), parameters])
            .map_err(|_| Emulator::FAILURE)?;
        let start = auth
            .len()
            .checked_sub(self.hash.size())
            .ok_or(Emulator::FAILURE)?;
        self.hash
            .hmac_into(
                self.key(),
                &[
                    &rp,
                    &response.nonce,
                    &self.caller,
                    &[self.attributes.bits()],
                ],
                &mut auth[start..],
            )
            .map_err(|_| Emulator::FAILURE)?;
        Ok(())
    }
}
