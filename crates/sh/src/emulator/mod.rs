// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

mod capability;
mod object;
mod pcr;
mod session;
mod storage;

pub(crate) use storage::PersistentEmulator;

use self::{
    object::ObjectStore,
    pcr::PcrBank,
    session::{Authorization, SessionStore},
};

use openssl::{hash, rand};
use tpm2_crypto::TpmHash;
use tpm2_protocol::{
    TpmError, TpmUnmarshal, TpmWriter,
    constant::TPM_MAX_COMMAND_SIZE,
    data::{
        Tpm2bDigest, TpmAlgId, TpmCc, TpmRc, TpmRcBase, TpmRcFmt1, TpmRcIndex, TpmRh, TpmSt, TpmSu,
        TpmaSession, TpmsAuthCommand, TpmsAuthResponse,
    },
    frame::{
        TpmCommand, TpmFlushContextCommand, TpmFlushContextResponse, TpmGetRandomCommand,
        TpmGetRandomResponse, TpmResponseValue, TpmSelfTestCommand, TpmSelfTestResponse,
        TpmShutdownCommand, TpmShutdownResponse, TpmStartupCommand, TpmStartupResponse,
        tpm_marshal_response,
    },
};
use zeroize::Zeroizing;

#[derive(Default)]
enum Power {
    #[default]
    Cold,
    Resume,
    Started,
}

#[derive(Default)]
pub(crate) struct Emulator {
    power: Power,
    pcrs: PcrBank,
    objects: ObjectStore,
    sessions: SessionStore,
}

impl Emulator {
    const DIGEST_SIZE: usize = 32;
    const MAX_DIGEST_SIZE: usize = tpm2_protocol::constant::MAX_DIGEST_SIZE;
    const FAILURE: TpmRc = TpmRc::Fmt0(TpmRcBase::Failure);
    const VALUE: TpmRc = Self::indexed(TpmRcBase::Value, TpmRcIndex::Parameter(1));
    const SIZE: TpmRc = Self::indexed(TpmRcBase::Size, TpmRcIndex::Parameter(1));

    const fn indexed(base: TpmRcBase, index: TpmRcIndex) -> TpmRc {
        TpmRc::Fmt1(TpmRcFmt1 {
            base,
            index: Some(index),
        })
    }

    fn hash(alg: TpmAlgId, parameter: u8) -> Result<TpmHash, TpmRc> {
        match alg {
            TpmAlgId::Sha1 => Ok(TpmHash::Sha1),
            TpmAlgId::Sha256 => Ok(TpmHash::Sha256),
            TpmAlgId::Sha384 => Ok(TpmHash::Sha384),
            TpmAlgId::Sha512 => Ok(TpmHash::Sha512),
            _ => Err(Self::indexed(
                TpmRcBase::Hash,
                TpmRcIndex::Parameter(parameter),
            )),
        }
    }

    pub(crate) fn reset(&mut self, startup_clear: bool) -> Result<(), TpmRc> {
        if matches!(self.power, Power::Resume) {
            return Ok(());
        }
        self.power = Power::Cold;
        if startup_clear {
            let request = TpmStartupCommand {
                handles: [],
                startup_type: TpmSu::Clear,
            };
            self.startup(request, 0)?;
        }
        Ok(())
    }

    pub(crate) fn execute(&mut self, locality: u8, frame: &[u8], buf: &mut Zeroizing<Vec<u8>>) {
        let (response, auth) = match self.dispatch(locality, frame) {
            Ok(response) => response,
            Err(rc) => return tpm2_service::error_response(rc, buf),
        };
        buf.resize(TPM_MAX_COMMAND_SIZE, 0);
        let mut writer = TpmWriter::new(buf);
        let rc = TpmRc::Fmt0(TpmRcBase::Success);
        if let Err(err) = tpm_marshal_response(&response, rc, auth.as_slice(), &mut writer) {
            log::error!("cannot marshal TPM response: {err}");
            return tpm2_service::error_response(Self::FAILURE, buf);
        }
        let len = writer.len();
        buf.truncate(len);
    }

    fn parameter_error(err: TpmError) -> TpmRc {
        match err {
            TpmError::InvalidBoolean { .. } | TpmError::VariantNotAvailable { .. } => Self::VALUE,
            TpmError::TooManyBytes { .. } | TpmError::TooManyItems { .. } => Self::SIZE,
            TpmError::UnexpectedEnd { .. } => {
                Self::indexed(TpmRcBase::Insufficient, TpmRcIndex::Parameter(1))
            }
            _ => TpmRc::Fmt0(TpmRcBase::CommandSize),
        }
    }

    fn authorize(&self, cmd: &TpmCommand, cc: TpmCc) -> Result<Option<Authorization>, TpmRc> {
        let sessions = cmd.tag().map_err(|_| TpmRc::Fmt0(TpmRcBase::BadTag))? == TpmSt::Sessions;
        if !matches!(
            cc,
            TpmCc::PcrExtend
                | TpmCc::PcrEvent
                | TpmCc::PcrReset
                | TpmCc::CreatePrimary
                | TpmCc::EvictControl
                | TpmCc::Create
                | TpmCc::Load
                | TpmCc::Unseal
        ) {
            return if sessions {
                Err(TpmRc::Fmt0(TpmRcBase::AuthContext))
            } else {
                Ok(None)
            };
        }
        if !sessions {
            return Err(TpmRc::Fmt0(TpmRcBase::AuthMissing));
        }
        let size = TpmRc::Fmt0(TpmRcBase::AuthSize);
        let area = cmd.auth_area().map_err(|_| size)?;
        let (auth, rest) = TpmsAuthCommand::unmarshal(area).map_err(|_| size)?;
        if !rest.is_empty() {
            return Err(TpmRc::Fmt0(TpmRcBase::AuthContext));
        }
        let session = TpmRcIndex::Session(1);
        if auth.session_attributes.bits() & !TpmaSession::CONTINUE_SESSION.bits() != 0 {
            return Err(Self::indexed(TpmRcBase::Attributes, session));
        }
        if auth.session_handle.value() != TpmRh::Pw.value() {
            if cc != TpmCc::Unseal {
                return Err(TpmRc::Fmt0(TpmRcBase::AuthContext));
            }
            return self.sessions.authorize(&auth, &self.pcrs).map(Some);
        }
        if !auth.nonce.is_empty() {
            return Err(Self::indexed(TpmRcBase::Nonce, session));
        }
        if cc != TpmCc::Unseal && !auth.hmac.is_empty() {
            return Err(Self::indexed(TpmRcBase::BadAuth, session));
        }
        Ok(Some(Authorization::Password(auth.hmac)))
    }

    fn dispatch(
        &mut self,
        locality: u8,
        frame: &[u8],
    ) -> Result<(TpmResponseValue, Option<TpmsAuthResponse>), TpmRc> {
        if frame.len() > TPM_MAX_COMMAND_SIZE {
            return Err(TpmRc::Fmt0(TpmRcBase::CommandSize));
        }
        let cmd = TpmCommand::cast(frame).map_err(|err| match err {
            TpmError::InvalidTag { .. } => TpmRc::Fmt0(TpmRcBase::BadTag),
            TpmError::InvalidCc { .. } => TpmRc::Fmt0(TpmRcBase::CommandCode),
            _ => TpmRc::Fmt0(TpmRcBase::CommandSize),
        })?;
        let cc = cmd.cc().map_err(|_| TpmRc::Fmt0(TpmRcBase::CommandCode))?;
        if locality > 4 {
            return Err(TpmRc::Warn(TpmRcBase::Locality));
        }
        if !matches!(self.power, Power::Started) && cc != TpmCc::Startup {
            return Err(TpmRc::Fmt0(TpmRcBase::Initialize));
        }
        let auth = self.authorize(cmd, cc)?;
        let response = self.run_command(cmd, cc, locality, auth.as_ref())?;
        let auth = auth
            .as_ref()
            .map(|auth| self.sessions.finish(auth))
            .transpose()?;
        Ok((response, auth))
    }

    fn startup(
        &mut self,
        request: TpmStartupCommand,
        locality: u8,
    ) -> Result<TpmStartupResponse, TpmRc> {
        if matches!(self.power, Power::Started) {
            return Err(TpmRc::Fmt0(TpmRcBase::Initialize));
        }
        if !matches!(locality, 0 | 3) {
            return Err(TpmRc::Warn(TpmRcBase::Locality));
        }
        if request.startup_type == TpmSu::State && !matches!(self.power, Power::Resume) {
            return Err(Self::VALUE);
        }
        self.objects.startup(request.startup_type)?;
        self.pcrs.startup(request.startup_type, locality);
        self.sessions = SessionStore::default();
        self.power = Power::Started;
        Ok(TpmStartupResponse::default())
    }

    fn run_command(
        &mut self,
        cmd: &TpmCommand,
        cc: TpmCc,
        locality: u8,
        auth: Option<&Authorization>,
    ) -> Result<TpmResponseValue, TpmRc> {
        match cc {
            TpmCc::Startup => self
                .startup(cmd.unmarshal().map_err(Self::parameter_error)?, locality)
                .map(TpmResponseValue::Startup),
            TpmCc::Shutdown => {
                let request = cmd
                    .unmarshal::<TpmShutdownCommand>()
                    .map_err(Self::parameter_error)?;
                self.power = if request.shutdown_type == TpmSu::State {
                    Power::Resume
                } else {
                    Power::Cold
                };
                Ok(TpmResponseValue::Shutdown(TpmShutdownResponse::default()))
            }
            TpmCc::SelfTest => {
                cmd.unmarshal::<TpmSelfTestCommand>()
                    .map_err(Self::parameter_error)?;
                Self::self_test()?;
                Ok(TpmResponseValue::SelfTest(TpmSelfTestResponse::default()))
            }
            TpmCc::GetCapability => {
                let request = cmd.unmarshal().map_err(|err| match err {
                    TpmError::UnexpectedEnd { offset: 4, .. } => {
                        Self::indexed(TpmRcBase::Insufficient, TpmRcIndex::Parameter(2))
                    }
                    TpmError::UnexpectedEnd { offset: 8, .. } => {
                        Self::indexed(TpmRcBase::Insufficient, TpmRcIndex::Parameter(3))
                    }
                    _ => Self::parameter_error(err),
                })?;
                self.capability(&request)
                    .map(TpmResponseValue::GetCapability)
            }
            TpmCc::GetRandom => Self::get_random(cmd.unmarshal().map_err(Self::parameter_error)?)
                .map(TpmResponseValue::GetRandom),
            TpmCc::PcrRead => self
                .pcrs
                .read(&cmd.unmarshal().map_err(Self::parameter_error)?)
                .map(TpmResponseValue::PcrRead),
            TpmCc::PcrExtend => self
                .pcrs
                .extend(&cmd.unmarshal().map_err(Self::parameter_error)?, locality)
                .map(TpmResponseValue::PcrExtend),
            TpmCc::PcrEvent => self
                .pcrs
                .event(&cmd.unmarshal().map_err(Self::parameter_error)?, locality)
                .map(TpmResponseValue::PcrEvent),
            TpmCc::PcrReset => self
                .pcrs
                .reset(cmd.unmarshal().map_err(Self::parameter_error)?, locality)
                .map(TpmResponseValue::PcrReset),
            TpmCc::StartAuthSession => self
                .sessions
                .start(&cmd.unmarshal().map_err(Self::parameter_error)?)
                .map(TpmResponseValue::StartAuthSession),
            TpmCc::PolicyPcr => self
                .sessions
                .policy_pcr(&cmd.unmarshal().map_err(Self::parameter_error)?, &self.pcrs)
                .map(TpmResponseValue::PolicyPcr),
            TpmCc::PolicyGetDigest => self
                .sessions
                .get_digest(&cmd.unmarshal().map_err(Self::parameter_error)?)
                .map(TpmResponseValue::PolicyGetDigest),
            TpmCc::FlushContext => {
                let request = cmd
                    .unmarshal::<TpmFlushContextCommand>()
                    .map_err(Self::parameter_error)?;
                if !self.sessions.flush(request.flush_handle.value()) {
                    self.objects.flush(request.flush_handle.value())?;
                }
                Ok(TpmResponseValue::FlushContext(
                    TpmFlushContextResponse::default(),
                ))
            }
            _ => self.object_command(cmd, cc, locality, auth),
        }
    }

    fn object_command(
        &mut self,
        cmd: &TpmCommand,
        cc: TpmCc,
        locality: u8,
        auth: Option<&Authorization>,
    ) -> Result<TpmResponseValue, TpmRc> {
        match cc {
            TpmCc::ContextSave => self
                .objects
                .save_context(cmd.unmarshal().map_err(Self::parameter_error)?)
                .map(TpmResponseValue::ContextSave),
            TpmCc::ContextLoad => self
                .objects
                .load_context(&cmd.unmarshal().map_err(Self::parameter_error)?)
                .map(TpmResponseValue::ContextLoad),
            TpmCc::Create => self
                .objects
                .create(
                    &cmd.unmarshal().map_err(Self::parameter_error)?,
                    &self.pcrs,
                    locality,
                )
                .map(TpmResponseValue::Create),
            TpmCc::Load => self
                .objects
                .load(cmd.unmarshal().map_err(Self::parameter_error)?)
                .map(TpmResponseValue::Load),
            TpmCc::Unseal => self
                .objects
                .unseal(
                    cmd.unmarshal().map_err(Self::parameter_error)?,
                    auth.ok_or(TpmRc::Fmt0(TpmRcBase::AuthMissing))?,
                )
                .map(TpmResponseValue::Unseal),
            TpmCc::CreatePrimary => self
                .objects
                .create_primary(
                    &cmd.unmarshal().map_err(Self::parameter_error)?,
                    &self.pcrs,
                    locality,
                )
                .map(TpmResponseValue::CreatePrimary),
            TpmCc::ReadPublic => self
                .objects
                .read_public(cmd.unmarshal().map_err(Self::parameter_error)?)
                .map(TpmResponseValue::ReadPublic),
            TpmCc::EvictControl => self
                .objects
                .evict_control(&cmd.unmarshal().map_err(Self::parameter_error)?)
                .map(TpmResponseValue::EvictControl),
            _ => Err(TpmRc::Fmt0(TpmRcBase::CommandCode)),
        }
    }

    fn get_random(request: TpmGetRandomCommand) -> Result<TpmGetRandomResponse, TpmRc> {
        let mut bytes = [0; Self::MAX_DIGEST_SIZE];
        let len = usize::from(request.bytes_requested.value()).min(bytes.len());
        rand::rand_bytes(&mut bytes[..len]).map_err(|_| Self::FAILURE)?;
        Ok(TpmGetRandomResponse {
            handles: [],
            random_bytes: Tpm2bDigest::try_from(&bytes[..len]).map_err(|_| Self::FAILURE)?,
        })
    }

    fn self_test() -> Result<(), TpmRc> {
        const SHA256_ABC: [u8; 32] = [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ];
        let digest =
            hash::hash(hash::MessageDigest::sha256(), b"abc").map_err(|_| Self::FAILURE)?;
        if digest.as_ref() != SHA256_ABC {
            return Err(Self::FAILURE);
        }
        rand::rand_bytes(&mut [0; Self::MAX_DIGEST_SIZE]).map_err(|_| Self::FAILURE)
    }
}
