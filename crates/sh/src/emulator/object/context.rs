// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::{Emulator, Object, ObjectStore, Primary, wrapping::WrappingKey};
use crate::io::write_object;
use std::rc::Rc;
use tpm2_protocol::{
    TpmSized, TpmUnmarshal,
    constant::MAX_BUFFER_SIZE,
    data::{Tpm2b, Tpm2bPublic, TpmRc, TpmRcBase, TpmsContext},
    frame::{
        TpmContextLoadCommand, TpmContextLoadResponse, TpmContextSaveCommand,
        TpmContextSaveResponse,
    },
};

impl Object {
    pub(super) fn payload(&self) -> Result<Vec<u8>, TpmRc> {
        match self {
            Self::Primary(primary) => {
                write_object(&primary.public()?.out_public).map_err(|_| Emulator::FAILURE)
            }
            Self::Sealed(child) => {
                let mut payload =
                    write_object(&child.public.out_public).map_err(|_| Emulator::FAILURE)?;
                payload.extend_from_slice(&child.private);
                Ok(payload)
            }
        }
    }

    pub(super) fn restore(primary: &Rc<Primary>, payload: &[u8]) -> Result<Self, TpmRc> {
        let (public, private) =
            Tpm2bPublic::unmarshal(payload).map_err(|_| WrappingKey::INTEGRITY)?;
        if private.is_empty() {
            if public != primary.public()?.out_public {
                return Err(WrappingKey::INTEGRITY);
            }
            Ok(Self::Primary(Rc::clone(primary)))
        } else {
            Ok(Self::Sealed(Rc::new(primary.load(public, private)?)))
        }
    }
}
impl ObjectStore {
    fn context_binding(context: &TpmsContext) -> [u8; 16] {
        let mut binding = [0; 16];
        binding[..8].copy_from_slice(&context.sequence.value().to_be_bytes());
        binding[8..12].copy_from_slice(&context.saved_handle.value().to_be_bytes());
        binding[12..].copy_from_slice(&context.hierarchy.value().to_be_bytes());
        binding
    }

    pub(in crate::emulator) fn save_context(
        &mut self,
        request: TpmContextSaveCommand,
    ) -> Result<TpmContextSaveResponse, TpmRc> {
        let object = self
            .transient
            .get(&request.handles[0].value())
            .ok_or(TpmRc::Warn(TpmRcBase::ReferenceH0))?;
        let sequence = self
            .sequence
            .checked_add(1)
            .ok_or(TpmRc::Fmt0(TpmRcBase::TooManyContexts))?;
        let mut context = TpmsContext {
            sequence: sequence.into(),
            saved_handle: Self::TRANSIENT_BASE.into(),
            hierarchy: object.hierarchy(),
            context_blob: Tpm2b::default(),
        };
        let payload = object.payload()?;
        let binding = Self::context_binding(&context);
        let wrapped = WrappingKey::derive(self.context_seed.as_ref(), &binding)?.wrap(&payload)?;
        context.context_blob =
            Tpm2b::try_from(wrapped.as_slice()).map_err(|_| Emulator::FAILURE)?;
        if context.len() > MAX_BUFFER_SIZE {
            return Err(Emulator::FAILURE);
        }
        self.sequence = sequence;
        Ok(TpmContextSaveResponse {
            handles: [],
            context,
        })
    }

    pub(in crate::emulator) fn load_context(
        &mut self,
        request: &TpmContextLoadCommand,
    ) -> Result<TpmContextLoadResponse, TpmRc> {
        let context = &request.context;
        if context.len() > MAX_BUFFER_SIZE {
            return Err(Emulator::SIZE);
        }
        let binding = Self::context_binding(context);
        let payload = WrappingKey::derive(self.context_seed.as_ref(), &binding)?
            .unwrap(&context.context_blob)?;
        let primary = self
            .primaries
            .get(&context.hierarchy)
            .ok_or(WrappingKey::INTEGRITY)?;
        let handle = self.vacant_handle()?;
        let object = Object::restore(primary, &payload)?;
        self.transient.insert(handle, object);
        Ok(TpmContextLoadResponse {
            handles: [handle.into()],
        })
    }
}
