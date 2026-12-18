// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

//! Read and write ASN.1 [TPMKey] files without opening a TPM.
//!
//! [`TpmKeyFile::from_pem`] reads a `TSS2 PRIVATE KEY` block. Use
//! [`TpmKeyFile::from_der`] for binary input. [`TpmKeyFile::kind`] identifies
//! the object type. [`TpmKeyFile::public`] and [`TpmKeyFile::private`] borrow
//! the encoded TPM values, including their two-byte lengths.
//!
//! Construct a file from typed areas with [`TpmKeyFile::from_parts`]. Attach
//! the main policy with [`TpmKeyFile::with_owned_policy`] and alternatives
//! with [`TpmKeyFile::with_auth_policy`]. Preserve branch order when encoding
//! the digest list for `TPM2_PolicyOR`.
//!
//! # Policy command bodies
//!
//! A [`TpmKeyPolicyCommand`] stores the command code separately from the body.
//! The body normally contains just the command parameters, without a frame
//! header, handles, or authorization area. `TPM2_PolicyAuthValue`,
//! `TPM2_PolicyPassword`, `TPM2_PolicyGetDigest`, and
//! `TPM2_PolicyPhysicalPresence` have empty bodies.
//!
//! Two commands use TPMKey-specific field sequences:
//!
//! - `TPM2_PolicyAuthorize`: `TPM2B_PUBLIC`, `TPM2B_DIGEST`, `TPMT_SIGNATURE`.
//! - `TPM2_PolicySecret`: `TPM_HANDLE`, `TPM2B_NAME`, `TPM2B_DIGEST`.
//!
//! [TPMKey]: https://www.hansenpartnership.com/draft-bottomley-tpm2-keys.html

#![deny(clippy::all)]
#![deny(clippy::pedantic)]
#![allow(clippy::no_effect_underscore_binding)]

mod asn1;
mod error;
mod policy;

pub use error::*;
pub use policy::*;

use crate::asn1::{TpmAuthPolicyAsn1, TpmKeyAsn1, TpmKeyCommandAsn1};
use pem::{EncodeConfig, LineEnding, Pem};
use rasn::types::{OctetString, Utf8String};

/// `id-loadablekey` OID `2.23.133.10.1.3`: a key to be loaded with `TPM2_Load`.
pub const OID_LOADABLE_KEY: rasn::prelude::ObjectIdentifier =
    rasn::prelude::ObjectIdentifier::new_unchecked(std::borrow::Cow::Borrowed(&[
        2, 23, 133, 10, 1, 3,
    ]));
/// `id-importablekey` OID `2.23.133.10.1.4`: a key to be loaded with `TPM2_Import`.
pub const OID_IMPORTABLE_KEY: rasn::prelude::ObjectIdentifier =
    rasn::prelude::ObjectIdentifier::new_unchecked(std::borrow::Cow::Borrowed(&[
        2, 23, 133, 10, 1, 4,
    ]));
/// `id-sealedkey` OID `2.23.133.10.1.5`: data to be extracted with `TPM2_Unseal`.
pub const OID_SEALED_DATA: rasn::prelude::ObjectIdentifier =
    rasn::prelude::ObjectIdentifier::new_unchecked(std::borrow::Cow::Borrowed(&[
        2, 23, 133, 10, 1, 5,
    ]));

use std::fmt;
use tpm2_protocol::{
    TpmError, TpmMarshal, TpmSized, TpmWriter,
    basic::{Tpm2b, TpmHandle},
    constant::{MAX_PRIVATE_SIZE, MAX_RSA_KEY_BYTES, TPM_MAX_COMMAND_SIZE},
    data::{Tpm2bEncryptedSecret, Tpm2bPrivate, Tpm2bPublic, Tpm2bPublicWire, TpmAlgId, TpmHt},
};
use zeroize::{Zeroize, Zeroizing};

/// The type of the TPM key as defined by the OID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TpmKeyType {
    /// `id-loadablekey`: Key to be loaded with `TPM2_Load`.
    Loadable,
    /// `id-importablekey`: Key to be loaded with `TPM2_Import`.
    Importable,
    /// `id-sealedkey`: Data to be extracted with `TPM2_Unseal`.
    SealedData,
}

impl TpmKeyType {
    fn validate_algorithm(self, alg: TpmAlgId) -> Result<(), TpmKeyError> {
        match alg {
            TpmAlgId::KeyedHash => Ok(()),
            TpmAlgId::Rsa | TpmAlgId::Ecc if self != Self::SealedData => Ok(()),
            _ => Err(TpmKeyError::InvalidKeyAlgorithm(self, alg)),
        }
    }
}

/// The infallible builder reports field errors when the file is encoded.
#[derive(Clone, PartialEq, Eq)]
enum EncodedField {
    Bytes(Zeroizing<Vec<u8>>),
    Failed(Box<TpmError>),
}

impl fmt::Debug for EncodedField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bytes(bytes) => write!(f, "[{} bytes]", bytes.len()),
            Self::Failed(error) => f.debug_tuple("Failed").field(error).finish(),
        }
    }
}

impl EncodedField {
    fn marshal<T: TpmMarshal + TpmSized>(obj: &T) -> Self {
        let mut buf = Zeroizing::new(vec![0; obj.len().min(TPM_MAX_COMMAND_SIZE)]);
        let mut writer = TpmWriter::new(&mut buf);
        if let Err(error) = obj.marshal(&mut writer) {
            return Self::Failed(Box::new(error));
        }
        let len = writer.len();
        buf.truncate(len);
        Self::Bytes(buf)
    }

    fn checked(&self) -> Result<&[u8], TpmKeyError> {
        match self {
            Self::Bytes(bytes) => Ok(bytes),
            Self::Failed(error) => Err(TpmKeyError::Marshal(**error)),
        }
    }

    fn bytes(&self) -> &[u8] {
        match self {
            Self::Bytes(bytes) => bytes,
            Self::Failed(_) => &[],
        }
    }

    fn replace(&mut self, bytes: &[u8]) {
        match self {
            Self::Bytes(buf) => {
                buf.zeroize();
                buf.extend_from_slice(bytes);
            }
            Self::Failed(_) => *self = Self::Bytes(Zeroizing::new(bytes.to_vec())),
        }
    }
}

/// High-level runtime representation of a TPM key.
///
/// [`Self::from_parts`] reports encoding errors immediately. The infallible
/// builder retains a failed field's error until the field is replaced. Its
/// byte accessor returns an empty slice, and [`Self::to_der`] and
/// [`Self::to_pem`] return the error instead of writing an incomplete key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TpmKeyFile {
    kind: TpmKeyType,
    empty_auth: bool,
    policy: Vec<TpmKeyPolicyCommand>,
    secret: Option<EncodedField>,
    auth_policy: Option<Vec<TpmKeyAuthPolicy>>,
    description: Option<String>,
    public: EncodedField,
    private: EncodedField,
    public_alg: TpmAlgId,
    parent: TpmHandle,
    rsa_parent: bool,
}

fn tpm_public_alg(buf: &[u8]) -> tpm2_protocol::TpmResult<TpmAlgId> {
    Ok(Tpm2bPublicWire::cast(buf)?.inner()?.object_type)
}

fn tpm_private(buf: &[u8]) -> tpm2_protocol::TpmResult<()> {
    Tpm2b::<MAX_PRIVATE_SIZE>::validate(buf)
}

/// Validates the `secret` field against the key type.
///
/// Section 3.1.4 of the TPMKEY draft requires `secret` for `id-importablekey`,
/// forbids it for `id-loadablekey`, and permits it for `id-sealedkey`, where its
/// presence marks the object as importable.
///
/// `secret` stores a fully marshaled `TPM2B_ENCRYPTED_SECRET`: a two-byte
/// big-endian size prefix followed by a nonempty payload.
fn tpm_validate_secret(kind: TpmKeyType, secret: Option<&[u8]>) -> Result<(), TpmKeyError> {
    match (kind, secret) {
        (TpmKeyType::Loadable, Some(_)) => Err(TpmKeyError::UnexpectedSecret),
        (TpmKeyType::Importable, None) => Err(TpmKeyError::MissingSecret),
        (_, None) => Ok(()),
        (_, Some(bytes)) => match Tpm2b::<MAX_RSA_KEY_BYTES>::cast(bytes) {
            Ok(seed) if !seed.is_empty() => Ok(()),
            _ => Err(TpmKeyError::InvalidSecret),
        },
    }
}

impl Default for TpmKeyFile {
    fn default() -> Self {
        Self::new()
    }
}

impl TpmKeyFile {
    /// Creates an empty loadable key. Prefer [`Self::from_parts`] for new keys.
    #[must_use]
    pub fn new() -> Self {
        Self::from_fields(
            TpmKeyType::Loadable,
            TpmHandle::from(0),
            &Tpm2bPublic::default(),
            &Tpm2bPrivate::default(),
            None,
        )
    }

    /// Constructs a key from its TPM areas and optional encrypted import seed.
    ///
    /// # Errors
    ///
    /// Returns [`TpmKeyError::Marshal`] if a field cannot be encoded, or a
    /// validation error if the algorithm or seed does not match `kind`.
    pub fn from_parts(
        kind: TpmKeyType,
        parent: TpmHandle,
        public: &Tpm2bPublic,
        private: &Tpm2bPrivate,
        secret: Option<&Tpm2bEncryptedSecret>,
    ) -> Result<Self, TpmKeyError> {
        let key = Self::from_fields(kind, parent, public, private, secret);
        key.validate_fields()?;
        Ok(key)
    }

    fn from_fields(
        kind: TpmKeyType,
        parent: TpmHandle,
        public: &Tpm2bPublic,
        private: &Tpm2bPrivate,
        secret: Option<&Tpm2bEncryptedSecret>,
    ) -> Self {
        Self {
            kind,
            parent,
            public_alg: public.inner.object_type,
            public: EncodedField::marshal(public),
            private: EncodedField::marshal(private),
            secret: secret.map(EncodedField::marshal),
            empty_auth: false,
            policy: Vec::new(),
            auth_policy: None,
            description: None,
            rsa_parent: false,
        }
    }

    fn validate_fields(&self) -> Result<(), TpmKeyError> {
        self.public.checked()?;
        self.private.checked()?;
        self.kind.validate_algorithm(self.public_alg)?;
        tpm_validate_secret(
            self.kind,
            self.secret
                .as_ref()
                .map(EncodedField::checked)
                .transpose()?,
        )
    }

    /// Sets the key type used to select the ASN.1 object identifier.
    #[must_use]
    pub fn with_kind(mut self, kind: TpmKeyType) -> Self {
        self.kind = kind;
        self
    }

    /// Marshals the public area and records its object type.
    #[must_use]
    #[allow(clippy::needless_pass_by_value)]
    pub fn with_public(mut self, public: Tpm2bPublic) -> Self {
        self.public_alg = public.inner.object_type;
        self.public = EncodedField::marshal(&public);
        self
    }

    /// Marshals the private area for storage in the file.
    #[must_use]
    pub fn with_private(mut self, private: Tpm2bPrivate) -> Self {
        self.private = EncodedField::marshal(&private);
        self
    }

    /// Sets the public area from a marshaled `TPM2B_PUBLIC`.
    ///
    /// # Errors
    ///
    /// Returns [`Unmarshal`](TpmKeyError::Unmarshal) when `public` is not a
    /// valid `TPM2B_PUBLIC` envelope or its object type is invalid.
    pub fn with_public_bytes(mut self, public: &[u8]) -> Result<Self, TpmKeyError> {
        self.public_alg = tpm_public_alg(public).map_err(TpmKeyError::Unmarshal)?;
        self.public.replace(public);
        Ok(self)
    }

    /// Sets the private area from a marshaled `TPM2B_PRIVATE`.
    ///
    /// # Errors
    ///
    /// Returns [`Unmarshal`](TpmKeyError::Unmarshal) when `private` is not a
    /// valid `TPM2B_PRIVATE` envelope.
    pub fn with_private_bytes(mut self, private: &[u8]) -> Result<Self, TpmKeyError> {
        tpm_private(private).map_err(TpmKeyError::Unmarshal)?;
        self.private.replace(private);
        Ok(self)
    }

    /// Records whether the object has an empty authorization value.
    #[must_use]
    pub fn with_empty_auth(mut self, empty_auth: bool) -> Self {
        self.empty_auth = empty_auth;
        self
    }

    /// Replaces the policy with a copy of the supplied commands.
    #[must_use]
    pub fn with_policy(mut self, policy: &[TpmKeyPolicyCommand]) -> Self {
        policy.clone_into(&mut self.policy);
        self
    }

    /// Takes ownership of the policy commands and their encoded bodies.
    #[must_use]
    pub fn with_owned_policy(mut self, policy: Vec<TpmKeyPolicyCommand>) -> Self {
        self.policy = policy;
        self
    }

    /// Sets the `secret` field, storing it as a fully marshaled
    /// `TPM2B_ENCRYPTED_SECRET` (two-byte size prefix followed by the payload)
    /// as required by section 3.1.4 of the TPMKEY draft.
    #[must_use]
    pub fn with_secret(mut self, secret: &Tpm2bEncryptedSecret) -> Self {
        self.secret = Some(EncodedField::marshal(secret));
        self
    }

    /// Sets the `authPolicy` entries or removes the field for an empty list.
    #[must_use]
    pub fn with_auth_policy(mut self, auth_policy: Vec<TpmKeyAuthPolicy>) -> Self {
        self.auth_policy = if auth_policy.is_empty() {
            None
        } else {
            Some(auth_policy)
        };
        self
    }

    /// Sets the description or removes the field for an empty string.
    #[must_use]
    pub fn with_description(mut self, description: String) -> Self {
        self.description = if description.is_empty() {
            None
        } else {
            Some(description)
        };
        self
    }

    /// Sets the handle of the parent object or hierarchy.
    #[must_use]
    pub fn with_parent(mut self, parent: TpmHandle) -> Self {
        self.parent = parent;
        self
    }

    /// Records whether the parent uses RSA.
    #[must_use]
    pub fn with_rsa_parent(mut self, rsa_parent: bool) -> Self {
        self.rsa_parent = rsa_parent;
        self
    }

    /// Returns the key type represented by the ASN.1 object identifier.
    #[must_use]
    pub fn kind(&self) -> TpmKeyType {
        self.kind
    }

    /// Returns `true` if the file marks the authorization value as empty.
    #[must_use]
    pub fn empty_auth(&self) -> bool {
        self.empty_auth
    }

    /// Borrows the policy commands in file order.
    #[must_use]
    pub fn policy(&self) -> &Vec<TpmKeyPolicyCommand> {
        &self.policy
    }

    /// Returns the marshaled `TPM2B_ENCRYPTED_SECRET` stored in the `secret`
    /// field, or an empty slice when the field is absent.
    #[must_use]
    pub fn secret(&self) -> &[u8] {
        self.secret.as_ref().map_or(&[], EncodedField::bytes)
    }

    /// Borrows the optional `authPolicy` entries.
    #[must_use]
    pub fn auth_policy(&self) -> &Option<Vec<TpmKeyAuthPolicy>> {
        &self.auth_policy
    }

    /// Removes and returns the `authPolicy` entries without copying them.
    pub fn take_auth_policy(&mut self) -> Option<Vec<TpmKeyAuthPolicy>> {
        self.auth_policy.take()
    }

    /// Borrows the optional key description.
    #[must_use]
    pub fn description(&self) -> &Option<String> {
        &self.description
    }

    /// Returns `true` if the file specifies an RSA parent.
    #[must_use]
    pub fn rsa_parent(&self) -> bool {
        self.rsa_parent
    }

    /// Returns the handle of the parent object or hierarchy.
    #[must_use]
    pub fn parent(&self) -> TpmHandle {
        self.parent
    }

    /// Borrows the marshaled `TPM2B_PUBLIC`, including its size prefix.
    #[must_use]
    pub fn public(&self) -> &[u8] {
        self.public.bytes()
    }

    /// Borrows the marshaled `TPM2B_PRIVATE`, including its size prefix.
    #[must_use]
    pub fn private(&self) -> &[u8] {
        self.private.bytes()
    }

    /// Returns the object type from the public area.
    #[must_use]
    pub const fn public_alg(&self) -> TpmAlgId {
        self.public_alg
    }

    /// Encodes the key as a PEM string.
    ///
    /// # Errors
    ///
    /// Returns [`TpmKeyError::Marshal`] for a failed builder operation or
    /// [`TpmKeyError::InvalidKeyAlgorithm`] for a mismatched public area.
    /// Returns [`Asn1Encode`](TpmKeyError::Asn1Encode) when ASN.1
    /// DER encoding fails.
    /// Returns [`MissingSecret`](TpmKeyError::MissingSecret),
    /// [`UnexpectedSecret`](TpmKeyError::UnexpectedSecret), or
    /// [`InvalidSecret`](TpmKeyError::InvalidSecret) when `secret` does not
    /// satisfy the constraints for this key type.
    /// Returns [`InvalidCc`](TpmKeyError::InvalidCc) when a policy item uses a
    /// non-policy TPM command code.
    pub fn to_pem(&self) -> Result<String, TpmKeyError> {
        let der = self.to_der()?;
        let pem = Pem::new("TSS2 PRIVATE KEY", der);
        let cfg = EncodeConfig::new().set_line_ending(LineEnding::LF);
        let encoded = pem::encode_config(&pem, cfg);
        pem.into_contents().zeroize();
        Ok(encoded)
    }

    /// Decodes a PEM-encoded `TPMKey` file.
    ///
    /// # Errors
    ///
    /// Returns [`Pem`](TpmKeyError::Pem) when PEM
    /// parsing fails.
    /// Returns [`InvalidPemTag`](TpmKeyError::InvalidPemTag) when the PEM tag is
    /// not `TSS2 PRIVATE KEY`.
    /// Returns [`Asn1Decode`](TpmKeyError::Asn1Decode) when ASN.1
    /// DER decoding fails.
    /// Returns [`Unmarshal`](TpmKeyError::Unmarshal) when the embedded
    /// `TPM2B_PUBLIC` or `TPM2B_PRIVATE` is malformed.
    /// Returns [`InvalidOid`](TpmKeyError::InvalidOid) when the ASN.1 OID is not a
    /// recognized TPM key type.
    /// Returns [`InvalidKeyAlgorithm`](TpmKeyError::InvalidKeyAlgorithm) when the
    /// OID and inner public key algorithm mismatch.
    /// Returns [`MissingSecret`](TpmKeyError::MissingSecret),
    /// [`UnexpectedSecret`](TpmKeyError::UnexpectedSecret), or
    /// [`InvalidSecret`](TpmKeyError::InvalidSecret) when `secret` does not
    /// satisfy the constraints for the key type named by the OID.
    /// Returns [`InvalidCc`](TpmKeyError::InvalidCc) when a policy item uses an
    /// unknown or non-policy TPM command code.
    pub fn from_pem(pem_bytes: &[u8]) -> Result<Self, TpmKeyError> {
        let pem = pem::parse(pem_bytes).map_err(TpmKeyError::Pem)?;
        let result = if pem.tag() == "TSS2 PRIVATE KEY" {
            Self::from_der(pem.contents())
        } else {
            Err(TpmKeyError::InvalidPemTag(pem.tag().to_string()))
        };
        pem.into_contents().zeroize();
        result
    }

    /// Encodes the key as DER bytes.
    ///
    /// # Errors
    ///
    /// Returns [`TpmKeyError::Marshal`] for a failed builder operation or
    /// [`TpmKeyError::InvalidKeyAlgorithm`] for a mismatched public area.
    /// Returns [`Asn1Encode`](TpmKeyError::Asn1Encode) when ASN.1
    /// DER encoding fails.
    /// Returns [`MissingSecret`](TpmKeyError::MissingSecret),
    /// [`UnexpectedSecret`](TpmKeyError::UnexpectedSecret), or
    /// [`InvalidSecret`](TpmKeyError::InvalidSecret) when `secret` does not
    /// satisfy the constraints for this key type.
    /// Returns [`InvalidCc`](TpmKeyError::InvalidCc) when a policy item uses a
    /// non-policy TPM command code.
    /// Returns [`InvalidParent`](TpmKeyError::InvalidParent) when `rsaParent`
    /// is set for a non-permanent parent handle.
    pub fn to_der(&self) -> Result<Vec<u8>, TpmKeyError> {
        self.validate_fields()?;

        if self.rsa_parent && TpmHt::from_handle(self.parent.value()) != Some(TpmHt::Permanent) {
            return Err(TpmKeyError::InvalidParent(self.parent.value()));
        }

        let branches = self.auth_policy.iter().flatten();
        for command in self
            .policy
            .iter()
            .chain(branches.flat_map(TpmKeyAuthPolicy::policy))
        {
            if !tpm_is_policy_cc(command.cc()) {
                return Err(TpmKeyError::InvalidCc(command.cc() as u32));
            }
        }

        let asn1 = self.to_asn1();
        rasn::der::encode(&asn1).map_err(TpmKeyError::Asn1Encode)
    }

    /// Decodes a DER-encoded `TPMKey` file.
    ///
    /// # Errors
    ///
    /// Returns [`Asn1Decode`](TpmKeyError::Asn1Decode) when ASN.1
    /// DER decoding fails.
    /// Returns [`Unmarshal`](TpmKeyError::Unmarshal) when the embedded
    /// `TPM2B_PUBLIC` or `TPM2B_PRIVATE` is malformed.
    /// Returns [`InvalidOid`](TpmKeyError::InvalidOid) when the ASN.1 OID is not a
    /// recognized TPM key type.
    /// Returns [`InvalidKeyAlgorithm`](TpmKeyError::InvalidKeyAlgorithm) when the
    /// OID and inner public key algorithm mismatch.
    /// Returns [`MissingSecret`](TpmKeyError::MissingSecret),
    /// [`UnexpectedSecret`](TpmKeyError::UnexpectedSecret), or
    /// [`InvalidSecret`](TpmKeyError::InvalidSecret) when `secret` does not
    /// satisfy the constraints for the key type named by the OID.
    /// Returns [`InvalidCc`](TpmKeyError::InvalidCc) when a policy item uses an
    /// unknown or non-policy TPM command code.
    /// Returns [`InvalidParent`](TpmKeyError::InvalidParent) when `rsaParent`
    /// is set for a non-permanent parent handle.
    pub fn from_der(der_bytes: &[u8]) -> Result<Self, TpmKeyError> {
        let asn1: TpmKeyAsn1 = rasn::ber::decode(der_bytes).map_err(TpmKeyError::Asn1Decode)?;
        Self::from_asn1(asn1)
    }

    fn to_asn1(&self) -> TpmKeyAsn1 {
        let policy = if self.policy.is_empty() {
            None
        } else {
            Some(self.policy.iter().map(TpmKeyCommandAsn1::from).collect())
        };

        let auth_policy_asn1 = self
            .auth_policy
            .as_ref()
            .map(|list| list.iter().map(TpmAuthPolicyAsn1::from).collect::<Vec<_>>());

        let oid = match self.kind {
            TpmKeyType::Loadable => OID_LOADABLE_KEY,
            TpmKeyType::Importable => OID_IMPORTABLE_KEY,
            TpmKeyType::SealedData => OID_SEALED_DATA,
        };

        let empty_auth = self.empty_auth.then_some(true);
        let rsa_parent = self.rsa_parent.then_some(true);
        let secret = self
            .secret
            .as_ref()
            .map(|field| OctetString::from_slice(field.bytes()));

        TpmKeyAsn1 {
            key_type: oid,
            empty_auth,
            policy,
            secret,
            auth_policy: auth_policy_asn1,
            description: self.description.as_deref().map(Utf8String::from),
            rsa_parent,
            parent: self.parent.into(),
            pubkey: OctetString::from_slice(self.public()),
            privkey: OctetString::from_slice(self.private()),
        }
    }

    fn from_asn1(asn1: TpmKeyAsn1) -> Result<Self, TpmKeyError> {
        let public_alg = tpm_public_alg(&asn1.pubkey).map_err(TpmKeyError::Unmarshal)?;
        tpm_private(&asn1.privkey).map_err(TpmKeyError::Unmarshal)?;

        let kind = if asn1.key_type == OID_LOADABLE_KEY {
            TpmKeyType::Loadable
        } else if asn1.key_type == OID_IMPORTABLE_KEY {
            TpmKeyType::Importable
        } else if asn1.key_type == OID_SEALED_DATA {
            TpmKeyType::SealedData
        } else {
            return Err(TpmKeyError::InvalidOid(asn1.key_type));
        };
        kind.validate_algorithm(public_alg)?;

        if asn1.rsa_parent == Some(true)
            && TpmHt::from_handle(asn1.parent) != Some(TpmHt::Permanent)
        {
            return Err(TpmKeyError::InvalidParent(asn1.parent));
        }

        tpm_validate_secret(kind, asn1.secret.as_deref())?;
        let secret = asn1
            .secret
            .map(|bytes| EncodedField::Bytes(Zeroizing::new(bytes.to_vec())));

        let policy = asn1
            .policy
            .unwrap_or_default()
            .iter()
            .map(TpmKeyPolicyCommand::try_from)
            .collect::<Result<_, _>>()?;

        let auth_policy = asn1
            .auth_policy
            .map(|branches| {
                branches
                    .into_iter()
                    .map(TpmKeyAuthPolicy::try_from)
                    .collect::<Result<Vec<_>, _>>()
            })
            .transpose()?;

        let empty_auth = asn1.empty_auth.unwrap_or_default();
        let rsa_parent = asn1.rsa_parent.unwrap_or_default();

        Ok(Self {
            kind,
            public: EncodedField::Bytes(Zeroizing::new(asn1.pubkey.to_vec())),
            private: EncodedField::Bytes(Zeroizing::new(asn1.privkey.to_vec())),
            public_alg,
            parent: TpmHandle::new(asn1.parent),
            empty_auth,
            policy,
            auth_policy,
            secret,
            description: asn1.description,
            rsa_parent,
        })
    }
}

impl TryFrom<TpmAuthPolicyAsn1> for TpmKeyAuthPolicy {
    type Error = TpmKeyError;

    fn try_from(val: TpmAuthPolicyAsn1) -> Result<Self, Self::Error> {
        let cmds = val
            .policy
            .iter()
            .map(TpmKeyPolicyCommand::try_from)
            .collect::<Result<Vec<_>, _>>()?;

        Ok(TpmKeyAuthPolicy::new(val.name, cmds))
    }
}

impl TryFrom<&[TpmKeyCommandAsn1]> for TpmKeyAuthPolicy {
    type Error = TpmKeyError;

    fn try_from(cmds: &[TpmKeyCommandAsn1]) -> Result<Self, Self::Error> {
        let cmds = cmds
            .iter()
            .map(TpmKeyPolicyCommand::try_from)
            .collect::<Result<Vec<_>, _>>()?;

        Ok(TpmKeyAuthPolicy::new(None, cmds))
    }
}

impl From<&TpmKeyAuthPolicy> for TpmAuthPolicyAsn1 {
    fn from(p: &TpmKeyAuthPolicy) -> Self {
        Self {
            name: p.name().as_deref().map(Utf8String::from),
            policy: p.policy().iter().map(TpmKeyCommandAsn1::from).collect(),
        }
    }
}

impl From<&TpmKeyAuthPolicy> for Vec<TpmKeyCommandAsn1> {
    fn from(p: &TpmKeyAuthPolicy) -> Self {
        p.policy().iter().map(TpmKeyCommandAsn1::from).collect()
    }
}
