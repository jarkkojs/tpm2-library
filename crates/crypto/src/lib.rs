// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

//! Compute TPM 2.0 Names, digests, HMACs, and derived keys with OpenSSL.
//!
//! [`TpmPublicTemplate`] describes the public area for creation or import.
//! Use the resulting object's public area with [`tpm_make_name`] to identify
//! the object independently of its handle.
//!
//! [`TpmHash::digest_into`] hashes slices in order. [`TpmHash::hmac_verify`]
//! checks a tag over the same sequence of bytes. [`TpmHash::kdfa_into`] and
//! [`TpmHash::kdfe_into`] take a bit count and return the number of bytes
//! written. None of these operations opens a TPM.

#![deny(clippy::all)]
#![deny(clippy::pedantic)]

mod ecc;
mod error;
mod hash;
mod rsa;
mod template;

pub use ecc::{TpmEccExternalKey, TpmEllipticCurve};
pub use error::{TpmCryptoError, TpmPublicAreaField};
pub use hash::{TpmHash, TpmHasher};
pub use rsa::TpmRsaExternalKey;
pub use template::TpmPublicTemplate;

/// `KDFa`/`KDFe` label for the outer wrapping seed of a `TPM2_Duplicate` /
/// `TPM2_Import` exchange. Used internally by this crate; exported for callers
/// assembling those command flows.
pub const KDF_LABEL_DUPLICATE: &[u8] = b"DUPLICATE";

/// `KDFa` label for the HMAC integrity key protecting a duplication blob.
/// Exported for callers assembling `TPM2_Import` / `TPM2_Duplicate` flows.
pub const KDF_LABEL_INTEGRITY: &[u8] = b"INTEGRITY";

/// `KDFa` label for the symmetric storage key wrapping a child object's
/// sensitive area. Exported for callers assembling `TPM2_Import` /
/// `TPM2_Duplicate` flows.
pub const KDF_LABEL_STORAGE: &[u8] = b"STORAGE";

/// Trait for cryptographic public keys.
pub trait TpmExternalKey
where
    Self: Sized,
{
    /// TPM buffer type holding the sensitive private component.
    type Sensitive;

    /// Parses a DER-encoded private key.
    ///
    /// Returns the public key structure and the sensitive private component.
    ///
    /// # Errors
    ///
    /// Returns [`Openssl`](crate::TpmCryptoError::Openssl) when libcrypto fails.
    fn from_der(bytes: &[u8]) -> Result<(Self, Self::Sensitive), TpmCryptoError>;

    /// Builds the public area using the template's object attributes,
    /// Name algorithm, and symmetric parameters.
    fn to_public(&self, template: &TpmPublicTemplate) -> tpm2_protocol::data::TpmtPublic;

    /// Generates a seed and its encrypted form (`inSymSeed`) for `TPM2_Import`.
    ///
    /// # Errors
    ///
    /// Returns [`TpmCryptoError::Marshal`] or [`TpmCryptoError::Unmarshal`]
    /// if a TPM value cannot be encoded or decoded, or
    /// [`TpmCryptoError::Openssl`] if a cryptographic operation fails.
    fn to_seed(
        &self,
        name_alg: TpmHash,
    ) -> Result<
        (
            tpm2_protocol::data::Tpm2bDigest,
            tpm2_protocol::data::Tpm2bEncryptedSecret,
        ),
        TpmCryptoError,
    >;
}

fn private_component<const N: usize>(
    value: &openssl::bn::BigNumRef,
) -> Result<tpm2_protocol::basic::TpmBuffer<N>, TpmCryptoError> {
    let bytes = zeroize::Zeroizing::new(value.to_vec());
    bytes
        .as_slice()
        .try_into()
        .map_err(|_| TpmCryptoError::InvalidPrivateKeySize {
            len: bytes.len(),
            max: N,
        })
}

/// Computes an object's Name from its public area.
///
/// The Name consists of the big-endian hash algorithm identifier followed
/// by the digest of the marshaled public area.
///
/// # Errors
///
/// Returns [`TpmCryptoError::InvalidHash`] for an unsupported Name algorithm,
/// [`TpmCryptoError::Marshal`] if the public area cannot be encoded,
/// [`TpmCryptoError::Openssl`] if hashing fails, or
/// [`TpmCryptoError::Unmarshal`] if the result does not fit in a Name.
pub fn tpm_make_name(
    public: &tpm2_protocol::data::TpmtPublic,
) -> Result<tpm2_protocol::data::Tpm2bName, TpmCryptoError> {
    use tpm2_protocol::{TpmMarshal, TpmSized};

    let name_alg = TpmHash::try_from(public.name_alg)?;
    let alg_bytes = public.name_alg.value().to_be_bytes();

    let mut public_bytes = [0u8; tpm2_protocol::data::TpmtPublic::SIZE];
    let len = {
        let mut writer = tpm2_protocol::TpmWriter::new(&mut public_bytes);
        public
            .marshal(&mut writer)
            .map_err(TpmCryptoError::Marshal)?;
        writer.len()
    };

    let mut digest = [0u8; tpm2_protocol::constant::MAX_DIGEST_SIZE];
    let digest_len = name_alg.digest_into(&[&public_bytes[..len]], &mut digest)?;

    let mut final_buf = [0u8; tpm2_protocol::constant::MAX_DIGEST_SIZE + 2];
    final_buf[..2].copy_from_slice(&alg_bytes);
    final_buf[2..2 + digest_len].copy_from_slice(&digest[..digest_len]);

    tpm2_protocol::data::Tpm2bName::try_from(&final_buf[..2 + digest_len])
        .map_err(TpmCryptoError::Unmarshal)
}
