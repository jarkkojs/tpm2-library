# tpm2-crypto

`tpm2-crypto` computes TPM 2.0 object Names, hashes, HMACs and session keys
with OpenSSL, without a TPM.

## Digest input and output

`TpmHash` hashes buffers in order without separators or length fields.

```rust
use tpm2_crypto::{TpmCryptoError, TpmHash};

fn main() -> Result<(), TpmCryptoError> {
    let hash = TpmHash::Sha256;
    let digest = hash.digest_tpm2b(&[b"abc"])?;
    let mut bytes = [0; 32];
    let n = hash.digest_into(&[b"a", b"bc"], &mut bytes)?;
    assert_eq!(digest.as_ref(), &bytes[..n]);
    Ok(())
}
```

`digest_into` returns the number of bytes written. `digest_tpm2b` returns a
`Tpm2bDigest` and `digest` returns a `Vec<u8>`.

## Identify an object

`tpm_make_name` prepends the two-byte `nameAlg` identifier to the hash of
the marshaled `TPMT_PUBLIC`. The hash excludes the `TPM2B_PUBLIC` length.
A SHA-256 Name is 34 bytes.

A reload may reassign a handle. Before authorization, compare the Name with a
trusted value. A creation template lacks the generated public key.

## Authenticate data and derive keys

`hmac_into` writes the tag to the supplied buffer. `hmac_verify` returns
`TpmCryptoError::MacMismatch` for an incorrect tag length or value.

`kdfa_into` and `kdfe_into` take a bit count and return a byte count. Request
256 bits for a 16-byte AES key and a 16-byte initialization vector. `KDFa`
requires a nonempty HMAC key.

## Hash selection

| `TpmHash` selector | SHAKE256 output |
| ------------------ | --------------- |
| `Shake256_192`     | 24 bytes        |
| `Shake256_256`     | 32 bytes        |
| `Shake256_512`     | 64 bytes        |

Digests and `KDFe` use the selected output size. HMAC, `KDFa`, and RSA-OAEP
reject SHAKE. The bare `Shake128` and `Shake256` identifiers do not specify
an output size and cannot be converted to `TpmHash`.

## See also

[API reference](https://docs.rs/tpm2-crypto), [tpm2-device], [tpm2-protocol]

## License

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-Apache-2.0)

[tpm2-device]: ../device/README.md
[tpm2-protocol]: ../protocol/README.md
