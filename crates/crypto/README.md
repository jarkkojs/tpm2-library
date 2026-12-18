# tpm2-crypto

Compute TPM 2.0 object Names, hashes, message authentication codes, and
session keys on the host. The crate uses OpenSSL. It does not open a TPM.

## Hash several buffers

Pass the buffers in wire order. The hash covers their concatenation, without
separators or length fields. For example, these calls both hash `abc`:

```rust
use tpm2_crypto::{TpmCryptoError, TpmHash};

fn main() -> Result<(), TpmCryptoError> {
    let hash = TpmHash::Sha256;
    let digest = hash.digest_tpm2b(&[b"abc"])?;
    let mut bytes = [0; 32];
    let n = hash.digest_into(&[b"a", b"bc"], &mut bytes)?;
    assert_eq!(digest.as_ref(), &bytes[..n]);
    println!("{n} bytes");
    Ok(())
}
```

`digest_into` writes 32 bytes here. Use `digest_tpm2b` when a TPM structure
expects a `Tpm2bDigest`, or `digest` to keep the result in a `Vec<u8>`.

## Identify an object

Pass the `TPMT_PUBLIC` returned by the TPM to `tpm_make_name`. The function
marshals the public area, hashes it with `nameAlg`, and prepends the two-byte
algorithm identifier. A SHA-256 Name is 34 bytes. The outer `TPM2B_PUBLIC`
length is not part of the hash.

A handle can refer to a different object after a reload. Compare the Name
with a trusted value before using the object for authorization. A creation
template alone does not include the public key the TPM will generate.

## Authenticate data and derive keys

`hmac_verify` returns `TpmCryptoError::MacMismatch` if the supplied tag has
the wrong length or value. Use `hmac_into` to produce a tag in a buffer you
own. When authorizing a command with [tpm2-device], supply trusted object
Names. The session tracks the nonces used to authenticate each exchange.

`kdfa_into` and `kdfe_into` take a key length in bits and return a byte
count. For example, request 256 bits for a 16-byte AES key followed by a
16-byte initialization vector. `KDFa` requires a nonempty HMAC key.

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
