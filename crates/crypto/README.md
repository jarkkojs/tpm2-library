# tpm2-crypto

`tpm2-crypto` computes TPM 2.0 object Names, digests, HMACs, and derived keys
on the host. It uses OpenSSL and the wire types from `tpm2-protocol`.

## Hash a sequence of buffers

`TpmHash` processes the slices in order. The following calls both hash the
three bytes `abc`. `digest_tpm2b` returns a `Tpm2bDigest` for use in a TPM
structure. `digest_into` returns the number of bytes written to the caller's
buffer.

```rust
use tpm2_crypto::{TpmCryptoError, TpmHash};

fn main() -> Result<(), TpmCryptoError> {
    let hash = TpmHash::Sha256;
    let digest = hash.digest_tpm2b(&[b"abc"])?;
    let mut buffer = [0; 32];
    let n = hash.digest_into(&[b"a", b"bc"], &mut buffer)?;
    assert_eq!(digest.as_ref(), &buffer[..n]);
    Ok(())
}
```

Use `digest` for an owned byte vector. `hmac_into`, `kdfa_into`, and
`kdfe_into` also accept caller-supplied storage. The key derivation functions
take the requested key length in bits and return the output length in bytes.

## Object Names

`tpm_make_name` marshals the public area, hashes it with the object's Name
algorithm, and prefixes the digest with the two-byte algorithm identifier.
For SHA-256 the resulting Name occupies 34 bytes. Use the complete Name when
authorizing a command that refers to the object.

[API documentation](https://docs.rs/tpm2-crypto) · `MIT OR Apache-2.0`
