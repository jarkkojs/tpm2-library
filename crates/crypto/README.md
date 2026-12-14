# tpm2-crypto

`tpm2-crypto` implements TPM 2.0 cryptographic operations using OpenSSL.
It computes object Names, hashes, HMACs and derived keys without sending
commands to a TPM.

## Usage

`TpmHash` accepts a sequence of byte slices. The following calls hash the
same bytes. The first returns a vector. The second writes into a buffer
supplied by the caller.

```rust
use tpm2_crypto::{TpmCryptoError, TpmHash};

fn example() -> Result<(), TpmCryptoError> {
    let hash = TpmHash::Sha256;
    let digest = hash.digest(&[b"abc"])?;
    let mut buffer = [0; 32];
    let n = hash.digest_into(&[b"a", b"bc"], &mut buffer)?;
    assert_eq!(digest, &buffer[..n]);
    Ok(())
}
```

Use `tpm_make_name` for an object's public area. It prefixes the digest
with the identifier of the hash algorithm in the public area. A digest
alone is not the object's Name.

[API documentation](https://docs.rs/tpm2-crypto) · `MIT OR Apache-2.0`
