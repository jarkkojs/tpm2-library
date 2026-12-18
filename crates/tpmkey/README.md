# tpm2-tpmkey

`tpm2-tpmkey` reads and writes ASN.1 [TPMKey][format] files in PEM and DER
format. A file carries an object's public and private areas, a parent handle,
and optional authorization policies.

## Convert PEM to DER

```rust
use tpm2_tpmkey::TpmKeyFile;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let bytes = std::fs::read("key.pem")?;
    let key = TpmKeyFile::from_pem(&bytes)?;
    std::fs::write("key.der", key.to_der()?)?;
    Ok(())
}
```

Use `from_der` and `to_pem` for the reverse conversion. Both conversions run
on the host. The `public` and `private` accessors borrow the encoded TPM
values, including their two-byte length fields.

## Object types

| Type           | Operation on the TPM                                     |
| -------------- | -------------------------------------------------------- |
| Loadable key   | Load the private and public areas under the parent.      |
| Importable key | Import the duplicate with its encrypted seed, then load. |
| Sealed data    | Load the object and authorize `TPM2_Unseal`.             |

Use `TpmKeyFile::from_parts` to build a file from typed public and private
areas. Supply the encrypted seed for an importable key or importable sealed
object only. Construction returns an error if a field cannot be marshaled or
if the algorithm or seed does not match the key type. The older `new` builder
reports field errors at `to_der` or `to_pem` instead.

Use `with_owned_policy` to move a command vector into the file. `with_policy`
copies the commands and their bodies from a borrowed slice.

## Policy commands

Each policy command consists of a command code and a TPMKey policy body.
The caller supplies the session handles and authorization area when building
a command frame. The main `policy` sequence can refer to alternatives stored
in `authPolicy`. Preserve branch order when encoding a `PolicyOR` list: each
digest corresponds to the entry at the same position.

[API documentation](https://docs.rs/tpm2-tpmkey) · `MIT OR Apache-2.0`

[format]: https://www.hansenpartnership.com/draft-bottomley-tpm2-keys.html
