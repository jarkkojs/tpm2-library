# tpm2-tpmkey

`tpm2-tpmkey` reads and writes [TPMKey][format] files. A file describes a
loadable key, an importable key or sealed data. It contains the public and
private areas, a parent handle and, optionally, policy commands. Reading a
file does not load the object into a TPM.

## Usage

Convert a PEM file to DER without opening a device:

```rust
use tpm2_tpmkey::TpmKeyFile;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let bytes = std::fs::read("key.pem")?;
    let key = TpmKeyFile::from_pem(&bytes)?;
    std::fs::write("key.der", key.to_der()?)?;
    Ok(())
}
```

Use `from_der` and `to_pem` for the reverse conversion. The `public` and
`private` accessors return the encoded TPM values, including their length
fields. A policy entry contains a command code and a TPMKey policy body,
not a complete TPM command frame.

[API documentation](https://docs.rs/tpm2-tpmkey) · `MIT OR Apache-2.0`

[format]: https://www.hansenpartnership.com/draft-bottomley-tpm2-keys.html
