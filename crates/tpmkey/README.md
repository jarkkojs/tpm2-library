# tpm2-tpmkey

Read and write [TPMKey] files in PEM or DER format. A file describes a TPM
object, its parent, and any policy commands needed to use it. Reading the
file does not load the object or reveal the sealed data.

## Inspect a PEM file

Pass the path to a PEM file produced by `tpm2sh seal` or `tpm2sh create`.
The program prints the object type, parent handle, and number of commands
in the main policy. It does not open a TPM.

```rust
use tpm2_tpmkey::TpmKeyFile;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args_os().nth(1).ok_or("missing key file")?;
    let bytes = std::fs::read(path)?;
    let key = TpmKeyFile::from_pem(&bytes)?;
    println!("type: {:?}", key.kind());
    println!("parent: {:08x}", key.parent());
    println!("policy commands: {}", key.policy().len());
    Ok(())
}
```

The PEM label is `TSS2 PRIVATE KEY`. For a binary file use `from_der`.
`to_der` and `to_pem` change the encoding, not the parent or authorization.
The `public` and `private` accessors borrow the encoded TPM values, including
their two-byte length fields.

## Load an object

| `TpmKeyType` | Operation on the TPM                                      |
| ------------ | --------------------------------------------------------- |
| `Loadable`   | Load the private and public areas under the parent.       |
| `Importable` | Import the duplicate with its encrypted seed, then load.  |
| `SealedData` | Import if needed, load the object, then authorize Unseal. |

Use `TpmKeyFile::from_parts` to construct a file from typed public and
private areas. Supply an encrypted seed for importable objects only. The
constructor checks the algorithm, seed, and encoding. With the `new` builder,
check the result of `to_der` or `to_pem` for deferred field errors.

## Preserve a policy

`policy()` returns the main sequence. `auth_policy()` returns the optional
alternatives in `authPolicy`. A `PolicyOR` digest list refers to these
branches by position. Preserve their order when rewriting the file.

A policy command stores the command code separately from the body. The body
is not a command frame. Supply the session handle and authorization area
when replaying it. `PolicyAuthorize` and `PolicySecret` use field layouts
specific to TPMKey. See the [API reference] before constructing either body.

`with_owned_policy` takes ownership of a command vector. Use `with_policy`
to keep the original vector and copy the commands into the file.

## See also

[API reference], [TPMKey], [tpm2-policy-language], [tpm2sh]

## License

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-Apache-2.0)

[API reference]: https://docs.rs/tpm2-tpmkey
[TPMKey]: https://www.hansenpartnership.com/draft-bottomley-tpm2-keys.html
[tpm2-policy-language]: ../policy-language/README.md
[tpm2sh]: ../sh/README.md#seal-and-unseal-data
