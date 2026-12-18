# tpm2-policy-language

Compile a TPM 2.0 authorization policy without opening a device. The result
contains a digest for the object's public area and commands for a policy
session. Compilation does not authorize an operation on the TPM.

## Require a particular command

This example restricts a policy session to `TPM2_Unseal`. It needs no object
Names or register values, so the context can be empty. Add both
`tpm2-policy-language` and [tpm2-protocol] to the application's dependencies.

```rust
use tpm2_policy_language::{TpmPolicyContext, TpmPolicyExpression};
use tpm2_protocol::data::TpmAlgId;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let context = TpmPolicyContext::default();
    let expr = TpmPolicyExpression::parse("cc(unseal)", &context)?;
    let policy = expr.compile(TpmAlgId::Sha256, &context)?;
    let (commands, digest) = policy.into_parts();
    println!("{} command, {} bytes", commands.len(), digest.as_ref().len());
    Ok(())
}
```

The program prints `1 command, 32 bytes`. Store the digest in `authPolicy`
at object creation. To use the policy, supply the live policy session handle
and run the commands before the operation they authorize.

## Expressions

| Expression                | Requirement                                    |
| ------------------------- | ---------------------------------------------- |
| `cc(unseal)`              | Authorize only `TPM2_Unseal`.                  |
| `pcr(sha256:7,11)`        | Match both PCRs in the SHA-256 bank.           |
| `pcr(sha256:7+sha384:11)` | Match one PCR in each of two banks.            |
| `secret(80000000)`        | Authorize the object identified by its Name.   |
| `authvalue()`             | Prove knowledge of the authorization value.    |

Spell command names in lowercase without underscores, as in `cc(pcrread)`.
For `secret`, supply the object's Name through `with_name` before compiling.
The authorization itself is needed when running the policy.
The parser allows up to 32 nested groups and `secret` calls. Flat `and` and
`or` chains do not consume nesting levels.

## Allow either of two boot states

Use `and` for consecutive assertions. Use `or` for two to eight PCR
alternatives. Put common command and authorization requirements after the
alternatives:

```text
(pcr(sha256:7) or pcr(sha256:11)) and cc(unseal)
```

The compiler emits a `PolicyPCR` and a `PolicyOR` for each alternative,
then one `PolicyCommandCode`. Replay one matching branch, including its
`PolicyOR`, followed by the common suffix. Do not execute both branches in
sequence. The order of the digests in `PolicyOR` affects the result.

## Supply PCR values

Use `TpmPolicyContext::builder().with_pcr_bank(...)` to supply platform
configuration register (PCR) values. Each bank must have the same number of
registers. A missing value can cause `TpmPolicyError::MissingPcrDigest`.
`parse_pcr_selection` converts a bank list such as `sha256:0,7+sha384:2`
to a `TpmlPcrSelection` without reading PCRs.

For an offline target with 24 PCRs per bank, use `TpmPolicyContext::offline(24)`
and write `pcr(sha256:7,11:DIGEST)`. Replace `DIGEST` with the hexadecimal
hash of the binary values of PCR 7 followed by PCR 11. The bank determines
which registers to read. The session hash passed to `compile` determines
how to hash them. For SHA-384, supply 96 hexadecimal digits even when the
registers come from the SHA-256 bank.

## See also

[API reference](https://docs.rs/tpm2-policy-language), [tpm2-protocol],
[tpm2-tpmkey], [shell policy examples]

## License

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-Apache-2.0)

[shell policy examples]: ../sh/README.md#policies
[tpm2-protocol]: ../protocol/README.md
[tpm2-tpmkey]: ../tpmkey/README.md
