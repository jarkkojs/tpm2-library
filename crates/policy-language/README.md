# tpm2-policy-language

`TpmPolicyExpression::compile` produces an `authPolicy` digest and a sequence
of policy session commands without accessing a TPM.

## Command restriction

`cc(unseal)` requires neither object Names nor PCR values.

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

Set `authPolicy` to the digest at object creation. Run the commands with a
live policy session handle before the authorized operation.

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

Replay one matching `PolicyPCR` and its `PolicyOR`, then the common
`PolicyCommandCode`. Reordering the `PolicyOR` digests changes the result.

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
