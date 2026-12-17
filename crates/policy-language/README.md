# tpm2-policy-language

`tpm2-policy-language` compiles a TPM 2.0 authorization policy into a sequence
of commands and a digest. Compilation runs on the host. The caller supplies
object Names and platform configuration register (PCR) values.

## Compile a policy

This example restricts a sealed object to `TPM2_Unseal`. The context can be
empty because the expression refers only to a command code.

```rust
use tpm2_policy_language::{TpmPolicyContext, TpmPolicyExpression};
use tpm2_protocol::data::TpmAlgId;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let ctx = TpmPolicyContext::default();
    let expr = TpmPolicyExpression::parse("cc(unseal)", &ctx)?;
    let policy = expr.compile(TpmAlgId::Sha256, &ctx)?;
    let (commands, digest) = policy.into_parts();
    assert_eq!(commands.len(), 1);
    assert_eq!(digest.as_ref().len(), 32);
    Ok(())
}
```

Store the digest in the object's public area at creation. To authorize a later
operation, execute the corresponding commands in a TPM policy session.

## Expressions

| Expression                | Requirement                                    |
| ------------------------- | ---------------------------------------------- |
| `pcr(sha256:7,11)`        | PCRs 7 and 11 match the values in the context. |
| `pcr(sha256:7+sha384:11)` | One assertion covers both banks.               |
| `cc(unseal)`              | The authorized command is `TPM2_Unseal`.       |
| `secret(80000000)`        | The caller authorizes the named object.        |
| `authvalue()`             | The caller proves knowledge of the auth value. |

Write command names in lowercase and omit underscores, as in `cc(pcrread)`.
`secret` uses the object's Name at compilation and its authorization at
execution. `authvalue()` adds the `PolicyAuthValue` command code to the digest.

Use `and` for consecutive assertions and `or` for two to eight PCR branches.
Place common requirements after the alternatives:

```text
(pcr(sha256:7) or pcr(sha256:11)) and cc(unseal)
```

## PCR values

Populate `TpmPolicyContext::builder()` with equally sized banks. For offline
compilation, use `TpmPolicyContext::offline(24)` for a target with 24 PCRs per
bank and supply a hexadecimal digest in `pcr(sha256:7,11:DIGEST)`. Compute it
by hashing the concatenated binary PCR values in selection order with the
policy session's hash algorithm. The bank name selects the source registers.

[API documentation](https://docs.rs/tpm2-policy-language) · `MIT OR Apache-2.0`
