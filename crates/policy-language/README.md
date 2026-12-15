# tpm2-policy-language

`tpm2-policy-language` compiles a policy expression into a list of TPM 2.0
commands and a policy digest. The caller supplies the object Names and PCR
values. Parsing and compilation do not open a TPM device.

## Usage

Given a context containing the SHA-256 PCR bank, compile a policy that
requires PCR 7 to have the value recorded in the context:

```rust
use tpm2_policy_language::{TpmPolicyContext, TpmPolicyExpression};
use tpm2_protocol::data::TpmAlgId;

fn example(ctx: &TpmPolicyContext) -> Result<(), Box<dyn std::error::Error>> {
    let expr = TpmPolicyExpression::parse("pcr(sha256:7)", ctx)?;
    let policy = expr.compile(TpmAlgId::Sha256, ctx)?;
    let (commands, digest) = policy.into_parts();
    println!("{} commands, {} digest bytes", commands.len(), digest.len());
    Ok(())
}
```

`secret(80000000)` refers to the Name of the object at handle `80000000`.
It does not include the object's authorization value. Combine expressions
with `and` and `or`. Use parentheses to group alternatives.

`pcr(sha256:7,11,15) and authvalue()` requires both the measured state
and proof of the sealed object's authorization value. Only the command
code enters the policy digest, not the authorization value.

The digest goes in the new object's public area. To use the object later,
run the commands in a policy session on the TPM.

[API documentation](https://docs.rs/tpm2-policy-language) · `MIT OR Apache-2.0`
