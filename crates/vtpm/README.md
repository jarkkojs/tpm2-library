# tpm2-vtpm

`tpm2-vtpm` stores saved TPM 2.0 contexts in a directory. It assigns virtual
handles so that separate invocations of a program can refer to the same
object. It does not emulate a TPM or execute commands.

## Usage

Open a cache without supplying any persistent handles and list its entries:

```rust
use std::collections::HashMap;
use std::path::Path;
use tpm2_vtpm::{VtpmCache, VtpmError};

fn list(directory: &Path) -> Result<(), VtpmError> {
    let cache = VtpmCache::new(directory, HashMap::new())?;
    for (handle, _) in cache.key_iter() {
        println!("{handle:08x}");
    }
    Ok(())
}
```

If the TPM has persistent objects, pass their handles indexed by Name to
`VtpmCache::new`. For a transient object, save its context on the TPM and
pass the result to `save_transient`. Call `flush` to check for write errors
before dropping the cache.

To use a saved object, look it up with `find_by_handle` or `find_by_name`
and load its context on the same TPM. Use the handle returned by the TPM
for subsequent commands. A saved context may no longer load after a reset.

[API documentation](https://docs.rs/tpm2-vtpm) · `MIT OR Apache-2.0`
