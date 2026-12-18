# tpm2-vtpm

`tpm2-vtpm` assigns virtual handles to saved TPM 2.0 object contexts. Programs
that share a cache directory can refer to the same object across invocations.
The TPM saves and restores the contexts. The cache records their handles,
public areas, parent relationships, and policies.

## List cached objects

`VtpmCache::new` takes a directory and a map of persistent handles indexed by
object Name. This example opens a cache with an empty map:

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

Use `VtpmCache::from_snapshot` only after a complete scan of persistent TPM
handles. It compares each cached Name with the live Name at the same handle
and removes missing or replaced objects and their descendants. If discovery
fails, do not pass a partial map. For offline use, `VtpmCache::new` skips
this comparison.

## Save and restore a context

1. Save the transient object's context on the TPM. Pass the result to
   `save_transient` and keep the virtual handle it returns.
2. Call `flush` to check for write errors. A later call retries pending writes.
3. Reopen the directory and look up the object with `find_by_handle` or
   `find_by_name`. `fetch_ancestors` returns handles from the root to the
   requested object.
4. Load the context on the same TPM. Use the physical handle returned by the
   TPM in subsequent commands.

`remove` deletes a cached object and its descendants and returns the affected
handles. A TPM reset can invalidate saved contexts. Keep the TPMKey file and
the information needed to restore its parent.

[API documentation](https://docs.rs/tpm2-vtpm) · `MIT OR Apache-2.0`
