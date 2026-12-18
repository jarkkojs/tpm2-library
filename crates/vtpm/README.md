# tpm2-vtpm

Keep a TPM object handle across invocations of a program. `VtpmCache` maps
virtual handles and object Names to saved contexts. The caller still needs
the TPM to save and load those contexts.

This is a context cache, not a software TPM. To serve a TPM to a virtual
machine, see [tpm2-service] or [tpm2sh].

## List cached objects

Run this program with a cache directory as its argument. It prints one
hexadecimal handle per record without querying a TPM.

```rust
use std::collections::HashMap;
use std::path::Path;
use tpm2_vtpm::VtpmCache;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::args_os().nth(1).ok_or("missing directory")?;
    let cache = VtpmCache::new(Path::new(&dir), HashMap::new())?;
    for (handle, _) in cache.key_iter() {
        println!("{handle:08x}");
    }
    Ok(())
}
```

`new` creates the directory if needed. Its second argument maps Names to
persistent handles. An empty map skips comparison with live objects.

## Save and reload a transient object

1. Run `TPM2_ContextSave` on the loaded object. Pass the context, public
   area, parent public area, and optional replay policy to `save_transient`.
2. Call `flush` before handing the returned virtual handle to another
   process. Dropping the cache only logs write failures.
3. Reopen the directory and call `find_by_handle` or `find_by_name`.
   `fetch_ancestors` lists handles from the root to the requested object.
4. Pass the saved context to `TPM2_ContextLoad` on the same TPM. Send the
   handle returned by the TPM, not the virtual handle, in later commands.

After a TPM reset the context may no longer load. Keep the [TPMKey file]
and the information needed to reconstruct its parent.

## Reconcile persistent objects

After a complete scan of persistent objects, pass `from_snapshot` a map from
handles to Names. It removes missing or replaced objects and their descendants.
A partial scan can therefore remove valid records. If discovery fails, do
not substitute an empty snapshot. Use `new` for offline access.

`remove` deletes a record and its descendants and returns their handles.
It does not evict an object from the TPM.

## Files and limits

Each file uses the eight-digit handle as its name, for example `80000000.bin`.
A record must fit in 16 KiB, including the context, public areas, and replay
policy. It can hold up to 24 replay commands. Each copy of `PolicyOR` counts.

`save_transient` and `save_persistent` copy borrowed policy commands. Use
`save_transient_with_policy` or `save_persistent_with_policy` with `Cow::Owned`
to transfer the command vector. If `flush` fails, correct the error and retry
while the cache is open. A failed write does not replace the previous record.

## See also

[API reference](https://docs.rs/tpm2-vtpm), [tpm2-service], [tpm2sh]

## License

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-Apache-2.0)

[TPMKey file]: ../tpmkey/README.md
[tpm2-service]: ../service/README.md
[tpm2sh]: ../sh/README.md#serve-a-tpm-to-qemu
