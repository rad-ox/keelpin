# Native C-ABI / Shared-Library SDK Discovery Pilot (`examples/c-abi-pilot/`)

Isolated discovery pilot outside `keelpin.lock/1` v1 schemas, demonstrating the
four non-negotiable staging and attribution invariants required before adding a
native C SDK adapter (e.g., for `libonnxruntime`):

1. **Full SDK tree binding:** hashes both `include/*.h` and `lib/lib*.so`
   together—never a single filename or version string.
2. **Explicit compile + link isolation:** compiles the consumer against
   `-I<sdk>/include -L<sdk>/lib -Wl,-rpath,<sdk>/lib` with a scrubbed
   environment (`LD_LIBRARY_PATH` stripped).
3. **Runtime-loaded library identity proof (`dladdr`):** the consumer probe
   resolves `dladdr((void*)&symbol, &info)` inside the running process and
   hashes the **actual `.so` mapped into memory**. If a system library or wrong
   version is loaded instead of the staged candidate SDK, the pilot fails
   closed as `non verificato` (`runtime_library_identity_mismatch`), never green.
4. **Consumer behavioral comparison:** detects silent numeric/ABI shifts across
   candidate SDK builds while keeping `owner_decision: null` and
   `action_authority: "none"`.

## Replay offline (requires `cc` on Linux/POSIX)

```sh
python3 -B examples/c-abi-pilot/run.py
```
