# Windows GNU rwlock compatibility

The MIT-licensed sources and original hashes are pinned in `UPSTREAM.json`.
Copyright/license notices remain in each file. `rwlock.c` is the only modified
upstream file; headers are unchanged. This is not a cryptographic algorithm patch.

On concurrent first use, the original `rwl_ref` can observe the temporary null
pointer written by another thread's `pthread_rwlock_init`, or receive EINVAL from
the separate lazy-init helper after another thread has already initialized it.
BoringSSL treats that error as fatal. The patch keeps lazy initialization,
validation and the reference increment under the same `rwl_global` spinlock.
Invalid/destroyed-lock checks remain intact; no TLS operations are serialized.

`build.rs` includes this object only for Windows GNU. Whole-archive inclusion
ensures the corrected symbols satisfy BoringSSL before the toolchain's pthread
archive; all other pthread functions remain provided by the toolchain. MSVC and
non-Windows builds do not compile or link this source.

The standalone before/after reproducer, native logs and product parallel TLS
results are under ignored `tmp/wreq-integration-20261112/`; consult the development
ledger for their actual status. An upstream/runtime update must re-evaluate this
patch and its ABI before removing it.
