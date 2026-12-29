# Rust Production Traps

Load only for non-trivial `.rs` changes. Do NOT echo `rustfmt` or basic `clippy` nits.

## Top High-Impact Failure Modes

1. **`unwrap()` / `expect()` / Indexing Panics on Untrusted or Runtime Data**
   - `slice[idx]`, `opt.unwrap()`, or `res.expect(...)` on network, user, or file input crashes the worker thread or process (DoS).
   - **Verify:** Confirm fallible `?`, `.get(idx)`, or explicit `match` on all runtime/external inputs (tests excluded).

2. **Holding `std::sync::MutexGuard` Across `.await`**
   - Holding a synchronous `Mutex`/`RwLock` guard across an `.await` blocks the async executor thread or deadlocks when the same worker polls another task waiting on the lock.
   - **Verify:** Drop the lock guard in an explicit `{ ... }` block before `.await`, or use an async-aware lock only when necessary.

3. **Async Cancellation Safety (`tokio::select!`)**
   - Dropping a future mid-way in `select!` can lose buffered bytes, leave partial state, or skip cleanup when a branch wasn't cancellation-safe.
   - **Verify:** Check futures inside `select!` loops for partial consumption or uncommitted state mutation.

4. **Integer Overflow, Wrap-Around & Lossy `as` Casts**
   - In release builds, integer arithmetic wraps silently; `val as u32` or `len as i64` silently truncates or flips sign without error.
   - **Verify:** Require `checked_*`/`saturating_*` and `TryFrom`/`try_into()` for sizes, offsets, money, and permissions.

5. **Blocking Syscalls / CPU Work Inside Async Tasks**
   - `std::fs`, `std::thread::sleep`, or synchronous crypto/compression on Tokio runtime threads starves all other tasks on that worker.
   - **Verify:** Move blocking work to `spawn_blocking` or async equivalents.

6. **UTF-8 Byte-Index Slicing Panics**
   - `&s[..n]` panics at runtime if byte index `n` falls inside a multi-byte UTF-8 character (e.g., CJK or emoji).
   - **Verify:** Require `is_char_boundary`, `.chars().take(n)`, or `split_at` only on verified boundaries.

7. **Unchecked `unsafe` Invariants & FFI Lifetimes**
   - `unsafe` blocks missing documented `// SAFETY:` invariants, aliasing `&mut`, unaligned pointers, or returning references tied to freed FFI buffers.
   - **Verify:** Audit every added/modified `unsafe` block line-by-line for soundness under all safe caller inputs.

8. **Silent Error Drop (`let _ = ...` & `ok()`)**
   - `let _ = channel.send(...)` or `write_all(...).ok()` silently discards persistence or backpressure failures.
   - **Verify:** Confirm discarded `Result` values are genuinely ignorable (e.g., best-effort metrics), never state mutations.
