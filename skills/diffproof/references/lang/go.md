# Go Production Traps

Load only for non-trivial `.go` changes. Do NOT echo `gofmt` or `golangci-lint` style noise.

## Top High-Impact Failure Modes

1. **Goroutine Leaks & Missing Context Cancellation**
   - Unbuffered channel send/receive inside a goroutine where the receiver returns early on `ctx.Done()` leaks the goroutine forever.
   - **Verify:** Confirm every spawned goroutine has a bounded exit path (`select` on `ctx.Done()` or buffered channel) and `cancel()` is deferred.

2. **Concurrent Map Read/Write Panic & Race Conditions**
   - Go maps panic fatally (unrecoverable even with `recover()`) on concurrent read+write without a `sync.RWMutex` or `sync.Map`.
   - **Verify:** Trace map ownership across goroutines and HTTP handlers; check `sync.Mutex` is never copied by value.

3. **Slice Aliasing & `append` Overwriting Shared Backing Array**
   - `sub := orig[:n]` followed by `append(sub, x)` silently overwrites `orig[n]` when `cap(sub) > len(sub)`.
   - **Verify:** Check full-slice expressions `orig[:n:n]` or explicit `copy`/`slices.Clone` before mutating shared slices.

4. **`defer` Inside Loops & Ignored `Close()` Error on Writes**
   - `defer f.Close()` inside a loop holds all file descriptors/locks until the enclosing function returns; `_ = f.Close()` on writable files hides flush/disk-full errors.
   - **Verify:** Extract loop body to helper or close explicitly, and check `Close()` error on write handles.

5. **Typed `nil` Interface Trap**
   - Returning a `nil` concrete pointer (`var err *MyErr = nil`) as `error` produces a **non-nil** interface (`err != nil` is `true`!).
   - **Verify:** Return literal `nil` for `error` interfaces, never a typed nil pointer.

6. **Unclosed `http.Response.Body` & Missing HTTP Client Timeouts**
   - Not closing (and draining when reusing connections) `resp.Body` leaks sockets; `http.DefaultClient` has **no timeout** and hangs forever on stalled upstreams.
   - **Verify:** Check `defer resp.Body.Close()` after `err == nil`, and verify explicit `Timeout` or context deadline.

7. **Ignored `rows.Err()` & Unclosed `sql.Rows`**
   - Iterating `for rows.Next()` without checking `rows.Err()` afterwards silently treats mid-stream DB/network failures as EOF.
   - **Verify:** Confirm `defer rows.Close()` and `if err := rows.Err(); err != nil`.

8. **Shadowed `err` Variable (`:=` Inside Inner Scope)**
   - Inner `if val, err := ...` shadows outer `err`, causing named return or outer `if err != nil` to return `nil` on failure.
   - **Verify:** Check error variable scope across nested `if`/`for` blocks.
