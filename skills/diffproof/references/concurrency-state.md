# Concurrency, State Machines & Boundary Conditions Reference

Load when diff touches locks, async/await, queues, caches, shared mutable state, retries, timers, state transitions, or date/time math.

## High-Risk Failure Modes & Verification Actions

### 1. TOCTOU & Check-Then-Act Races
- **Failure mode:** Checking a precondition (`if user.credits >= cost` or `if not os.path.exists(p)`) outside a critical section, then mutating later. Two concurrent callers both pass the check.
- **Verify:** Trace interleaving of Thread/Request A and B between read and write. Confirm atomic compare-and-swap, conditional SQL update, lock scope, or atomic OS primitive (`O_CREAT | O_EXCL`).
- **Counter-example:** Single-threaded event loop with zero `await`/yield points between read and write AND single-process assumed load.

### 2. Shared Mutable State & Stale Closures Across `await`
- **Failure mode:** Module-level dicts/arrays/singletons mutated per request; reading state before an `await` and writing back stale values after resumption; holding a non-async mutex across an `await` (deadlock/starvation).
- **Verify:** Check every variable read before an `await` and mutated after it. Check whether the lock is released in `finally` / `defer` / RAII guard on early return or exception.

### 3. Lock Ordering, Reentrancy & Resource Leaks
- **Failure mode:** Function A acquires `lock1 -> lock2` while B acquires `lock2 -> lock1`; non-reentrant mutex acquired recursively; spawned background tasks/goroutines/timers never cancelled on shutdown or error.
- **Verify:** Trace all lock acquisition orders and cancellation/timeout paths (`context.WithCancel`, `AbortController`, `finally`).

### 4. Unbounded Retries & Thundering Herds
- **Failure mode:** Retrying non-idempotent mutations, retrying 4xx client errors forever, or fixed-delay retry loops without exponential backoff + jitter + max attempts/deadline.
- **Verify:** Trace behavior when downstream returns 503 for 60 seconds. Confirm bounded retries, timeout per attempt, and idempotency.

### 5. Cache Coherency & Stampede
- **Failure mode:** Updating DB then forgetting cache invalidation (or populating cache from uncommitted/stale read); caching negative/error responses forever; unbounded in-memory `dict`/`Map` cache growing without eviction (OOM).
- **Verify:** Confirm cache key includes tenant/auth scope, bounded max size/TTL, and invalidation order.

### 6. Boundary, Off-by-One & Timezone Traps
- **Failure mode:** Empty collection `[]`, single element, `0` vs `None`/`undefined` falsiness (`if not amount:` rejecting `0`), inclusive vs exclusive end bounds (`<=` vs `<`), naive local time vs UTC, DST 23h/25h days, leap day, and floating-point money rounding.
- **Verify:** Substitute concrete edge inputs (`0`, `""`, `[]`, `None`, max-int, UTC midnight) through the changed code path.
