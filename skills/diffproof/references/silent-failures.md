# Silent Failures & Error Propagation Reference

Load when diff adds or modifies `try/catch`, `except`, `recover`, fallback values, default returns, or error-handling middleware.

## High-Risk Failure Modes & Verification Actions

### 1. Broad Catch Swallowing Unexpected Faults
- **Failure mode:** Bare `except:`, `except Exception: pass`, `catch (e) {}`, or `.catch(() => {})` hiding `KeyError`, `TypeError`, auth failures, or DB outages behind a silent success or empty return.
- **Verify:** Inspect what exceptions the `try` block can legitimately throw vs what is caught. If the caller cannot tell "not found" from "DB crashed", it is a silent-failure defect.
- **Counter-example:** Narrowly catching `FileNotFoundError` when deleting an optional temp file, with a clear comment.

### 2. Unauthorized Silent Fallback / Fake Defaults
- **Failure mode:** On error, returning `0`, `""`, `[]`, `True`, or stale/default config silently—causing downstream billing, authorization, or reporting to proceed on fabricated data.
- **Verify:** Trace every caller of the fallback return value. Ask: "If this dependency is down, will the system silently corrupt state or bypass a guard instead of failing closed?"

### 3. Fail-Open Security & Verification Paths
- **Failure mode:** Auth check, rate limiter, signature verifier, or feature-flag fetch failing open (`return True` / `next()`) when Redis/network/parser throws.
- **Verify:** Confirm security and payment boundaries **fail closed** on error unless an explicit, documented availability requirement states otherwise.

### 4. Lost Context & Swallowed Resource Cleanup
- **Failure mode:** Catching an error and raising a generic error without chaining cause (`raise ... from exc` / `fmt.Errorf("...: %w", err)` / `{ cause: err }`), or skipping `close()` / rollback / lock release on the error branch.
- **Verify:** Confirm original root cause and correlation ID survive to logs, and cleanup runs in `finally` / `defer` / `with`.

### 5. Async Unhandled Rejections & Ignored Error Returns
- **Failure mode:** Fire-and-forget promises (`doAsyncWork()` without `await` or `.catch`), Go functions discarding `err` (`_ = f.Close()` on writable files where `Close()` flushes buffers!), or Rust `let _ = tx.send(...)` dropping critical failures.
- **Verify:** Check every unawaited async call and ignored error return in the diff; prove whether failure must propagate or be durably logged/retried.
