# Python Production Traps

Load only for non-trivial `.py` changes. Do NOT echo `ruff`, `flake8`, or `mypy` lint errors.

## Top High-Impact Failure Modes

1. **Mutable Default Arguments & Class-Level Mutable Attributes**
   - `def f(items=[]):` or `class C: cache = {}` shares one mutable container across every call or instance.
   - **Verify:** Confirm `None` sentinel (`items: Optional[List[...]] = None`) or `dataclasses.field(default_factory=...)`.

2. **Blocking Calls Inside `async def` Event Loop**
   - Calling `requests.get`, `time.sleep`, sync DB drivers, or heavy `subprocess.run` inside an `asyncio` coroutine freezes all concurrent tasks.
   - **Verify:** Check whether callers run on an async event loop; require async I/O or `asyncio.to_thread`.

3. **Late-Binding Closures in Loops**
   - `[lambda: i for i in range(3)]` or callbacks created in loops all bind to the final loop value of `i`.
   - **Verify:** Require default arg capture (`lambda i=i: ...`) or `functools.partial`.

4. **`os.path.join` Absolute-Path Reset**
   - `os.path.join("/app/uploads", "/etc/passwd")` silently discards `"/app/uploads"` and returns `"/etc/passwd"`.
   - **Verify:** Reject leading `/` and `..`, then assert `os.path.commonpath([root, realpath(target)]) == root`.

5. **Subprocess Shell Injection & Unchecked Return Codes**
   - `subprocess.run(cmd, shell=True)` with interpolated inputs enables RCE; omitting `check=True` (without inspecting `returncode`) silently treats failed commands as success.
   - **Verify:** Confirm list args, `shell=False`, `--` separator before user args, and return-code handling.

6. **Bare `except:` Catching `KeyboardInterrupt` / `SystemExit`**
   - Bare `except:` or swallowing `asyncio.CancelledError` breaks graceful shutdown and hides programming bugs.
   - **Verify:** Narrow exception types and preserve cancellation/exit signals.

7. **Naive vs Aware `datetime` & Local Clock Assumptions**
   - Mixing `datetime.now()` (naive) with timezone-aware UTC timestamps raises `TypeError` at runtime or shifts expiry windows across server timezones.
   - **Verify:** Require `datetime.now(timezone.utc)` consistently for storage, tokens, and TTLs.

8. **Generator Exhaustion & Silent File/Transaction Leaks**
   - Iterating a generator twice yields empty on the second pass; opening files/connections without `with` leaks descriptors on exception.
   - **Verify:** Trace whether returned iterables are consumed multiple times by `callers_1hop`.
