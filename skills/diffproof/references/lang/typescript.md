# TypeScript / JavaScript Production Traps

Load only for non-trivial `.ts`/`.tsx`/`.js`/`.jsx` changes. Do NOT echo `tsc` or ESLint errors.

## Top High-Impact Failure Modes

1. **Unchecked `as` / `!` Type Assertions at Trust Boundaries**
   - `JSON.parse(raw) as Payload` or `req.body as UserInput` performs zero runtime validation.
   - **Verify:** Trace external inputs (HTTP, env, localStorage, IPC); require runtime validation (schema or explicit narrowing) before dereferencing nested properties.

2. **Floating / Unawaited Promises & `forEach(async ...)`**
   - `items.forEach(async (x) => ...)` fires concurrent unawaited promises and silently ignores rejections; `try { return asyncFn(); }` does not catch rejections unless `return await asyncFn()`.
   - **Verify:** Replace with `for...of` (sequential) or `await Promise.all(...)` (bounded concurrency).

3. **Falsy Zero / Empty-String Coercion (`||` vs `??`)**
   - `timeout || 3000` or `if (!count)` overwrites valid `0`, `""`, or `false`.
   - **Verify:** Check numeric/boolean/string inputs where `0` or `""` is meaningful; require `??` or `=== undefined`.

4. **`Array.prototype.sort()` Mutates In-Place & Sorts Lexicographically**
   - `[10, 2, 1].sort()` yields `[1, 10, 2]` and mutates shared state/props.
   - **Verify:** Check numeric comparator `(a, b) => a - b` and non-mutating copy (`[...arr].sort` / `toSorted`).

5. **Prototype Pollution & Unsafe Dynamic Key Lookup**
   - `obj[userKey] = val` or `if (map[userKey])` hits `"constructor"`, `"toString"`, or `"__proto__"`.
   - **Verify:** Use `Map`, `Object.create(null)`, or `Object.hasOwn(obj, key)` for untrusted keys.

6. **Cross-File Destructuring / Return-Shape Drift**
   - Changing a function from returning `T` to `T | undefined` or renaming a field silently breaks JS/untyped or `any`-typed callers doing `const { id } = getItem()`.
   - **Verify:** Inspect `callers_1hop` for destructuring and optional chaining coverage.

7. **Event-Loop Starvation & ReDoS**
   - Synchronous `fs.*Sync` / heavy crypto / nested-quantifier regex on request paths blocks all concurrent connections in Node.js.
   - **Verify:** Flag only when assumed load is a concurrent server or interactive UI thread.

8. **Unhandled `AbortSignal` / Timer Leaks**
   - `setInterval`, `setTimeout`, or `fetch` without timeout/signal leaks memory and keeps workers alive on error paths.
   - **Verify:** Confirm cleanup in `finally` or `AbortController` teardown.
