# Security Boundaries Reference

Load when diff touches auth, sessions, crypto, input parsing, command/SQL execution, file paths, serialization, CI workflows, or deleted checks.

## High-Risk Failure Modes & Verification Actions

### 1. Removed or Bypassed Auth / Ownership Guards
- **Failure mode:** Refactoring deletes or reorders `require_auth`, role/tenant checks, CSRF verification, or object-level ownership checks (IDOR).
- **Verify:** Check every `removed_guard` hit from `sink_prescan.py`. Trace from HTTP/RPC entrypoint to handler—confirm auth middleware is still attached on that route AND enforces resource ownership (`record.tenant_id == user.tenant_id`), not just authentication.
- **Counter-example (do not flag):** Check moved verbatim from handler into router middleware that wraps every caller of that handler.

### 2. Command, SQL, & Template Injection
- **Failure mode:** User-controlled data concatenated into shell commands (`shell=True`, `exec`), SQL strings (`f"SELECT ... {x}"`), HTML (`innerHTML`, `dangerouslySetInnerHTML`), or template engines.
- **Verify:** Trace taint from untrusted source to sink. Confirm parameterized queries (`?` / `$1`), argument arrays (`shell=False`), or strict allowlist validation. Also check `git`/CLI flag injection (user values starting with `-` passed without `--`).
- **Counter-example:** Static enum/constant table names validated against a hardcoded `frozenset`.

### 3. Path Traversal & Symlink Escape
- **Failure mode:** `os.path.join(base, user_path)` or `path.resolve(base, user_path)` allows `../../etc/passwd` or leading `/` (which discards `base` in Python `os.path.join`!). Symlinks inside `base` escape root.
- **Verify:** Confirm `realpath` resolution followed by strict `commonpath([root, target]) == root` (never naive `startswith(root)` without trailing separator, which `/app-secret` bypasses for `/app`).

### 4. SSRF & Redirect Bypass
- **Failure mode:** Fetching user-supplied URLs without blocking loopback (`127.0.0.1`, `::1`), link-local metadata (`169.254.169.254`), private RFC1918 ranges, or DNS rebinding / HTTP 302 redirects to internal hosts.
- **Verify:** Check URL scheme allowlist (`https`), resolved IP validation, and redirect handling.

### 5. Unsafe Deserialization & Secrets Leakage
- **Failure mode:** `pickle.loads`, `yaml.load` without `SafeLoader`, `eval`; hardcoded keys/tokens; logging full request headers, cookies, JWTs, or DB URLs on error.
- **Verify:** Inspect error logs, structured telemetry fields, and exception serializers for sensitive fields. Confirm constant-time comparison (`hmac.compare_digest` / `crypto.timingSafeEqual`) for signatures and tokens.

### 6. CI / Workflow Supply-Chain Injection
- **Failure mode:** GitHub Actions interpolating `${{ github.event.pull_request.title }}` or branch names directly inside `run:` shell scripts, or `pull_request_target` checking out untrusted PR head code.
- **Verify:** Ensure untrusted inputs pass via `env:` variables quoted in shell, and workflows follow least-privilege `permissions:`.
