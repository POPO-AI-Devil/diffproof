# Data Integrity, SQL & Migrations Reference

Load when diff touches `.sql`, ORM models, migrations, transactions, batch writes, or persistence repositories.

## High-Risk Failure Modes & Verification Actions

### 1. Missing Atomicity & Wrong Write Order
- **Failure mode:** Multi-step state changes (e.g., debit balance + create ledger entry, or insert parent + children) executed across separate autocommit queries. A crash or error mid-way leaves permanent partial state.
- **Verify:** Confirm all coupled writes share one transaction handle (`tx` / `session`), not a mix of `tx` and global pool `db`. Check external side effects (emails, webhooks, payment API calls) are NOT inside a long-held DB transaction—or use an outbox/idempotency key.

### 2. Check-Then-Act Without Row Locking or Unique Constraint
- **Failure mode:** `SELECT count/balance` followed by application `if` check and `UPDATE`/`INSERT` without `SELECT ... FOR UPDATE`, atomic conditional `UPDATE ... WHERE balance >= $1`, or a DB `UNIQUE` constraint.
- **Verify:** Under multi-instance load, trace two concurrent requests with identical input. Prove whether double-spend, duplicate rows, or lost updates occur.
- **Counter-example:** Single-writer SQLite CLI tool with explicitly stated single-process load.

### 3. Locking / Destructive Online Schema Migrations
- **Failure mode:** Migrations that acquire `ACCESS EXCLUSIVE` locks on hot tables in production:
  - `CREATE INDEX` without `CONCURRENTLY` (PostgreSQL)
  - Adding `NOT NULL` column with volatile default or rewriting huge table in one lock
  - `DROP COLUMN` / `RENAME COLUMN` deployed simultaneously with app code (breaks rolling deploy old pods)
- **Verify:** Check if old and new app versions can run simultaneously against the migrated schema (expand-and-contract). Check down-migration / rollback safety.

### 4. Missing Idempotency on Retried Writes
- **Failure mode:** Webhook handlers, queue consumers, or retry loops performing `INSERT` or `balance += delta` without an idempotency key (`ON CONFLICT DO NOTHING` / unique event ID).
- **Verify:** Trace what happens when the same message or HTTP request arrives twice.

### 5. Unbounded Queries, N+1, & Missing Pagination
- **Failure mode:** Query inside a loop (`for item in items: db.query(...)`), `SELECT *` without `LIMIT` on growing tables, or `OFFSET` deep pagination scanning millions of rows.
- **Verify:** Check table cardinality at assumed load and whether an index covers the `WHERE` + `ORDER BY` predicates (especially leading column order in composite indexes).

### 6. Silent Truncation, NULL & Timezone Semantics
- **Failure mode:** `NOT IN (subquery)` returning zero rows when subquery yields any `NULL`; storing local timestamps without timezone (`TIMESTAMP` vs `TIMESTAMPTZ`); floating-point `FLOAT/REAL` used for money instead of integer minor units or `NUMERIC`.
- **Verify:** Check column types and nullable predicates in both schema and query.
