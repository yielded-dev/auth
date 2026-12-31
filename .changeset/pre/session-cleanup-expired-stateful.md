---
"@yielded/auth-persistence": patch
"@yielded/auth-persistence-drizzle": patch
---

Delete expired stateful sessions in `sessions.cleanup({ limit })` alongside expired pending rows under the same shared limit, and index managed session tables on `(expires_at, digest)`. Generate and apply the corresponding database migration to add the index on existing managed schemas.
