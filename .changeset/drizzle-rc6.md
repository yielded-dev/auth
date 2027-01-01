---
"@yielded/auth-persistence-drizzle": patch
---

Align Drizzle persistence with `drizzle-orm` `1.0.0-rc.6` codec and Durable Object database types. **BEHAVIOR CHANGE:** Upgrade `drizzle-orm` to `1.0.0-rc.6` or later; `SqliteDo.DatabaseValue` no longer exposes `$cache`.
