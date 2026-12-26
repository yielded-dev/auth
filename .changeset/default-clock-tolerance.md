---
"@yielded/auth": patch
---

Accept authentication timestamps up to one second in the future by default, so sign-in succeeds when the database clock is slightly behind the application. **BEHAVIOR CHANGE:** Provide `AuthenticationClock.layer({ futureToleranceMillis: 0 })` to keep rejecting any future timestamp.
