---
"@yielded/auth": minor
---

Add `refreshRetry` to `OAuthServer` layers so a client that lost a refresh response can repeat the request until a token from that response is first used.
