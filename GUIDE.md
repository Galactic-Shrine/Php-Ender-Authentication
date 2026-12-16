# Ender Authentication

`ender/authentication` has standalone password hashing (`password_hash`/`password_verify`), username/password authentication, replaceable users, session login/logout and bearer-token authentication. `UserProviderInterface` must resolve current roles and disabled accounts at the time of a request. The in-memory providers are for tests/development only.

Security boundaries: do **not** expose account existence in login errors. Password authentication needs brute-force throttling, HTTPS, audit logs, MFA/recovery policies and a durable user provider before production. Bearer tokens must be cryptographically random, protected in transit, revocable and stored as hashes. The session login method rotates the session identifier and logout invalidates it.
