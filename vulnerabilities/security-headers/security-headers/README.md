# Missing Security Headers

> Category: A05:2021 - Security Misconfiguration
> Risk: Medium

Absent HTTP security headers remove browser-side defenses against XSS, framing, protocol downgrade, and information leaks.

This page is written for defenders. It explains the flaw, shows how it looks in
code, gives an educational proof-of-concept at the level used by public training
material (OWASP, PortSwigger, DVWA), and then focuses on detection and
remediation. It is not an attack tool and is not aimed at any live system.

## How it arises

This appears when responses omit headers the browser would otherwise use to
enforce protections. Headers are defense in depth, not a substitute for fixing
the underlying bugs, but their absence widens impact.


## Proof of concept (educational)

Without `Content-Security-Policy`, an XSS payload runs freely; without
`frame-ancestors` or `X-Frame-Options`, the page can be framed for clickjacking;
without HSTS, a downgrade to HTTP is possible. Each missing header removes one
layer.


## Detection (BlueTeam)

BlueTeam detection:

- Scan responses for the presence and correctness of security headers in CI and
  in production monitoring.
- Collect CSP violation reports to find both attacks and policy gaps.


## Remediation

Set a reviewed baseline on every response:

- `Content-Security-Policy` with a strict, nonce-based policy.
- `Strict-Transport-Security` (HSTS) with a long max-age.
- `X-Content-Type-Options: nosniff`.
- `Content-Security-Policy: frame-ancestors 'self'` and `X-Frame-Options`.
- `Referrer-Policy: no-referrer` or `strict-origin-when-cross-origin`.
- A restrictive `Permissions-Policy`.

Set cookies `Secure`, `HttpOnly`, and `SameSite`.


## References

- https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html
- https://owasp.org/www-project-secure-headers/
