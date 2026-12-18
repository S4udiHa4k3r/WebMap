# Session Management Weaknesses

> Category: A07:2021 - Identification and Authentication Failures
> Risk: High

Session identifiers are predictable, exposed, not rotated, or never expire, allowing hijacking or fixation.

This page is written for defenders. It explains the flaw, shows how it looks in
code, gives an educational proof-of-concept at the level used by public training
material (OWASP, PortSwigger, DVWA), and then focuses on detection and
remediation. It is not an attack tool and is not aimed at any live system.

## How it arises

Session flaws appear when the session id is weak or mishandled: tokens in the
URL, cookies without `Secure` or `HttpOnly`, no rotation after login (session
fixation), or sessions that never expire.

Vulnerable pattern (cookie flags missing):

```
Set-Cookie: session=abc123
```

No `Secure`, so it travels over plain HTTP; no `HttpOnly`, so script can read
it; no `SameSite`, so it rides along on cross-site requests.


## Proof of concept (educational)

Session fixation example: an attacker sets a known session id in the victim's
browser before login; if the application does not issue a new id at
authentication, the attacker's known id becomes an authenticated session. The
fix (rotate on login) removes the flaw entirely.


## Detection (BlueTeam)

BlueTeam detection:

- Alert on the same session id used from multiple IPs or user agents at once.
- Monitor for session ids appearing in URLs, logs, or referer headers.
- Track sessions that live far beyond policy.


## Remediation

- Use the framework's session manager with long, random identifiers; do not
  invent your own.
- Set cookies `Secure`, `HttpOnly`, and `SameSite=Lax` or `Strict`.
- Rotate the session id on login and on privilege change; invalidate on logout.
- Enforce idle and absolute timeouts.
- Never put session identifiers in URLs.


## References

- https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html
- https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/
