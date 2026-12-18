# Cross-Site Request Forgery (CSRF)

> Category: A01:2021 - Broken Access Control
> Risk: Medium

A malicious site causes the victim's browser to send an authenticated state-changing request to a target application using the victim's cookies.

This page is written for defenders. It explains the flaw, shows how it looks in
code, gives an educational proof-of-concept at the level used by public training
material (OWASP, PortSwigger, DVWA), and then focuses on detection and
remediation. It is not an attack tool and is not aimed at any live system.

## How it arises

CSRF appears when a state-changing endpoint relies only on the ambient session
cookie and has no unpredictable token tied to the user. The browser attaches
the cookie automatically on cross-site requests, so a forged request is
indistinguishable from a real one.

Vulnerable pattern: a `POST /account/email` that updates the email and checks
only that a session cookie is present.


## Proof of concept (educational)

An attacker page the victim visits while logged in:

```html
<form action="https://bank.example/account/email" method="POST">
  <input type="hidden" name="email" value="attacker@evil.example">
</form>
<script>document.forms[0].submit()</script>
```

The browser sends the victim's cookie, and the email changes. This is the
standard OWASP CSRF illustration; the anti-CSRF token below breaks it because
the attacker cannot read or guess it.


## Detection (BlueTeam)

BlueTeam detection:

- Alert on state-changing requests whose `Origin` or `Referer` does not match
  the application origin.
- Monitor for missing or invalid CSRF tokens on protected endpoints.
- Watch for spikes in sensitive actions (email or password changes) correlated
  with external referers.


## Remediation

- Use the framework's anti-CSRF token (synchronizer token) on every
  state-changing request and verify it server side.
- Set session cookies `SameSite=Lax` or `Strict` as a strong baseline defense.
- For APIs, require a custom header that cross-site forms cannot set, or a
  bearer token rather than a cookie.
- Check `Origin` and `Referer` on sensitive endpoints as defense in depth.


## References

- https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html
- https://portswigger.net/web-security/csrf
