# Clickjacking (UI Redress)

> Category: A05:2021 - Security Misconfiguration
> Risk: Medium

A page framed invisibly by an attacker site tricks the user into clicking controls they cannot see.

This page is written for defenders. It explains the flaw, shows how it looks in
code, gives an educational proof-of-concept at the level used by public training
material (OWASP, PortSwigger, DVWA), and then focuses on detection and
remediation. It is not an attack tool and is not aimed at any live system.

## How it arises

This appears when an application allows itself to be framed by other origins and
has sensitive one-click actions.

Vulnerable condition: no `X-Frame-Options` or framing-control CSP, so an
attacker can overlay the target in a transparent iframe.


## Proof of concept (educational)

The attacker frames the target, sets the iframe transparent, and places bait
over a sensitive button, so the victim's click lands on the hidden control.
Frame-busting via headers (below) prevents the framing entirely.


## Detection (BlueTeam)

BlueTeam detection:

- Audit responses for a missing framing policy on sensitive pages.
- CSP violation reports can indicate framing attempts when a policy is present.


## Remediation

- Set `Content-Security-Policy: frame-ancestors 'self'` (or an explicit allow
  list), the modern control.
- Set `X-Frame-Options: DENY` or `SAMEORIGIN` for older browsers.
- For critical actions, require re-authentication or a confirmation step that
  framing cannot satisfy.


## References

- https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html
- https://owasp.org/www-community/attacks/Clickjacking
