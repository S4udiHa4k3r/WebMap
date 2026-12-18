# Security Misconfiguration

> Category: A05:2021 - Security Misconfiguration
> Risk: High

Insecure defaults, verbose errors, open admin interfaces, and unpatched components expose the application.

This page is written for defenders. It explains the flaw, shows how it looks in
code, gives an educational proof-of-concept at the level used by public training
material (OWASP, PortSwigger, DVWA), and then focuses on detection and
remediation. It is not an attack tool and is not aimed at any live system.

## How it arises

This broad class covers default credentials left in place, directory listing
enabled, stack traces returned to users, debug mode in production, unnecessary
services and ports open, and missing hardening on frameworks and servers.

Vulnerable pattern: a framework running with `DEBUG = True` in production, so an
error page reveals source, configuration, and environment values.


## Proof of concept (educational)

Triggering an error on a debug-enabled app returns an interactive stack trace
containing settings and sometimes secrets. The flaw is the production debug
configuration; disabling it and returning generic errors (below) closes it.


## Detection (BlueTeam)

BlueTeam detection:

- Scan regularly for default credentials, open management ports, and directory
  listing.
- Alert on verbose error responses (stack traces, framework banners) reaching
  clients.
- Track component versions against known-vulnerable releases.


## Remediation

- Harden by a repeatable, reviewed configuration baseline; disable debug and
  directory listing in production.
- Return generic error pages; log details server side only.
- Remove default accounts, sample apps, and unused features.
- Keep an inventory and patch cadence for all components.
- Send security headers (see the security-headers entry).


## References

- https://owasp.org/Top10/A05_2021-Security_Misconfiguration/
- https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html
