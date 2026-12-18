# CORS Misconfiguration

> Category: A05:2021 - Security Misconfiguration
> Risk: Medium

An over-permissive Cross-Origin Resource Sharing policy lets untrusted origins read authenticated responses.

This page is written for defenders. It explains the flaw, shows how it looks in
code, gives an educational proof-of-concept at the level used by public training
material (OWASP, PortSwigger, DVWA), and then focuses on detection and
remediation. It is not an attack tool and is not aimed at any live system.

## How it arises

This appears when the server reflects the request `Origin` into
`Access-Control-Allow-Origin` and also allows credentials, or uses a wildcard
with credentials.

Vulnerable pattern:

```python
# reflects any origin and allows credentials: any site can read responses
resp.headers["Access-Control-Allow-Origin"] = request.headers["Origin"]
resp.headers["Access-Control-Allow-Credentials"] = "true"
```


## Proof of concept (educational)

A malicious origin makes a credentialed cross-origin request; because the
server reflects the origin and allows credentials, the attacker's script can
read the authenticated response. The fix is an explicit allow list and not
combining wildcard with credentials.


## Detection (BlueTeam)

BlueTeam detection:

- Audit responses for `Access-Control-Allow-Origin` that reflect arbitrary
  origins or use `*` together with credentials.
- Alert on unexpected origins appearing in CORS responses.


## Remediation

- Maintain an explicit allow list of trusted origins and echo only a match.
- Never send `Access-Control-Allow-Credentials: true` with a wildcard origin.
- Keep allowed methods and headers minimal.
- Remember CORS controls who may read a response; it is not an access control
  for the data itself, so still authorize requests.


## References

- https://portswigger.net/web-security/cors
- https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html
