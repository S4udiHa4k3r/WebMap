# JSON Web Token (JWT) Weaknesses

> Category: A07:2021 - Identification and Authentication Failures
> Risk: High

Misconfigured JWT validation (accepting alg none, confusing algorithms, weak secrets) lets attackers forge tokens.

This page is written for defenders. It explains the flaw, shows how it looks in
code, gives an educational proof-of-concept at the level used by public training
material (OWASP, PortSwigger, DVWA), and then focuses on detection and
remediation. It is not an attack tool and is not aimed at any live system.

## How it arises

JWT problems appear when the server trusts the token's own header to choose how
to verify it, or accepts unsigned tokens, or signs with a guessable secret.

Vulnerable pattern (verification disabled or alg trusted from token):

```python
# decodes without verifying the signature
claims = jwt.decode(token, options={"verify_signature": False})
```


## Proof of concept (educational)

The `alg: none` concept: a token header requesting no algorithm, if accepted,
means the server skips signature checking and trusts the body as sent. The
algorithm-confusion concept (an RS256 verifier tricked into treating the public
key as an HMAC secret) is the other classic case. Both are configuration flaws;
pinning the algorithm server side defeats them.


## Detection (BlueTeam)

BlueTeam detection:

- Log and reject tokens whose header algorithm is not on the expected allow
  list; alert on `none` or unexpected algorithms.
- Monitor for tokens that fail signature verification.
- Alert on claims that should be immutable changing between requests.


## Remediation

- Pin the accepted algorithm on the server; never read it from the token to
  decide verification.
- Verify the signature, issuer, audience, and expiry on every request.
- Use strong, rotated keys; for HMAC use a long random secret, and prefer
  asymmetric signing where tokens cross trust boundaries.
- Keep token lifetimes short and support revocation for sensitive actions.
- Use a maintained JWT library and keep it current.


## References

- https://portswigger.net/web-security/jwt
- https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html
