# Cryptographic Failures and Sensitive Data Exposure

> Category: A02:2021 - Cryptographic Failures
> Risk: High

Sensitive data is transmitted or stored without adequate protection, or with weak or misused cryptography.

This page is written for defenders. It explains the flaw, shows how it looks in
code, gives an educational proof-of-concept at the level used by public training
material (OWASP, PortSwigger, DVWA), and then focuses on detection and
remediation. It is not an attack tool and is not aimed at any live system.

## How it arises

This appears when data in transit is not encrypted (plain HTTP), data at rest is
unencrypted or weakly hashed, weak algorithms or hard-coded keys are used, or
secrets are logged.

Vulnerable pattern: serving a login form over HTTP, or storing card or token
data in plaintext in the database.


## Proof of concept (educational)

On a plain-HTTP login, anyone on the network path can read credentials in
transit. The problem is the missing or misused cryptography; enforcing TLS and
proper storage (below) removes the exposure.


## Detection (BlueTeam)

BlueTeam detection:

- Alert on sensitive endpoints reachable over plain HTTP.
- Scan logs and repositories for secrets and for sensitive data written in
  clear text.
- Inventory where regulated data is stored and confirm encryption.


## Remediation

- Enforce TLS everywhere, redirect HTTP to HTTPS, and send HSTS.
- Encrypt sensitive data at rest with vetted algorithms (AES-GCM) and manage
  keys in a dedicated key store or KMS; never hard-code keys.
- Hash passwords with bcrypt, scrypt, or Argon2id (see broken authentication).
- Minimize what you collect and retain; mask data in logs and UIs.
- Keep secrets out of source control; use a secrets manager.


## References

- https://owasp.org/Top10/A02_2021-Cryptographic_Failures/
- https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html
