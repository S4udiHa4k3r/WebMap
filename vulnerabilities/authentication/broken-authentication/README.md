# Broken Authentication

> Category: A07:2021 - Identification and Authentication Failures
> Risk: High

Weaknesses in login, credential storage, or recovery let attackers compromise accounts through guessing, stuffing, or flawed flows.

This page is written for defenders. It explains the flaw, shows how it looks in
code, gives an educational proof-of-concept at the level used by public training
material (OWASP, PortSwigger, DVWA), and then focuses on detection and
remediation. It is not an attack tool and is not aimed at any live system.

## How it arises

This class covers credential stuffing with no rate limit, weak or missing
password policy, plaintext or weakly hashed passwords, predictable reset tokens,
and user enumeration through different responses for valid and invalid users.

Vulnerable pattern (weak hashing):

```python
# fast, unsalted hash: trivial to crack if the database leaks
stored = hashlib.md5(password.encode()).hexdigest()
```


## Proof of concept (educational)

User enumeration example: a login form that answers "unknown user" for one case
and "wrong password" for another tells an attacker which usernames exist, which
feeds credential stuffing. The flaw is the distinguishable response, not any
single payload. Automated guessing against an endpoint with no lockout or rate
limit is the companion problem.


## Detection (BlueTeam)

BlueTeam detection:

- Alert on bursts of failed logins, logins from many IPs for one account, or
  one IP against many accounts (credential stuffing).
- Monitor for impossible travel and new-device logins.
- Track password reset volume and token usage.
- Feed known-breached credential lists to detect reused passwords.


## Remediation

- Store passwords with a slow, salted algorithm (bcrypt, scrypt, or Argon2id)
  at sensible work factors.
- Enforce rate limiting and account lockout or step-up challenges on login and
  reset.
- Offer and encourage multi-factor authentication.
- Return identical responses and timing for valid and invalid usernames.
- Use cryptographically random, single-use, expiring reset tokens.
- Prefer a vetted identity library or provider over a hand-rolled flow.


## References

- https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/
- https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html
- https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
