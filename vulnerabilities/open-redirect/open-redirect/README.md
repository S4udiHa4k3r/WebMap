# Open Redirect

> Category: A01:2021 - Broken Access Control
> Risk: Medium

A redirect target taken from user input without validation lets an attacker send victims to an arbitrary site under a trusted link.

This page is written for defenders. It explains the flaw, shows how it looks in
code, gives an educational proof-of-concept at the level used by public training
material (OWASP, PortSwigger, DVWA), and then focuses on detection and
remediation. It is not an attack tool and is not aimed at any live system.

## How it arises

This appears when a redirect uses a user-supplied URL directly.

Vulnerable pattern:

```python
# next is user input, used as the redirect target with no check
return redirect(request.args["next"])
```


## Proof of concept (educational)

A link that looks like it belongs to the trusted site but bounces elsewhere:

```
https://site.example/login?next=https://evil.example
```

After login the user lands on the attacker's page. Open redirects also help
phishing and can chain with OAuth flows. Validating the target (below) removes
the abuse.


## Detection (BlueTeam)

BlueTeam detection:

- Log redirect targets and alert when they point to external hosts.
- Review `next`, `return`, `url`, and similar parameters for absolute external
  URLs.


## Remediation

- Allow only relative paths, or validate the target host against an allow list.
- Prefer mapping a short server side key to a known destination instead of
  accepting a full URL.
- Reject protocol-relative (`//evil.example`) and absolute external targets.


## References

- https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html
- https://owasp.org/www-community/attacks/Unvalidated_Redirects_and_Forwards
