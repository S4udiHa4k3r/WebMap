# Insecure Direct Object Reference (IDOR)

> Category: A01:2021 - Broken Access Control
> Risk: High

The application exposes a reference to an object and trusts the client's supplied identifier without checking that the user is allowed to access that object.

This page is written for defenders. It explains the flaw, shows how it looks in
code, gives an educational proof-of-concept at the level used by public training
material (OWASP, PortSwigger, DVWA), and then focuses on detection and
remediation. It is not an attack tool and is not aimed at any live system.

## How it arises

IDOR appears when an endpoint uses a client-supplied identifier to fetch an
object but never verifies ownership or authorization.

Vulnerable pattern:

```python
@app.get("/invoice/<int:invoice_id>")
def invoice(invoice_id):
    # fetched by id only, no check that it belongs to the current user
    return db.invoices.get(invoice_id)
```


## Proof of concept (educational)

A logged-in user requests their own invoice:

```
GET /invoice/1001
```

then changes the number:

```
GET /invoice/1002
```

and receives another user's invoice. This is the defining example of broken
object-level authorization. Sequential or guessable identifiers make it
trivial, but the flaw is the missing check, not the id format.


## Detection (BlueTeam)

BlueTeam detection:

- Alert when one account accesses many distinct object identifiers in a short
  window, or accesses ids far outside its normal range.
- Log authorization decisions, not just authentication, so a denied access is
  an auditable event.
- Compare the owner of each returned object against the session principal in
  logs during testing.


## Remediation

- Enforce object-level authorization on every request: check that the current
  user owns or may access the object before returning it.

```python
obj = db.invoices.get(invoice_id)
if obj.owner_id != current_user.id:
    abort(403)
```

- Prefer indirect references scoped to the session where practical, but note
  that unguessable identifiers (UUIDs) are not a substitute for an access check.
- Centralize authorization in middleware or a policy layer so no endpoint can
  forget it.


## References

- https://owasp.org/Top10/A01_2021-Broken_Access_Control/
- https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html
