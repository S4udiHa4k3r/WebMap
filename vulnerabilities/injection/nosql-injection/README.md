# NoSQL Injection

> Category: A03:2021 - Injection
> Risk: High

Operator or query objects built from untrusted input let an attacker change the meaning of a NoSQL query, for example in MongoDB.

This page is written for defenders. It explains the flaw, shows how it looks in
code, gives an educational proof-of-concept at the level used by public training
material (OWASP, PortSwigger, DVWA), and then focuses on detection and
remediation. It is not an attack tool and is not aimed at any live system.

## How it arises

Document stores accept query objects. If a web framework parses request bodies
into native objects and passes them straight into a query, an attacker can
inject query operators.

Vulnerable pattern (Node.js + MongoDB):

```js
// body parsed as JSON, then used directly
db.users.findOne({ user: req.body.user, pass: req.body.pass });
```

If `req.body.pass` is an object rather than a string, it becomes an operator.


## Proof of concept (educational)

Sending this JSON body:

```json
{ "user": "admin", "pass": { "$ne": "" } }
```

makes the query match the admin whose password is not equal to the empty
string, bypassing the check. This is the well documented MongoDB operator
injection example. Query-string parsers that build arrays and objects
(`pass[$ne]=`) produce the same effect.


## Detection (BlueTeam)

BlueTeam detection:

- Alert when request parameters that should be strings arrive as objects or
  arrays.
- Log and review queries containing operator keys (`$ne`, `$gt`, `$where`,
  `$regex`) sourced from user input.
- `$where` and `mapReduce` run JavaScript server side; treat their use as a
  high-risk event worth monitoring.


## Remediation

- Cast and validate every field to its expected type before querying. Reject a
  password field that is not a string.
- Use a schema layer (for MongoDB, Mongoose with strict schemas) so operators
  cannot slip in.
- Disable server side JavaScript evaluation (`$where`, `mapReduce`) unless it
  is required.
- Sanitize keys that begin with `$` or contain a dot at the input boundary.


## References

- https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05.6-Testing_for_NoSQL_Injection
- https://cheatsheetseries.owasp.org/cheatsheets/Injection_Prevention_Cheat_Sheet.html
