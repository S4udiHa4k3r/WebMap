# SQL Injection (SQLi)

> Category: A03:2021 - Injection
> Risk: Critical

Untrusted input is concatenated into a SQL query, letting an attacker change the query logic, read or modify data, and sometimes reach the host.

This page is written for defenders. It explains the flaw, shows how it looks in
code, gives an educational proof-of-concept at the level used by public training
material (OWASP, PortSwigger, DVWA), and then focuses on detection and
remediation. It is not an attack tool and is not aimed at any live system.

## How it arises

SQL injection appears whenever input from the request (query string, body,
header, cookie) is placed into a SQL statement as text instead of as a bound
parameter. The database cannot tell the difference between the developer's
query and the attacker's added clause, so both run.

Vulnerable pattern (PHP + MySQL):

```php
// $_GET['id'] arrives as raw text from the client
$id = $_GET['id'];
$sql = "SELECT name, email FROM users WHERE id = " . $id;
$res = mysqli_query($conn, $sql);
```

Vulnerable pattern (Python, string formatting):

```python
# username comes straight from the login form
cur.execute("SELECT * FROM users WHERE name = '%s'" % username)
```

The root cause is the same in every language: data and code share one channel.


## Proof of concept (educational)

Given the first example, a request such as:

```
GET /user?id=1 OR 1=1
```

turns the query into `... WHERE id = 1 OR 1=1`, which matches every row.

Classic authentication bypass against the second example, sending the username:

```
' OR '1'='1' --
```

produces `... WHERE name = '' OR '1'='1' -- '` and the password check is
commented out. These are the canonical teaching payloads used by OWASP and lab
environments such as DVWA. They demonstrate the class of flaw; they are not a
tool aimed at any live system.

UNION-based reads and blind (boolean or time based) techniques follow the same
principle: the injected text extends the original query.


## Detection (BlueTeam)

BlueTeam detection:

- Log every database error. A spike in SQL syntax errors is a strong signal of
  probing.
- Watch application logs for query fragments in parameters: `UNION SELECT`,
  `OR 1=1`, `SLEEP(`, `BENCHMARK(`, `information_schema`, stacked `;`.
- A WAF (ModSecurity with the OWASP Core Rule Set) flags common SQLi signatures.
  Treat WAF alerts as detection, not as a fix.
- Database activity monitoring: alert on queries that read `information_schema`
  or `mysql.user`, or on unusually large result sets from a user-facing account.
- Enforce least privilege so the application account cannot read system tables;
  a denied permission produces a clean audit event.


## Remediation

The fix is to separate code from data with parameterized queries (prepared
statements). Never build SQL by string concatenation.

```python
cur.execute("SELECT * FROM users WHERE name = %s", (username,))
```

```php
$stmt = $pdo->prepare("SELECT name, email FROM users WHERE id = :id");
$stmt->execute([':id' => $id]);
```

Layered defenses:

- Use an ORM or query builder that parameterizes by default, and avoid its raw
  escape hatches.
- Validate input against an allow list for structural parts that cannot be
  parameterized (column and table names, sort direction).
- Apply least privilege to the database account.
- Keep stored procedures parameterized too; dynamic SQL inside a procedure is
  still injectable.


## References

- https://owasp.org/Top10/A03_2021-Injection/
- https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html
- https://portswigger.net/web-security/sql-injection
