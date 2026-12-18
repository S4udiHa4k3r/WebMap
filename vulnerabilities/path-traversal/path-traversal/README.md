# Path Traversal (Directory Traversal) and LFI

> Category: A01:2021 - Broken Access Control
> Risk: High

User input used to build a file path lets an attacker escape the intended directory and read or include arbitrary files.

This page is written for defenders. It explains the flaw, shows how it looks in
code, gives an educational proof-of-concept at the level used by public training
material (OWASP, PortSwigger, DVWA), and then focuses on detection and
remediation. It is not an attack tool and is not aimed at any live system.

## How it arises

This appears when a filename or path from the request is joined to a base
directory without normalization and containment checks.

Vulnerable pattern:

```python
# name is user input; ../ sequences escape the intended folder
return open("/var/www/files/" + request.args["name"]).read()
```


## Proof of concept (educational)

Requesting a name that climbs out of the directory:

```
?name=../../../../etc/passwd
```

returns a file outside the intended folder. This is the defining traversal
example. Local file inclusion is the same flaw where the included file is then
executed or interpreted.


## Detection (BlueTeam)

BlueTeam detection:

- Alert on `../`, `..\`, encoded variants (`%2e%2e%2f`), and absolute paths in
  parameters that select files.
- Monitor for the web process reading sensitive files it never normally touches.


## Remediation

- Do not pass user input into file paths. Map user choices to a server side
  allow list of identifiers.
- If a path must be built, canonicalize it and verify the resolved real path
  stays within the intended base directory:

```python
base = os.path.realpath("/var/www/files")
full = os.path.realpath(os.path.join(base, name))
if not full.startswith(base + os.sep):
    abort(400)
```

- Run with least privilege so sensitive files are not readable by the web user.


## References

- https://owasp.org/www-community/attacks/Path_Traversal
- https://portswigger.net/web-security/file-path-traversal
