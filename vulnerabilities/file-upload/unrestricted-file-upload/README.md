# Unrestricted File Upload

> Category: A04:2021 - Insecure Design
> Risk: High

An upload feature that does not restrict type or storage can let an attacker store executable content or overwrite files.

This page is written for defenders. It explains the flaw, shows how it looks in
code, gives an educational proof-of-concept at the level used by public training
material (OWASP, PortSwigger, DVWA), and then focuses on detection and
remediation. It is not an attack tool and is not aimed at any live system.

## How it arises

This appears when uploads are trusted by their declared type or extension,
stored inside the web root, or served back with a content type the browser
executes.

Vulnerable pattern:

```php
// trusts the client-provided name and stores under the web root
move_uploaded_file($_FILES['f']['tmp_name'], "uploads/" . $_FILES['f']['name']);
```


## Proof of concept (educational)

If server side scripts in `uploads/` are executed, uploading a file with a
script extension and then requesting it can run it in the application context.
The flaw is executing uploaded content and trusting client metadata; storing
uploads outside the web root and serving them inertly removes it.


## Detection (BlueTeam)

BlueTeam detection:

- Alert on new files with executable or script extensions appearing in upload
  directories.
- Monitor requests that fetch uploaded files and result in script execution.
- Run uploaded files through anti-malware scanning and log the results.


## Remediation

- Validate type by content (magic bytes), not by extension or the client's
  content type, and enforce an allow list of permitted types.
- Store uploads outside the web root or in object storage, with generated
  random names, and serve them through a handler that sets a safe content type
  and `Content-Disposition: attachment`.
- Never execute uploaded content; disable script execution in upload paths.
- Enforce size limits and scan for malware.


## References

- https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html
- https://owasp.org/www-community/vulnerabilities/Unrestricted_File_Upload
