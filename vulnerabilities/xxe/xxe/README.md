# XML External Entity (XXE) Injection

> Category: A05:2021 - Security Misconfiguration
> Risk: High

An XML parser configured to resolve external entities lets an attacker read local files, reach internal services, or cause denial of service.

This page is written for defenders. It explains the flaw, shows how it looks in
code, gives an educational proof-of-concept at the level used by public training
material (OWASP, PortSwigger, DVWA), and then focuses on detection and
remediation. It is not an attack tool and is not aimed at any live system.

## How it arises

XXE appears when an XML parser processes a document that defines external
entities and the parser is left with entity resolution enabled (the unsafe
default in several older libraries).

Vulnerable pattern (Java, default factory):

```java
DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
// external entity processing left enabled
DocumentBuilder db = dbf.newDocumentBuilder();
db.parse(userSuppliedXml);
```


## Proof of concept (educational)

A document declaring an external entity that points at a local file:

```xml
<?xml version="1.0"?>
<!DOCTYPE r [ <!ENTITY x SYSTEM "file:///etc/hostname"> ]>
<r>&x;</r>
```

If the parser resolves `&x;`, the file contents appear in the parsed result.
This is the textbook XXE file-read demonstration; disabling external entities
(below) removes it.


## Detection (BlueTeam)

BlueTeam detection:

- Alert on inbound XML containing `<!DOCTYPE` or `<!ENTITY`, especially with
  `SYSTEM` or `PUBLIC` identifiers.
- Monitor application servers for unexpected file reads and outbound requests
  triggered by XML parsing.


## Remediation

- Disable DTDs and external entity resolution in every XML parser:

```java
dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
```

- Prefer less complex data formats (JSON) where XML is not required.
- Keep parser libraries updated, since safe defaults improved over time.
- Apply the same hardening to SOAP, SVG, DOCX, and other XML-backed formats.


## References

- https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html
- https://owasp.org/www-community/vulnerabilities/XML_External_Entity_(XXE)_Processing
