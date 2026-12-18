# Stored Cross-Site Scripting (XSS)

> Category: A03:2021 - Injection
> Risk: High

Malicious markup is saved by the application (a comment, profile field) and served to other users, running script in their browsers.

This page is written for defenders. It explains the flaw, shows how it looks in
code, gives an educational proof-of-concept at the level used by public training
material (OWASP, PortSwigger, DVWA), and then focuses on detection and
remediation. It is not an attack tool and is not aimed at any live system.

## How it arises

Stored XSS appears when user content is persisted and later rendered to other
users without encoding. It is more severe than reflected XSS because no social
engineering is needed; every viewer of the content is affected.

Vulnerable pattern (comment rendered raw):

```js
// comment.body was saved from a form and is now rendered unescaped
page += "<div class='comment'>" + comment.body + "</div>";
```


## Proof of concept (educational)

An attacker posts a comment whose body is:

```
<img src=x onerror=alert(document.domain)>
```

Every user who later views the thread runs the script. The `onerror` image
trick is the standard teaching payload; it shows execution without needing a
`<script>` tag, which matters because many naive filters only strip `<script>`.


## Detection (BlueTeam)

BlueTeam detection:

- Scan stored user content for HTML and script patterns at write time and at
  render time; alert on markup in fields that should be plain text.
- CSP violation reports catch injected script trying to execute in viewers'
  browsers.
- Periodically audit stored fields (comments, display names, bios) for tags.


## Remediation

- Output-encode on render for the exact context, the same as reflected XSS. The
  canonical fix is encode-on-output, not just filter-on-input.
- If the feature must allow rich text, sanitize with a vetted library against a
  strict allow list (DOMPurify on the client, a server side sanitizer as well).
  Never write your own HTML sanitizer.
- Apply a strong CSP and `HttpOnly` cookies as layered defenses.
- Store raw input, encode at output, so the same data is safe in every context.


## References

- https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html
- https://portswigger.net/web-security/cross-site-scripting/stored
