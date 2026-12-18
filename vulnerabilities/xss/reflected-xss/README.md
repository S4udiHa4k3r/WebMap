# Reflected Cross-Site Scripting (XSS)

> Category: A03:2021 - Injection
> Risk: High

Input from a request is reflected into the response without encoding, so the attacker's script runs in the victim's browser.

This page is written for defenders. It explains the flaw, shows how it looks in
code, gives an educational proof-of-concept at the level used by public training
material (OWASP, PortSwigger, DVWA), and then focuses on detection and
remediation. It is not an attack tool and is not aimed at any live system.

## How it arises

Reflected XSS appears when a value taken from the request is written into the
HTML response without output encoding.

Vulnerable pattern (Express + template that does not escape):

```js
// q is echoed straight back into the page
res.send("<p>No results for " + req.query.q + "</p>");
```

The browser parses the reflected value as HTML, so markup in `q` becomes part
of the page.


## Proof of concept (educational)

A link crafted by the attacker and sent to a victim:

```
https://site.example/search?q=<script>alert(document.domain)</script>
```

When the victim opens it, the script runs in their session on `site.example`.
`alert(document.domain)` is the harmless canonical proof used in every XSS
lab to show that script executes; real abuse would target cookies or actions,
which is exactly what the remediation below prevents.


## Detection (BlueTeam)

BlueTeam detection:

- Log requests whose parameters contain `<script`, `onerror=`, `onload=`,
  `javascript:`, or encoded variants, especially when reflected in the response.
- A WAF with the OWASP CRS flags common XSS signatures.
- Content-Security-Policy violation reports (report-uri or report-to) are a
  strong runtime signal that injected script tried to run.
- Browser error monitoring that spikes on one endpoint can indicate probing.


## Remediation

- Contextually output-encode every piece of untrusted data when writing it into
  HTML, attributes, JavaScript, or URLs. Use the framework's auto-escaping and
  do not disable it (`|safe`, `dangerouslySetInnerHTML`, `v-html` are the places
  bugs hide).
- Set a strong Content-Security-Policy as defense in depth, for example a
  nonce-based policy that blocks inline script.
- Set cookies `HttpOnly` so script cannot read the session cookie.
- Prefer frameworks (React, Angular) that encode by default.


## References

- https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html
- https://portswigger.net/web-security/cross-site-scripting/reflected
