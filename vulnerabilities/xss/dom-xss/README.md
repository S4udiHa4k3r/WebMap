# DOM-based Cross-Site Scripting (XSS)

> Category: A03:2021 - Injection
> Risk: High

Client side JavaScript takes attacker-controlled data from a source (such as the URL) and writes it to a dangerous sink in the DOM.

This page is written for defenders. It explains the flaw, shows how it looks in
code, gives an educational proof-of-concept at the level used by public training
material (OWASP, PortSwigger, DVWA), and then focuses on detection and
remediation. It is not an attack tool and is not aimed at any live system.

## How it arises

DOM XSS lives entirely in the browser. A script reads from a source the
attacker controls (`location.hash`, `location.search`, `document.referrer`) and
passes it to a sink that parses HTML or executes code (`innerHTML`,
`document.write`, `eval`, `setTimeout` with a string).

Vulnerable pattern:

```js
// reads the fragment and writes it as HTML
document.getElementById("out").innerHTML = location.hash.slice(1);
```


## Proof of concept (educational)

A URL such as:

```
https://site.example/#<img src=x onerror=alert(1)>
```

causes the page's own script to insert the markup into the DOM via `innerHTML`,
and the script runs. The server never sees the payload (the fragment is not
sent), which is why server side filters and many WAFs miss it.


## Detection (BlueTeam)

BlueTeam detection:

- Server side logging does not see fragment-based payloads, so rely on CSP
  violation reports and client side error and security monitoring.
- Static analysis of front end code for dangerous source-to-sink flows
  (linters and tools such as the DOM Invader approach) during CI.
- Review third party scripts, since they often introduce DOM sinks.


## Remediation

- Avoid dangerous sinks. Use `textContent` instead of `innerHTML`, and avoid
  `eval`, `document.write`, and string-argument timers.
- When HTML is unavoidable, sanitize with DOMPurify before insertion.
- Adopt Trusted Types (`Content-Security-Policy: require-trusted-types-for
  'script'`) so the browser blocks unsafe assignments to sinks.
- Frameworks that bind data as text by default remove most DOM XSS.


## References

- https://portswigger.net/web-security/cross-site-scripting/dom-based
- https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html
