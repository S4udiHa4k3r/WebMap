<p align="center">
  <img src="assets/banner.svg" alt="WebMap" width="100%">
</p>

<p align="center">
  <b>A defense-focused reference map of web application vulnerabilities.</b><br>
  For every vulnerability: how it arises, how it is exploited, how to detect it, and how to close it.
</p>

<p align="center">
  <a href="#catalog"><img src="https://img.shields.io/badge/vulnerabilities-24-0ea5e9?style=flat-square" alt="count"></a>
  <a href="#catalog"><img src="https://img.shields.io/badge/categories-16-6366f1?style=flat-square" alt="categories"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-22c55e?style=flat-square" alt="license"></a>
  <img src="https://img.shields.io/badge/focus-BlueTeam-1e293b?style=flat-square" alt="blueteam">
</p>

---

## What WebMap is

WebMap is an open-source, educational reference for the vulnerability classes
that affect modern web applications. It is written for defenders: developers who
want to build securely, and BlueTeam engineers who need to detect and remediate.

Each vulnerability has its own page with a consistent structure:

1. How it arises - the root cause and how it looks in real code.
2. Proof of concept - an educational demonstration at the level used by public
   training material such as OWASP, the PortSwigger Web Security Academy, and
   lab environments like DVWA and WebGoat.
3. Detection (BlueTeam) - the logs, signatures, and signals that reveal it.
4. Remediation - the secure pattern and layered defenses that close it.

## What WebMap is not

WebMap is not an attack toolkit. It contains no automated exploitation tooling
and no payloads aimed at live systems. Proof-of-concept sections stay at the
canonical, well-documented teaching level and are always paired with detection
and remediation. Use this material only on systems you own or are explicitly
authorized to test.

## How to use it

- Browse the [catalog](catalog.md) for the full index grouped by category.
- Each entry lives at `vulnerabilities/<category>/<slug>/README.md`.
- Mapped to the [OWASP Top 10 (2021)](https://owasp.org/Top10/) so you can work
  category by category.

## Catalog

See [catalog.md](catalog.md) for the complete, always-current index. Categories:

| Area | Examples |
| --- | --- |
| Injection | SQL, Command, NoSQL, Server-Side Template Injection |
| Cross-Site Scripting | Reflected, Stored, DOM-based |
| Broken Access Control | IDOR, privilege escalation, path traversal, open redirect |
| Authentication | Broken authentication, session management, JWT weaknesses |
| Request Forgery | CSRF, SSRF |
| Data and Parsing | XXE, insecure deserialization, file upload |
| Configuration | Security misconfiguration, CORS, clickjacking, security headers |
| Cryptography | Cryptographic failures and sensitive data exposure |

## Project layout

```
WebMap/
  README.md
  catalog.md               generated index of every entry
  CONTRIBUTING.md          how to add or improve an entry
  SECURITY.md              responsible use and reporting
  assets/                  logo and banner
  vulnerabilities/
    <category>/
      <slug>/
        README.md          one complete entry
```

## Contributing

New entries and improvements are welcome. Every page follows the same template
(arises, proof of concept, detection, remediation, references), stays
educational, and keeps the defensive focus. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Released under the [MIT License](LICENSE).

## Disclaimer

This material is provided for education and defense. You are responsible for how
you use it. Test only systems you own or have written permission to assess.
Unauthorized testing of systems is illegal in most jurisdictions.
