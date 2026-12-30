<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/banner-dark.svg">
    <img src="assets/banner.svg" alt="WebMap" width="100%">
  </picture>
</p>

<p align="center">
  <b>A defense-focused reference map of web application vulnerabilities.</b><br>
  For every vulnerability: how it arises, how it is exploited, how to detect it, and how to close it.
</p>

<p align="center">
  <a href="#index"><img src="https://img.shields.io/badge/vulnerabilities-24-0ea5e9?style=flat-square" alt="count"></a>
  <a href="#index"><img src="https://img.shields.io/badge/categories-16-6366f1?style=flat-square" alt="categories"></a>
  <a href="tools/README.md"><img src="https://img.shields.io/badge/tools-top%2020-a855f7?style=flat-square" alt="tools"></a>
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

## Index

Every vulnerability is one click away. Each link opens its page, where the
vulnerable code (the script) and its fix are shown. The full table version lives
in [catalog.md](catalog.md).

<table>
<tr>
<td valign="top" width="50%">

<details open>
<summary><b>Injection</b></summary>

- [SQL Injection](vulnerabilities/injection/sql-injection/README.md) - Critical
- [OS Command Injection](vulnerabilities/injection/command-injection/README.md) - Critical
- [Server-Side Template Injection](vulnerabilities/injection/ssti/README.md) - Critical
- [NoSQL Injection](vulnerabilities/injection/nosql-injection/README.md) - High

</details>

<details open>
<summary><b>Cross-Site Scripting (XSS)</b></summary>

- [Reflected XSS](vulnerabilities/xss/reflected-xss/README.md) - High
- [Stored XSS](vulnerabilities/xss/stored-xss/README.md) - High
- [DOM-based XSS](vulnerabilities/xss/dom-xss/README.md) - High

</details>

<details open>
<summary><b>Broken Access Control</b></summary>

- [Insecure Direct Object Reference (IDOR)](vulnerabilities/broken-access-control/idor/README.md) - High
- [Privilege Escalation](vulnerabilities/broken-access-control/privilege-escalation/README.md) - High
- [Path Traversal and LFI](vulnerabilities/path-traversal/path-traversal/README.md) - High
- [Open Redirect](vulnerabilities/open-redirect/open-redirect/README.md) - Medium

</details>

<details open>
<summary><b>Authentication and Sessions</b></summary>

- [Broken Authentication](vulnerabilities/authentication/broken-authentication/README.md) - High
- [Session Management Weaknesses](vulnerabilities/authentication/session-management/README.md) - High
- [JSON Web Token (JWT) Weaknesses](vulnerabilities/authentication/jwt-attacks/README.md) - High

</details>

</td>
<td valign="top" width="50%">

<details open>
<summary><b>Request Forgery</b></summary>

- [Cross-Site Request Forgery (CSRF)](vulnerabilities/csrf/csrf/README.md) - Medium
- [Server-Side Request Forgery (SSRF)](vulnerabilities/ssrf/ssrf/README.md) - High

</details>

<details open>
<summary><b>Data and Parsing</b></summary>

- [XML External Entity (XXE)](vulnerabilities/xxe/xxe/README.md) - High
- [Insecure Deserialization](vulnerabilities/deserialization/insecure-deserialization/README.md) - Critical
- [Unrestricted File Upload](vulnerabilities/file-upload/unrestricted-file-upload/README.md) - High

</details>

<details open>
<summary><b>Configuration</b></summary>

- [Security Misconfiguration](vulnerabilities/security-misconfiguration/security-misconfiguration/README.md) - High
- [CORS Misconfiguration](vulnerabilities/cors/cors-misconfiguration/README.md) - Medium
- [Clickjacking](vulnerabilities/clickjacking/clickjacking/README.md) - Medium
- [Missing Security Headers](vulnerabilities/security-headers/security-headers/README.md) - Medium

</details>

<details open>
<summary><b>Cryptography</b></summary>

- [Cryptographic Failures and Sensitive Data Exposure](vulnerabilities/sensitive-data/sensitive-data-exposure/README.md) - High

</details>

</td>
</tr>
</table>

## Top 20 Web Security Tools

A reference of the most widely used, publicly documented web security tools,
each with an accurate description and its relevance to defenders. The full
write-up is in [tools/README.md](tools/README.md). Use any of them only on
systems you own or are explicitly authorized to test.

| # | Tool | Purpose |
| --- | --- | --- |
| 1 | [Burp Suite](tools/README.md#burp-suite) | Intercepting proxy and testing platform |
| 2 | [OWASP ZAP](tools/README.md#owasp-zap) | Open-source scanner and proxy |
| 3 | [Nmap](tools/README.md#nmap) | Host and port discovery |
| 4 | [Nuclei](tools/README.md#nuclei) | Template-based vulnerability scanner |
| 5 | [httpx](tools/README.md#httpx) | HTTP probing toolkit |
| 6 | [Katana](tools/README.md#katana) | Crawling and spidering |
| 7 | [OWASP Amass](tools/README.md#owasp-amass) | Attack-surface and subdomain mapping |
| 8 | [Subfinder](tools/README.md#subfinder) | Passive subdomain enumeration |
| 9 | [ffuf](tools/README.md#ffuf) | Fast web fuzzer and content discovery |
| 10 | [Gobuster](tools/README.md#gobuster) | Directory, DNS, and vhost brute-forcing |
| 11 | [Feroxbuster](tools/README.md#feroxbuster) | Recursive content discovery |
| 12 | [Wfuzz](tools/README.md#wfuzz) | Web application fuzzer |
| 13 | [Nikto](tools/README.md#nikto) | Web server scanner |
| 14 | [WPScan](tools/README.md#wpscan) | WordPress security scanner |
| 15 | [sqlmap](tools/README.md#sqlmap) | SQL injection detection |
| 16 | [Wappalyzer](tools/README.md#wappalyzer) | Technology fingerprinting |
| 17 | [testssl.sh](tools/README.md#testsslsh) | TLS/SSL configuration analysis |
| 18 | [THC-Hydra](tools/README.md#thc-hydra) | Authentication strength testing |
| 19 | [Hashcat](tools/README.md#hashcat) | Password hash strength assessment |
| 20 | [Metasploit Framework](tools/README.md#metasploit-framework) | Exploitation and purple-team framework |

## Project layout

```
WebMap/
  README.md
  catalog.md               generated index of every entry
  CONTRIBUTING.md          how to add or improve an entry
  SECURITY.md              responsible use and reporting
  build.py                 generator for the catalog, entries, and tools page
  assets/                  logo and banner
  tools/
    README.md              Top 20 web security tools, explained
  vulnerabilities/
    <category>/
      <slug>/
        README.md          one complete entry
```

## Contributing

New entries and improvements are welcome. Every page follows the same template
(arises, proof of concept, detection, remediation, references), stays
educational, and keeps the defensive focus. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Author

Created and maintained by **S4udiHa4k3r**.
GitHub: [@S4udiHa4k3r](https://github.com/S4udiHa4k3r) - Website: [1337te4m.online](https://1337te4m.online)

## License

Released under the [MIT License](LICENSE).

## Disclaimer

This material is provided for education and defense. You are responsible for how
you use it. Test only systems you own or have written permission to assess.
Unauthorized testing of systems is illegal in most jurisdictions.
