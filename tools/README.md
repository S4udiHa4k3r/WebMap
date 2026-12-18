# Top 20 Web Security Tools

A curated reference of widely used, publicly documented tools for web security work, with a short, accurate description of each and its relevance to defenders. They are grouped by purpose.

> Use any of these tools only against systems you own or are explicitly authorized in writing to test. Unauthorized testing is illegal in most jurisdictions. This page describes what each tool is for; it is not a step-by-step attack guide.

## Index

1. [Burp Suite](#burp-suite) - Proxies and testing platforms
2. [OWASP ZAP](#owasp-zap) - Proxies and testing platforms
3. [Nmap](#nmap) - Discovery and mapping
4. [Nuclei](#nuclei) - Discovery and mapping
5. [httpx](#httpx) - Discovery and mapping
6. [Katana](#katana) - Discovery and mapping
7. [OWASP Amass](#owasp-amass) - Attack surface and subdomains
8. [Subfinder](#subfinder) - Attack surface and subdomains
9. [ffuf](#ffuf) - Content and parameter discovery
10. [Gobuster](#gobuster) - Content and parameter discovery
11. [Feroxbuster](#feroxbuster) - Content and parameter discovery
12. [Wfuzz](#wfuzz) - Content and parameter discovery
13. [Nikto](#nikto) - Scanners
14. [WPScan](#wpscan) - Scanners
15. [sqlmap](#sqlmap) - Vulnerability-specific tools
16. [Wappalyzer](#wappalyzer) - Vulnerability-specific tools
17. [testssl.sh](#testsslsh) - TLS and transport
18. [THC-Hydra](#thc-hydra) - Credential and authentication testing
19. [Hashcat](#hashcat) - Credential and authentication testing
20. [Metasploit Framework](#metasploit-framework) - Exploitation frameworks

---

## Proxies and testing platforms

### Burp Suite

An integrated web application security testing platform from PortSwigger, built around an intercepting proxy. It lets a tester view and modify the HTTP/S traffic between a browser and an application, then replay and manipulate requests with Repeater, automate them with Intruder, and run an automated scanner (Professional edition). It is the de facto standard for manual web testing.

Defensive use: Defenders use it to reproduce reported issues precisely, to validate that a fix actually blocks a crafted request, and to understand exactly what an attacker sees.

Site: https://portswigger.net/burp

### OWASP ZAP

The Zed Attack Proxy is a free, open-source web application scanner and intercepting proxy. It offers passive scanning of traffic, an active scanner, a spider, and a scripting engine, and it runs headless for automation. It is the leading open-source alternative to a commercial proxy.

Defensive use: Its headless mode and API make it a common choice for automated security regression testing inside CI pipelines, so a build fails when a known class of issue reappears.

Site: https://www.zaproxy.org/

## Discovery and mapping

### Nmap

The network mapper is the standard tool for host discovery and port scanning. Its Scripting Engine (NSE) adds service and version detection and a large library of checks for common exposures. For web work it reveals which hosts, ports, and services make up the attack surface.

Defensive use: BlueTeam uses it to inventory exposed services, confirm that firewall rules match intent, and detect services that should not be reachable.

Site: https://nmap.org/

### Nuclei

A fast, template-based vulnerability scanner from ProjectDiscovery. Checks are written as YAML templates, and a large community template set covers known CVEs, default credentials, exposures, and misconfigurations. It is built to scan many targets quickly and consistently.

Defensive use: It is one of the best continuous-monitoring tools for defenders: run the template set on a schedule across your own assets to catch newly disclosed issues early.

Site: https://github.com/projectdiscovery/nuclei

### httpx

A fast, multi-purpose HTTP toolkit from ProjectDiscovery that probes lists of hosts to find live web servers and reports status codes, titles, technologies, TLS data, and redirects. It is the usual first pass to turn a list of hosts into a list of real web endpoints.

Defensive use: Useful for attack-surface management: quickly enumerate which of your domains and subdomains actually serve web content and how they respond.

Site: https://github.com/projectdiscovery/httpx

### Katana

A modern crawling and spidering framework from ProjectDiscovery that maps an application's endpoints, including those reached only through client-side JavaScript. It produces a thorough list of URLs and parameters for further review.

Defensive use: Helps defenders and developers see the full set of exposed endpoints an application presents, including forgotten or undocumented ones.

Site: https://github.com/projectdiscovery/katana

## Attack surface and subdomains

### OWASP Amass

An OWASP project for in-depth attack-surface mapping and external asset discovery. It combines many passive data sources with active resolution to enumerate subdomains and related infrastructure, building a picture of an organization's internet-facing footprint.

Defensive use: A core attack-surface-management tool: find subdomains and assets you forgot you owned before someone else does.

Site: https://github.com/owasp-amass/amass

### Subfinder

A passive subdomain enumeration tool from ProjectDiscovery that queries public sources (certificate transparency logs, DNS datasets, search APIs) to list subdomains quickly and quietly, without touching the target directly.

Defensive use: Run it against your own domains regularly to keep an inventory of subdomains and spot unexpected or stale ones.

Site: https://github.com/projectdiscovery/subfinder

## Content and parameter discovery

### ffuf

Fuzz Faster U Fool is a fast web fuzzer written in Go. By substituting a wordlist into a marked position in a request, it discovers hidden directories and files, virtual hosts, and valid parameter names and values. Speed and flexible filtering make it a favorite for content discovery.

Defensive use: Defenders use it to find forgotten or unlinked endpoints (backups, admin panels, debug routes) on their own sites so they can be removed or protected.

Site: https://github.com/ffuf/ffuf

### Gobuster

A Go tool that brute-forces URIs (directories and files), DNS subdomains, and virtual hosts against a target using wordlists. It is simple, fast, and widely used for content discovery.

Defensive use: Good for confirming what is actually reachable under a domain and catching sensitive paths that should not be exposed.

Site: https://github.com/OJ/gobuster

### Feroxbuster

A fast, recursive content-discovery tool written in Rust. It automatically recurses into directories it finds, making it effective at mapping deep directory structures.

Defensive use: Helps surface nested exposed content on your own applications that a single-level scan would miss.

Site: https://github.com/epi052/feroxbuster

### Wfuzz

A flexible web application fuzzer that replaces markers in a request with wordlist entries to brute-force parameters, headers, directories, and form values, with rich filtering of responses. It is a long-standing, scriptable fuzzing tool.

Defensive use: Useful for testing that your own input handling and rate limiting behave correctly under many varied inputs.

Site: https://github.com/xmendez/wfuzz

## Scanners

### Nikto

An open-source web server scanner that checks for thousands of potentially dangerous files, outdated server components, and common misconfigurations. It is noisy and quick, intended as a broad first look rather than a precise tool.

Defensive use: A fast baseline scan of your own servers to catch obvious misconfigurations and leftover files.

Site: https://cirt.net/Nikto2

### WPScan

A security scanner focused on WordPress. It enumerates installed plugins, themes, and users, and flags versions with known vulnerabilities using a maintained database. WordPress plugins are a frequent source of issues, so a dedicated scanner is valuable.

Defensive use: Run it on your own WordPress sites to find vulnerable or outdated plugins and themes before they are exploited.

Site: https://wpscan.com/

## Vulnerability-specific tools

### sqlmap

An open-source tool that automates the detection and, in authorized testing, the exploitation of SQL injection flaws across many database back ends. It is the reference tool for confirming whether a parameter is injectable. See this repository's SQL injection entry for how the flaw arises and how to prevent it.

Defensive use: Defenders and QA use it in authorized tests to confirm that parameterized queries have actually closed an injection point.

Site: https://sqlmap.org/

### Wappalyzer

A technology fingerprinting tool, available as a browser extension and CLI, that identifies the frameworks, CMS, libraries, analytics, and servers a site uses. Knowing the stack guides which known issues and version checks are relevant.

Defensive use: Helps you confirm what technologies your public sites actually expose and whether any reveal unnecessary version detail.

Site: https://www.wappalyzer.com/

## TLS and transport

### testssl.sh

A command-line tool that checks a server's TLS/SSL configuration: supported protocol versions, cipher suites, certificate details, and a wide set of known transport weaknesses. It runs from a single script with no installation.

Defensive use: A go-to for defenders to verify TLS hardening, catch weak ciphers or expiring certificates, and confirm HSTS and protocol settings.

Site: https://testssl.sh/

## Credential and authentication testing

### THC-Hydra

A fast network login tool that tests credentials across many protocols, including web login forms. In authorized testing it measures how an authentication endpoint stands up to online guessing. See the broken authentication entry for defenses.

Defensive use: Used in sanctioned tests to verify that rate limiting, lockout, and multi-factor authentication actually blunt online guessing on your own login endpoints.

Site: https://github.com/vanhauser-thc/thc-hydra

### Hashcat

An advanced, GPU-accelerated password-recovery tool that works offline against captured password hashes. Security teams use it to measure how resistant their stored hashes and password policy are to cracking. See the password storage guidance in the broken authentication entry.

Defensive use: A standard blue-team exercise: crack a sample of your own password hashes to prove the hashing algorithm and policy are strong enough.

Site: https://hashcat.net/hashcat/

## Exploitation frameworks

### Metasploit Framework

An open-source penetration-testing framework from Rapid7 that provides a large, maintained library of modules for discovery, exploitation, and post-exploitation, with consistent tooling around them. It is the best known framework for authorized offensive security testing and training.

Defensive use: Defenders use it in controlled labs and purple-team exercises to validate detections, test whether a patch holds, and tune alerting against realistic activity.

Site: https://www.metasploit.com/

---

Looking for the vulnerabilities these tools test for? See the [vulnerability catalog](../catalog.md).
