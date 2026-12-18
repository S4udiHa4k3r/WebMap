# Contributing to WebMap

Thank you for helping build a clear, defense-focused reference. Contributions of
new vulnerability entries, improved detection guidance, and better remediation
examples are all welcome.

## Principles

- Defensive focus. Every entry must help a reader build securely or detect and
  remediate. Proof-of-concept sections stay at the canonical teaching level used
  by public material (OWASP, PortSwigger, DVWA, WebGoat). No automated
  exploitation tooling and no payloads aimed at live systems.
- Accuracy. Prefer primary sources (OWASP cheat sheets, vendor documentation,
  the OWASP Testing Guide). Cite them.
- Clarity. Short sentences, concrete code, no filler.

## Style rules for this repository

- No emojis anywhere.
- Use the hyphen "-" only. Do not use the em dash or en dash.
- Wrap prose at a readable width and use fenced code blocks with a language tag.

## Entry template

Create `vulnerabilities/<category>/<slug>/README.md` with these sections, in this
order:

```
# Title

> Category: <OWASP category>
> Risk: <Critical | High | Medium | Low>

One-paragraph summary.

## How it arises
Root cause and a short vulnerable code example.

## Proof of concept (educational)
Canonical teaching demonstration, paired with a note on scope.

## Detection (BlueTeam)
Logs, signatures, and signals a defender can use.

## Remediation
The secure pattern and layered defenses, with a code example.

## References
Primary sources, one per line.
```

## Adding an entry through the generator

The catalog and entries are produced by `build.py` in the project tooling so the
index stays consistent. Add your entry to the generator and run it, or submit
the Markdown and a maintainer will fold it in.

## Pull requests

- One vulnerability per pull request keeps review simple.
- Confirm the file is free of emojis and em dashes before submitting.
- Include references for any claim about exploitation or remediation.
