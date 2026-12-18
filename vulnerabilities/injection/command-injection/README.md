# OS Command Injection

> Category: A03:2021 - Injection
> Risk: Critical

User input reaches a shell command, so the attacker runs arbitrary operating system commands with the privileges of the web process.

This page is written for defenders. It explains the flaw, shows how it looks in
code, gives an educational proof-of-concept at the level used by public training
material (OWASP, PortSwigger, DVWA), and then focuses on detection and
remediation. It is not an attack tool and is not aimed at any live system.

## How it arises

Command injection appears when an application builds a shell command string
from user input and hands it to a shell.

Vulnerable pattern (Node.js):

```js
const { exec } = require("child_process");
// host comes from the request
exec("ping -c 1 " + host, (err, stdout) => res.send(stdout));
```

Vulnerable pattern (Python):

```python
os.system("nslookup " + domain)   # domain is attacker controlled
```

The shell interprets metacharacters (`;`, `|`, `&&`, backticks, `$()`), so any
of them lets the attacker append a second command.


## Proof of concept (educational)

Against the ping example, submitting the host value:

```
127.0.0.1; id
```

runs `ping -c 1 127.0.0.1; id` and the output of `id` is returned. This is the
standard OWASP teaching example of the flaw. Blind variants use time delays
(`; sleep 10`) or out-of-band DNS lookups when output is not reflected.


## Detection (BlueTeam)

BlueTeam detection:

- Monitor for shell metacharacters in parameters that feed system utilities.
- Alert when the web user spawns unexpected child processes (a web server that
  suddenly runs `id`, `whoami`, `curl`, `/bin/sh`). EDR and auditd process
  creation logs are the right source.
- Baseline the normal process tree of the application; deviations are high
  signal.
- Egress monitoring catches out-of-band callbacks from blind injection.


## Remediation

Do not pass user input to a shell. Prefer APIs that take an argument array and
never invoke a shell:

```js
const { execFile } = require("child_process");
execFile("ping", ["-c", "1", host]);   // no shell, host is a single argument
```

```python
subprocess.run(["nslookup", domain], shell=False)
```

Layered defenses:

- Validate input against a strict allow list (for a hostname, match a hostname
  regex and reject everything else).
- Avoid calling external binaries at all when a library call exists.
- Run the web process with least privilege and in a restricted container so a
  successful injection yields little.


## References

- https://owasp.org/www-community/attacks/Command_Injection
- https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html
