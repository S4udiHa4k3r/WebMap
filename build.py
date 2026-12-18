#!/usr/bin/env python3
"""
WebMap content generator.
Writes an educational, defense-focused (BlueTeam) reference of web
vulnerabilities. For each vulnerability: root cause, how it appears in code,
an educational proof-of-concept, detection guidance, and remediation.

Style rules enforced for this project:
  - no emojis
  - hyphen "-" only, never the em dash
"""

import os
import sys
import pathlib
import textwrap

ROOT = pathlib.Path(__file__).resolve().parent
VULN_ROOT = ROOT / "vulnerabilities"

# ---------------------------------------------------------------------------
# Each entry:
#   category, slug, title, owasp, risk, summary,
#   arises, poc, detect, remediate, refs
# All free-text fields are markdown bodies.
# ---------------------------------------------------------------------------

V = []


def add(**kw):
    V.append(kw)


add(
    category="injection",
    slug="sql-injection",
    title="SQL Injection (SQLi)",
    owasp="A03:2021 - Injection",
    risk="Critical",
    summary="Untrusted input is concatenated into a SQL query, letting an attacker change the query logic, read or modify data, and sometimes reach the host.",
    arises="""\
SQL injection appears whenever input from the request (query string, body,
header, cookie) is placed into a SQL statement as text instead of as a bound
parameter. The database cannot tell the difference between the developer's
query and the attacker's added clause, so both run.

Vulnerable pattern (PHP + MySQL):

```php
// $_GET['id'] arrives as raw text from the client
$id = $_GET['id'];
$sql = "SELECT name, email FROM users WHERE id = " . $id;
$res = mysqli_query($conn, $sql);
```

Vulnerable pattern (Python, string formatting):

```python
# username comes straight from the login form
cur.execute("SELECT * FROM users WHERE name = '%s'" % username)
```

The root cause is the same in every language: data and code share one channel.
""",
    poc="""\
Given the first example, a request such as:

```
GET /user?id=1 OR 1=1
```

turns the query into `... WHERE id = 1 OR 1=1`, which matches every row.

Classic authentication bypass against the second example, sending the username:

```
' OR '1'='1' --
```

produces `... WHERE name = '' OR '1'='1' -- '` and the password check is
commented out. These are the canonical teaching payloads used by OWASP and lab
environments such as DVWA. They demonstrate the class of flaw; they are not a
tool aimed at any live system.

UNION-based reads and blind (boolean or time based) techniques follow the same
principle: the injected text extends the original query.
""",
    detect="""\
BlueTeam detection:

- Log every database error. A spike in SQL syntax errors is a strong signal of
  probing.
- Watch application logs for query fragments in parameters: `UNION SELECT`,
  `OR 1=1`, `SLEEP(`, `BENCHMARK(`, `information_schema`, stacked `;`.
- A WAF (ModSecurity with the OWASP Core Rule Set) flags common SQLi signatures.
  Treat WAF alerts as detection, not as a fix.
- Database activity monitoring: alert on queries that read `information_schema`
  or `mysql.user`, or on unusually large result sets from a user-facing account.
- Enforce least privilege so the application account cannot read system tables;
  a denied permission produces a clean audit event.
""",
    remediate="""\
The fix is to separate code from data with parameterized queries (prepared
statements). Never build SQL by string concatenation.

```python
cur.execute("SELECT * FROM users WHERE name = %s", (username,))
```

```php
$stmt = $pdo->prepare("SELECT name, email FROM users WHERE id = :id");
$stmt->execute([':id' => $id]);
```

Layered defenses:

- Use an ORM or query builder that parameterizes by default, and avoid its raw
  escape hatches.
- Validate input against an allow list for structural parts that cannot be
  parameterized (column and table names, sort direction).
- Apply least privilege to the database account.
- Keep stored procedures parameterized too; dynamic SQL inside a procedure is
  still injectable.
""",
    refs=[
        "https://owasp.org/Top10/A03_2021-Injection/",
        "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
        "https://portswigger.net/web-security/sql-injection",
    ],
)

add(
    category="injection",
    slug="command-injection",
    title="OS Command Injection",
    owasp="A03:2021 - Injection",
    risk="Critical",
    summary="User input reaches a shell command, so the attacker runs arbitrary operating system commands with the privileges of the web process.",
    arises="""\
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
""",
    poc="""\
Against the ping example, submitting the host value:

```
127.0.0.1; id
```

runs `ping -c 1 127.0.0.1; id` and the output of `id` is returned. This is the
standard OWASP teaching example of the flaw. Blind variants use time delays
(`; sleep 10`) or out-of-band DNS lookups when output is not reflected.
""",
    detect="""\
BlueTeam detection:

- Monitor for shell metacharacters in parameters that feed system utilities.
- Alert when the web user spawns unexpected child processes (a web server that
  suddenly runs `id`, `whoami`, `curl`, `/bin/sh`). EDR and auditd process
  creation logs are the right source.
- Baseline the normal process tree of the application; deviations are high
  signal.
- Egress monitoring catches out-of-band callbacks from blind injection.
""",
    remediate="""\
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
""",
    refs=[
        "https://owasp.org/www-community/attacks/Command_Injection",
        "https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html",
    ],
)

add(
    category="injection",
    slug="nosql-injection",
    title="NoSQL Injection",
    owasp="A03:2021 - Injection",
    risk="High",
    summary="Operator or query objects built from untrusted input let an attacker change the meaning of a NoSQL query, for example in MongoDB.",
    arises="""\
Document stores accept query objects. If a web framework parses request bodies
into native objects and passes them straight into a query, an attacker can
inject query operators.

Vulnerable pattern (Node.js + MongoDB):

```js
// body parsed as JSON, then used directly
db.users.findOne({ user: req.body.user, pass: req.body.pass });
```

If `req.body.pass` is an object rather than a string, it becomes an operator.
""",
    poc="""\
Sending this JSON body:

```json
{ "user": "admin", "pass": { "$ne": "" } }
```

makes the query match the admin whose password is not equal to the empty
string, bypassing the check. This is the well documented MongoDB operator
injection example. Query-string parsers that build arrays and objects
(`pass[$ne]=`) produce the same effect.
""",
    detect="""\
BlueTeam detection:

- Alert when request parameters that should be strings arrive as objects or
  arrays.
- Log and review queries containing operator keys (`$ne`, `$gt`, `$where`,
  `$regex`) sourced from user input.
- `$where` and `mapReduce` run JavaScript server side; treat their use as a
  high-risk event worth monitoring.
""",
    remediate="""\
- Cast and validate every field to its expected type before querying. Reject a
  password field that is not a string.
- Use a schema layer (for MongoDB, Mongoose with strict schemas) so operators
  cannot slip in.
- Disable server side JavaScript evaluation (`$where`, `mapReduce`) unless it
  is required.
- Sanitize keys that begin with `$` or contain a dot at the input boundary.
""",
    refs=[
        "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05.6-Testing_for_NoSQL_Injection",
        "https://cheatsheetseries.owasp.org/cheatsheets/Injection_Prevention_Cheat_Sheet.html",
    ],
)

add(
    category="injection",
    slug="ssti",
    title="Server-Side Template Injection (SSTI)",
    owasp="A03:2021 - Injection",
    risk="Critical",
    summary="User input is rendered as part of a server side template, so template expressions execute and can lead to remote code execution.",
    arises="""\
SSTI appears when input is concatenated into a template that is then evaluated,
instead of being passed as data to a pre-compiled template.

Vulnerable pattern (Python, Jinja2):

```python
# name is user input, injected into the template source
template = "Hello " + name
return render_template_string(template)
```

Because the engine evaluates expressions, anything the attacker puts in `name`
is evaluated in the template context.
""",
    poc="""\
A probe payload for a Jinja2 backend:

```
{{ 7*7 }}
```

If the response contains `49`, the input is being evaluated as a template. Each
engine (Jinja2, Twig, Freemarker, ERB) has its own object-access path that can
reach dangerous callables from the rendering context. The `{{7*7}}` probe is
the standard OWASP and PortSwigger identification test; it confirms the class of
flaw without supplying a weaponized chain here.
""",
    detect="""\
BlueTeam detection:

- Flag template metacharacters (`{{`, `}}`, `${`, `<%`, `#{`) arriving in user
  input and reaching a renderer.
- Monitor the web process for unexpected child processes, as a successful SSTI
  often ends in code execution (see command injection detection).
- Review any code path that feeds user input into `render_template_string`,
  `eval`-like template calls, or dynamic template names.
""",
    remediate="""\
- Never build template source from user input. Pass user data as context
  variables to a static, pre-defined template:

```python
return render_template("greeting.html", name=name)  # name is data, not code
```

- If users must supply templates, use a sandboxed engine and a strict allow
  list of variables and filters, and assume the sandbox can be escaped.
- Keep logic out of templates; templates should render data only.
""",
    refs=[
        "https://portswigger.net/web-security/server-side-template-injection",
        "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/18-Testing_for_Server-side_Template_Injection",
    ],
)

add(
    category="xss",
    slug="reflected-xss",
    title="Reflected Cross-Site Scripting (XSS)",
    owasp="A03:2021 - Injection",
    risk="High",
    summary="Input from a request is reflected into the response without encoding, so the attacker's script runs in the victim's browser.",
    arises="""\
Reflected XSS appears when a value taken from the request is written into the
HTML response without output encoding.

Vulnerable pattern (Express + template that does not escape):

```js
// q is echoed straight back into the page
res.send("<p>No results for " + req.query.q + "</p>");
```

The browser parses the reflected value as HTML, so markup in `q` becomes part
of the page.
""",
    poc="""\
A link crafted by the attacker and sent to a victim:

```
https://site.example/search?q=<script>alert(document.domain)</script>
```

When the victim opens it, the script runs in their session on `site.example`.
`alert(document.domain)` is the harmless canonical proof used in every XSS
lab to show that script executes; real abuse would target cookies or actions,
which is exactly what the remediation below prevents.
""",
    detect="""\
BlueTeam detection:

- Log requests whose parameters contain `<script`, `onerror=`, `onload=`,
  `javascript:`, or encoded variants, especially when reflected in the response.
- A WAF with the OWASP CRS flags common XSS signatures.
- Content-Security-Policy violation reports (report-uri or report-to) are a
  strong runtime signal that injected script tried to run.
- Browser error monitoring that spikes on one endpoint can indicate probing.
""",
    remediate="""\
- Contextually output-encode every piece of untrusted data when writing it into
  HTML, attributes, JavaScript, or URLs. Use the framework's auto-escaping and
  do not disable it (`|safe`, `dangerouslySetInnerHTML`, `v-html` are the places
  bugs hide).
- Set a strong Content-Security-Policy as defense in depth, for example a
  nonce-based policy that blocks inline script.
- Set cookies `HttpOnly` so script cannot read the session cookie.
- Prefer frameworks (React, Angular) that encode by default.
""",
    refs=[
        "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
        "https://portswigger.net/web-security/cross-site-scripting/reflected",
    ],
)

add(
    category="xss",
    slug="stored-xss",
    title="Stored Cross-Site Scripting (XSS)",
    owasp="A03:2021 - Injection",
    risk="High",
    summary="Malicious markup is saved by the application (a comment, profile field) and served to other users, running script in their browsers.",
    arises="""\
Stored XSS appears when user content is persisted and later rendered to other
users without encoding. It is more severe than reflected XSS because no social
engineering is needed; every viewer of the content is affected.

Vulnerable pattern (comment rendered raw):

```js
// comment.body was saved from a form and is now rendered unescaped
page += "<div class='comment'>" + comment.body + "</div>";
```
""",
    poc="""\
An attacker posts a comment whose body is:

```
<img src=x onerror=alert(document.domain)>
```

Every user who later views the thread runs the script. The `onerror` image
trick is the standard teaching payload; it shows execution without needing a
`<script>` tag, which matters because many naive filters only strip `<script>`.
""",
    detect="""\
BlueTeam detection:

- Scan stored user content for HTML and script patterns at write time and at
  render time; alert on markup in fields that should be plain text.
- CSP violation reports catch injected script trying to execute in viewers'
  browsers.
- Periodically audit stored fields (comments, display names, bios) for tags.
""",
    remediate="""\
- Output-encode on render for the exact context, the same as reflected XSS. The
  canonical fix is encode-on-output, not just filter-on-input.
- If the feature must allow rich text, sanitize with a vetted library against a
  strict allow list (DOMPurify on the client, a server side sanitizer as well).
  Never write your own HTML sanitizer.
- Apply a strong CSP and `HttpOnly` cookies as layered defenses.
- Store raw input, encode at output, so the same data is safe in every context.
""",
    refs=[
        "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
        "https://portswigger.net/web-security/cross-site-scripting/stored",
    ],
)

add(
    category="xss",
    slug="dom-xss",
    title="DOM-based Cross-Site Scripting (XSS)",
    owasp="A03:2021 - Injection",
    risk="High",
    summary="Client side JavaScript takes attacker-controlled data from a source (such as the URL) and writes it to a dangerous sink in the DOM.",
    arises="""\
DOM XSS lives entirely in the browser. A script reads from a source the
attacker controls (`location.hash`, `location.search`, `document.referrer`) and
passes it to a sink that parses HTML or executes code (`innerHTML`,
`document.write`, `eval`, `setTimeout` with a string).

Vulnerable pattern:

```js
// reads the fragment and writes it as HTML
document.getElementById("out").innerHTML = location.hash.slice(1);
```
""",
    poc="""\
A URL such as:

```
https://site.example/#<img src=x onerror=alert(1)>
```

causes the page's own script to insert the markup into the DOM via `innerHTML`,
and the script runs. The server never sees the payload (the fragment is not
sent), which is why server side filters and many WAFs miss it.
""",
    detect="""\
BlueTeam detection:

- Server side logging does not see fragment-based payloads, so rely on CSP
  violation reports and client side error and security monitoring.
- Static analysis of front end code for dangerous source-to-sink flows
  (linters and tools such as the DOM Invader approach) during CI.
- Review third party scripts, since they often introduce DOM sinks.
""",
    remediate="""\
- Avoid dangerous sinks. Use `textContent` instead of `innerHTML`, and avoid
  `eval`, `document.write`, and string-argument timers.
- When HTML is unavoidable, sanitize with DOMPurify before insertion.
- Adopt Trusted Types (`Content-Security-Policy: require-trusted-types-for
  'script'`) so the browser blocks unsafe assignments to sinks.
- Frameworks that bind data as text by default remove most DOM XSS.
""",
    refs=[
        "https://portswigger.net/web-security/cross-site-scripting/dom-based",
        "https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html",
    ],
)

add(
    category="broken-access-control",
    slug="idor",
    title="Insecure Direct Object Reference (IDOR)",
    owasp="A01:2021 - Broken Access Control",
    risk="High",
    summary="The application exposes a reference to an object and trusts the client's supplied identifier without checking that the user is allowed to access that object.",
    arises="""\
IDOR appears when an endpoint uses a client-supplied identifier to fetch an
object but never verifies ownership or authorization.

Vulnerable pattern:

```python
@app.get("/invoice/<int:invoice_id>")
def invoice(invoice_id):
    # fetched by id only, no check that it belongs to the current user
    return db.invoices.get(invoice_id)
```
""",
    poc="""\
A logged-in user requests their own invoice:

```
GET /invoice/1001
```

then changes the number:

```
GET /invoice/1002
```

and receives another user's invoice. This is the defining example of broken
object-level authorization. Sequential or guessable identifiers make it
trivial, but the flaw is the missing check, not the id format.
""",
    detect="""\
BlueTeam detection:

- Alert when one account accesses many distinct object identifiers in a short
  window, or accesses ids far outside its normal range.
- Log authorization decisions, not just authentication, so a denied access is
  an auditable event.
- Compare the owner of each returned object against the session principal in
  logs during testing.
""",
    remediate="""\
- Enforce object-level authorization on every request: check that the current
  user owns or may access the object before returning it.

```python
obj = db.invoices.get(invoice_id)
if obj.owner_id != current_user.id:
    abort(403)
```

- Prefer indirect references scoped to the session where practical, but note
  that unguessable identifiers (UUIDs) are not a substitute for an access check.
- Centralize authorization in middleware or a policy layer so no endpoint can
  forget it.
""",
    refs=[
        "https://owasp.org/Top10/A01_2021-Broken_Access_Control/",
        "https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html",
    ],
)

add(
    category="broken-access-control",
    slug="privilege-escalation",
    title="Broken Access Control and Privilege Escalation",
    owasp="A01:2021 - Broken Access Control",
    risk="High",
    summary="Authorization is enforced inconsistently, letting a user reach functions or data above their role, such as admin-only actions.",
    arises="""\
This broad class appears when access decisions are made in the wrong place or
not at all: a hidden admin link that is the only control, a role checked on one
route but not another, or a function-level check missing from an API endpoint.

Vulnerable pattern (client side only control):

```html
<!-- the button is hidden for non-admins, but the endpoint is open -->
<button data-role="admin" onclick="deleteUser()">Delete user</button>
```

If `POST /admin/delete-user` does not verify the role on the server, hiding the
button changes nothing.
""",
    poc="""\
A non-admin calls the endpoint directly:

```
POST /admin/delete-user
Content-Type: application/json

{ "id": 42 }
```

and the action succeeds because the only control was the hidden button. This
is function-level authorization missing on the server, the core lesson of
A01:2021.
""",
    detect="""\
BlueTeam detection:

- Log and alert on access to privileged endpoints by principals without the
  required role.
- Monitor for role or permission changes and for access to admin paths from new
  accounts.
- Review audit logs for forced browsing (requests to admin paths from users who
  were never shown them).
""",
    remediate="""\
- Enforce every access decision on the server, in a central policy layer, and
  deny by default.
- Make the UI reflect permissions, but never rely on hiding controls.
- Apply role and attribute checks to every function and API route, including
  non-GET methods.
- Write tests that call privileged endpoints as a low-privilege user and expect
  403.
""",
    refs=[
        "https://owasp.org/Top10/A01_2021-Broken_Access_Control/",
        "https://cheatsheetseries.owasp.org/cheatsheets/Access_Control_Cheat_Sheet.html",
    ],
)

add(
    category="authentication",
    slug="broken-authentication",
    title="Broken Authentication",
    owasp="A07:2021 - Identification and Authentication Failures",
    risk="High",
    summary="Weaknesses in login, credential storage, or recovery let attackers compromise accounts through guessing, stuffing, or flawed flows.",
    arises="""\
This class covers credential stuffing with no rate limit, weak or missing
password policy, plaintext or weakly hashed passwords, predictable reset tokens,
and user enumeration through different responses for valid and invalid users.

Vulnerable pattern (weak hashing):

```python
# fast, unsalted hash: trivial to crack if the database leaks
stored = hashlib.md5(password.encode()).hexdigest()
```
""",
    poc="""\
User enumeration example: a login form that answers "unknown user" for one case
and "wrong password" for another tells an attacker which usernames exist, which
feeds credential stuffing. The flaw is the distinguishable response, not any
single payload. Automated guessing against an endpoint with no lockout or rate
limit is the companion problem.
""",
    detect="""\
BlueTeam detection:

- Alert on bursts of failed logins, logins from many IPs for one account, or
  one IP against many accounts (credential stuffing).
- Monitor for impossible travel and new-device logins.
- Track password reset volume and token usage.
- Feed known-breached credential lists to detect reused passwords.
""",
    remediate="""\
- Store passwords with a slow, salted algorithm (bcrypt, scrypt, or Argon2id)
  at sensible work factors.
- Enforce rate limiting and account lockout or step-up challenges on login and
  reset.
- Offer and encourage multi-factor authentication.
- Return identical responses and timing for valid and invalid usernames.
- Use cryptographically random, single-use, expiring reset tokens.
- Prefer a vetted identity library or provider over a hand-rolled flow.
""",
    refs=[
        "https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/",
        "https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html",
        "https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html",
    ],
)

add(
    category="authentication",
    slug="session-management",
    title="Session Management Weaknesses",
    owasp="A07:2021 - Identification and Authentication Failures",
    risk="High",
    summary="Session identifiers are predictable, exposed, not rotated, or never expire, allowing hijacking or fixation.",
    arises="""\
Session flaws appear when the session id is weak or mishandled: tokens in the
URL, cookies without `Secure` or `HttpOnly`, no rotation after login (session
fixation), or sessions that never expire.

Vulnerable pattern (cookie flags missing):

```
Set-Cookie: session=abc123
```

No `Secure`, so it travels over plain HTTP; no `HttpOnly`, so script can read
it; no `SameSite`, so it rides along on cross-site requests.
""",
    poc="""\
Session fixation example: an attacker sets a known session id in the victim's
browser before login; if the application does not issue a new id at
authentication, the attacker's known id becomes an authenticated session. The
fix (rotate on login) removes the flaw entirely.
""",
    detect="""\
BlueTeam detection:

- Alert on the same session id used from multiple IPs or user agents at once.
- Monitor for session ids appearing in URLs, logs, or referer headers.
- Track sessions that live far beyond policy.
""",
    remediate="""\
- Use the framework's session manager with long, random identifiers; do not
  invent your own.
- Set cookies `Secure`, `HttpOnly`, and `SameSite=Lax` or `Strict`.
- Rotate the session id on login and on privilege change; invalidate on logout.
- Enforce idle and absolute timeouts.
- Never put session identifiers in URLs.
""",
    refs=[
        "https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html",
        "https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/",
    ],
)

add(
    category="authentication",
    slug="jwt-attacks",
    title="JSON Web Token (JWT) Weaknesses",
    owasp="A07:2021 - Identification and Authentication Failures",
    risk="High",
    summary="Misconfigured JWT validation (accepting alg none, confusing algorithms, weak secrets) lets attackers forge tokens.",
    arises="""\
JWT problems appear when the server trusts the token's own header to choose how
to verify it, or accepts unsigned tokens, or signs with a guessable secret.

Vulnerable pattern (verification disabled or alg trusted from token):

```python
# decodes without verifying the signature
claims = jwt.decode(token, options={"verify_signature": False})
```
""",
    poc="""\
The `alg: none` concept: a token header requesting no algorithm, if accepted,
means the server skips signature checking and trusts the body as sent. The
algorithm-confusion concept (an RS256 verifier tricked into treating the public
key as an HMAC secret) is the other classic case. Both are configuration flaws;
pinning the algorithm server side defeats them.
""",
    detect="""\
BlueTeam detection:

- Log and reject tokens whose header algorithm is not on the expected allow
  list; alert on `none` or unexpected algorithms.
- Monitor for tokens that fail signature verification.
- Alert on claims that should be immutable changing between requests.
""",
    remediate="""\
- Pin the accepted algorithm on the server; never read it from the token to
  decide verification.
- Verify the signature, issuer, audience, and expiry on every request.
- Use strong, rotated keys; for HMAC use a long random secret, and prefer
  asymmetric signing where tokens cross trust boundaries.
- Keep token lifetimes short and support revocation for sensitive actions.
- Use a maintained JWT library and keep it current.
""",
    refs=[
        "https://portswigger.net/web-security/jwt",
        "https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html",
    ],
)

add(
    category="csrf",
    slug="csrf",
    title="Cross-Site Request Forgery (CSRF)",
    owasp="A01:2021 - Broken Access Control",
    risk="Medium",
    summary="A malicious site causes the victim's browser to send an authenticated state-changing request to a target application using the victim's cookies.",
    arises="""\
CSRF appears when a state-changing endpoint relies only on the ambient session
cookie and has no unpredictable token tied to the user. The browser attaches
the cookie automatically on cross-site requests, so a forged request is
indistinguishable from a real one.

Vulnerable pattern: a `POST /account/email` that updates the email and checks
only that a session cookie is present.
""",
    poc="""\
An attacker page the victim visits while logged in:

```html
<form action="https://bank.example/account/email" method="POST">
  <input type="hidden" name="email" value="attacker@evil.example">
</form>
<script>document.forms[0].submit()</script>
```

The browser sends the victim's cookie, and the email changes. This is the
standard OWASP CSRF illustration; the anti-CSRF token below breaks it because
the attacker cannot read or guess it.
""",
    detect="""\
BlueTeam detection:

- Alert on state-changing requests whose `Origin` or `Referer` does not match
  the application origin.
- Monitor for missing or invalid CSRF tokens on protected endpoints.
- Watch for spikes in sensitive actions (email or password changes) correlated
  with external referers.
""",
    remediate="""\
- Use the framework's anti-CSRF token (synchronizer token) on every
  state-changing request and verify it server side.
- Set session cookies `SameSite=Lax` or `Strict` as a strong baseline defense.
- For APIs, require a custom header that cross-site forms cannot set, or a
  bearer token rather than a cookie.
- Check `Origin` and `Referer` on sensitive endpoints as defense in depth.
""",
    refs=[
        "https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html",
        "https://portswigger.net/web-security/csrf",
    ],
)

add(
    category="ssrf",
    slug="ssrf",
    title="Server-Side Request Forgery (SSRF)",
    owasp="A10:2021 - Server-Side Request Forgery",
    risk="High",
    summary="The server fetches a URL supplied by the user, letting the attacker reach internal services, cloud metadata, or other hosts the server can see.",
    arises="""\
SSRF appears when the application takes a URL or host from the user and makes a
request to it without restriction.

Vulnerable pattern:

```python
# url comes from the request; the server fetches whatever is asked
resp = requests.get(request.args["url"])
return resp.text
```
""",
    poc="""\
Supplying an internal address, for example the cloud metadata endpoint:

```
?url=http://169.254.169.254/latest/meta-data/
```

makes the server read internal resources the attacker cannot reach directly.
This is the canonical SSRF-to-metadata example used across cloud security
guidance; the allow-list and IMDSv2 mitigations below close it.
""",
    detect="""\
BlueTeam detection:

- Monitor outbound connections from application servers; alert on requests to
  link-local (169.254.0.0/16), loopback, and private ranges.
- Log the destinations of any server side fetch feature and review for internal
  targets.
- On cloud, require IMDSv2 and alert on metadata access patterns.
""",
    remediate="""\
- Validate the destination against a strict allow list of hosts and schemes;
  deny private, loopback, and link-local ranges, and re-check after DNS
  resolution to avoid rebinding.
- Do not follow redirects into disallowed ranges.
- Isolate the fetch function at the network layer (egress firewall, no route to
  the metadata service).
- On AWS, enforce IMDSv2. Strip response bodies from being reflected back where
  possible.
""",
    refs=[
        "https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/",
        "https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html",
    ],
)

add(
    category="xxe",
    slug="xxe",
    title="XML External Entity (XXE) Injection",
    owasp="A05:2021 - Security Misconfiguration",
    risk="High",
    summary="An XML parser configured to resolve external entities lets an attacker read local files, reach internal services, or cause denial of service.",
    arises="""\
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
""",
    poc="""\
A document declaring an external entity that points at a local file:

```xml
<?xml version="1.0"?>
<!DOCTYPE r [ <!ENTITY x SYSTEM "file:///etc/hostname"> ]>
<r>&x;</r>
```

If the parser resolves `&x;`, the file contents appear in the parsed result.
This is the textbook XXE file-read demonstration; disabling external entities
(below) removes it.
""",
    detect="""\
BlueTeam detection:

- Alert on inbound XML containing `<!DOCTYPE` or `<!ENTITY`, especially with
  `SYSTEM` or `PUBLIC` identifiers.
- Monitor application servers for unexpected file reads and outbound requests
  triggered by XML parsing.
""",
    remediate="""\
- Disable DTDs and external entity resolution in every XML parser:

```java
dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
```

- Prefer less complex data formats (JSON) where XML is not required.
- Keep parser libraries updated, since safe defaults improved over time.
- Apply the same hardening to SOAP, SVG, DOCX, and other XML-backed formats.
""",
    refs=[
        "https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html",
        "https://owasp.org/www-community/vulnerabilities/XML_External_Entity_(XXE)_Processing",
    ],
)

add(
    category="deserialization",
    slug="insecure-deserialization",
    title="Insecure Deserialization",
    owasp="A08:2021 - Software and Data Integrity Failures",
    risk="Critical",
    summary="Deserializing untrusted data with a format that can instantiate arbitrary objects can lead to remote code execution or logic abuse.",
    arises="""\
This appears when an application deserializes attacker-controlled bytes using a
mechanism that reconstructs arbitrary types and runs code during
reconstruction.

Vulnerable pattern (Python pickle):

```python
# data comes from a cookie or request body
obj = pickle.loads(data)   # pickle can execute code while unpickling
```

Java native serialization, PHP `unserialize`, and some YAML loaders have the
same property.
""",
    poc="""\
The principle: a serialized payload that, when reconstructed, triggers a chain
of existing classes (a gadget chain) ending in a dangerous call. Rather than
supply a working chain, note the identifying sign for defenders: the
application accepts and deserializes opaque binary or serialized blobs from the
client. Removing that trust (below) is the fix.
""",
    detect="""\
BlueTeam detection:

- Identify every place the application deserializes client data; treat these as
  high-risk and monitor closely.
- Alert on the web process spawning children shortly after processing a
  serialized blob (see command injection detection).
- Watch for serialized-format magic bytes (Java `ac ed 00 05`, PHP `O:`) in
  request bodies and cookies.
""",
    remediate="""\
- Do not deserialize untrusted data with formats that can instantiate arbitrary
  objects. Use a data-only format (JSON) with a schema and map to known types.
- If native serialization is unavoidable, sign the data and verify the
  signature before deserializing, and restrict allowed classes (look-ahead or
  allow-list deserialization).
- Keep libraries current and remove unused gadget-rich dependencies.
""",
    refs=[
        "https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html",
        "https://owasp.org/Top10/A08_2021-Software_and_Data_Integrity_Failures/",
    ],
)

add(
    category="file-upload",
    slug="unrestricted-file-upload",
    title="Unrestricted File Upload",
    owasp="A04:2021 - Insecure Design",
    risk="High",
    summary="An upload feature that does not restrict type or storage can let an attacker store executable content or overwrite files.",
    arises="""\
This appears when uploads are trusted by their declared type or extension,
stored inside the web root, or served back with a content type the browser
executes.

Vulnerable pattern:

```php
// trusts the client-provided name and stores under the web root
move_uploaded_file($_FILES['f']['tmp_name'], "uploads/" . $_FILES['f']['name']);
```
""",
    poc="""\
If server side scripts in `uploads/` are executed, uploading a file with a
script extension and then requesting it can run it in the application context.
The flaw is executing uploaded content and trusting client metadata; storing
uploads outside the web root and serving them inertly removes it.
""",
    detect="""\
BlueTeam detection:

- Alert on new files with executable or script extensions appearing in upload
  directories.
- Monitor requests that fetch uploaded files and result in script execution.
- Run uploaded files through anti-malware scanning and log the results.
""",
    remediate="""\
- Validate type by content (magic bytes), not by extension or the client's
  content type, and enforce an allow list of permitted types.
- Store uploads outside the web root or in object storage, with generated
  random names, and serve them through a handler that sets a safe content type
  and `Content-Disposition: attachment`.
- Never execute uploaded content; disable script execution in upload paths.
- Enforce size limits and scan for malware.
""",
    refs=[
        "https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html",
        "https://owasp.org/www-community/vulnerabilities/Unrestricted_File_Upload",
    ],
)

add(
    category="path-traversal",
    slug="path-traversal",
    title="Path Traversal (Directory Traversal) and LFI",
    owasp="A01:2021 - Broken Access Control",
    risk="High",
    summary="User input used to build a file path lets an attacker escape the intended directory and read or include arbitrary files.",
    arises="""\
This appears when a filename or path from the request is joined to a base
directory without normalization and containment checks.

Vulnerable pattern:

```python
# name is user input; ../ sequences escape the intended folder
return open("/var/www/files/" + request.args["name"]).read()
```
""",
    poc="""\
Requesting a name that climbs out of the directory:

```
?name=../../../../etc/passwd
```

returns a file outside the intended folder. This is the defining traversal
example. Local file inclusion is the same flaw where the included file is then
executed or interpreted.
""",
    detect="""\
BlueTeam detection:

- Alert on `../`, `..\\`, encoded variants (`%2e%2e%2f`), and absolute paths in
  parameters that select files.
- Monitor for the web process reading sensitive files it never normally touches.
""",
    remediate="""\
- Do not pass user input into file paths. Map user choices to a server side
  allow list of identifiers.
- If a path must be built, canonicalize it and verify the resolved real path
  stays within the intended base directory:

```python
base = os.path.realpath("/var/www/files")
full = os.path.realpath(os.path.join(base, name))
if not full.startswith(base + os.sep):
    abort(400)
```

- Run with least privilege so sensitive files are not readable by the web user.
""",
    refs=[
        "https://owasp.org/www-community/attacks/Path_Traversal",
        "https://portswigger.net/web-security/file-path-traversal",
    ],
)

add(
    category="open-redirect",
    slug="open-redirect",
    title="Open Redirect",
    owasp="A01:2021 - Broken Access Control",
    risk="Medium",
    summary="A redirect target taken from user input without validation lets an attacker send victims to an arbitrary site under a trusted link.",
    arises="""\
This appears when a redirect uses a user-supplied URL directly.

Vulnerable pattern:

```python
# next is user input, used as the redirect target with no check
return redirect(request.args["next"])
```
""",
    poc="""\
A link that looks like it belongs to the trusted site but bounces elsewhere:

```
https://site.example/login?next=https://evil.example
```

After login the user lands on the attacker's page. Open redirects also help
phishing and can chain with OAuth flows. Validating the target (below) removes
the abuse.
""",
    detect="""\
BlueTeam detection:

- Log redirect targets and alert when they point to external hosts.
- Review `next`, `return`, `url`, and similar parameters for absolute external
  URLs.
""",
    remediate="""\
- Allow only relative paths, or validate the target host against an allow list.
- Prefer mapping a short server side key to a known destination instead of
  accepting a full URL.
- Reject protocol-relative (`//evil.example`) and absolute external targets.
""",
    refs=[
        "https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html",
        "https://owasp.org/www-community/attacks/Unvalidated_Redirects_and_Forwards",
    ],
)

add(
    category="cors",
    slug="cors-misconfiguration",
    title="CORS Misconfiguration",
    owasp="A05:2021 - Security Misconfiguration",
    risk="Medium",
    summary="An over-permissive Cross-Origin Resource Sharing policy lets untrusted origins read authenticated responses.",
    arises="""\
This appears when the server reflects the request `Origin` into
`Access-Control-Allow-Origin` and also allows credentials, or uses a wildcard
with credentials.

Vulnerable pattern:

```python
# reflects any origin and allows credentials: any site can read responses
resp.headers["Access-Control-Allow-Origin"] = request.headers["Origin"]
resp.headers["Access-Control-Allow-Credentials"] = "true"
```
""",
    poc="""\
A malicious origin makes a credentialed cross-origin request; because the
server reflects the origin and allows credentials, the attacker's script can
read the authenticated response. The fix is an explicit allow list and not
combining wildcard with credentials.
""",
    detect="""\
BlueTeam detection:

- Audit responses for `Access-Control-Allow-Origin` that reflect arbitrary
  origins or use `*` together with credentials.
- Alert on unexpected origins appearing in CORS responses.
""",
    remediate="""\
- Maintain an explicit allow list of trusted origins and echo only a match.
- Never send `Access-Control-Allow-Credentials: true` with a wildcard origin.
- Keep allowed methods and headers minimal.
- Remember CORS controls who may read a response; it is not an access control
  for the data itself, so still authorize requests.
""",
    refs=[
        "https://portswigger.net/web-security/cors",
        "https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html",
    ],
)

add(
    category="clickjacking",
    slug="clickjacking",
    title="Clickjacking (UI Redress)",
    owasp="A05:2021 - Security Misconfiguration",
    risk="Medium",
    summary="A page framed invisibly by an attacker site tricks the user into clicking controls they cannot see.",
    arises="""\
This appears when an application allows itself to be framed by other origins and
has sensitive one-click actions.

Vulnerable condition: no `X-Frame-Options` or framing-control CSP, so an
attacker can overlay the target in a transparent iframe.
""",
    poc="""\
The attacker frames the target, sets the iframe transparent, and places bait
over a sensitive button, so the victim's click lands on the hidden control.
Frame-busting via headers (below) prevents the framing entirely.
""",
    detect="""\
BlueTeam detection:

- Audit responses for a missing framing policy on sensitive pages.
- CSP violation reports can indicate framing attempts when a policy is present.
""",
    remediate="""\
- Set `Content-Security-Policy: frame-ancestors 'self'` (or an explicit allow
  list), the modern control.
- Set `X-Frame-Options: DENY` or `SAMEORIGIN` for older browsers.
- For critical actions, require re-authentication or a confirmation step that
  framing cannot satisfy.
""",
    refs=[
        "https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html",
        "https://owasp.org/www-community/attacks/Clickjacking",
    ],
)

add(
    category="security-misconfiguration",
    slug="security-misconfiguration",
    title="Security Misconfiguration",
    owasp="A05:2021 - Security Misconfiguration",
    risk="High",
    summary="Insecure defaults, verbose errors, open admin interfaces, and unpatched components expose the application.",
    arises="""\
This broad class covers default credentials left in place, directory listing
enabled, stack traces returned to users, debug mode in production, unnecessary
services and ports open, and missing hardening on frameworks and servers.

Vulnerable pattern: a framework running with `DEBUG = True` in production, so an
error page reveals source, configuration, and environment values.
""",
    poc="""\
Triggering an error on a debug-enabled app returns an interactive stack trace
containing settings and sometimes secrets. The flaw is the production debug
configuration; disabling it and returning generic errors (below) closes it.
""",
    detect="""\
BlueTeam detection:

- Scan regularly for default credentials, open management ports, and directory
  listing.
- Alert on verbose error responses (stack traces, framework banners) reaching
  clients.
- Track component versions against known-vulnerable releases.
""",
    remediate="""\
- Harden by a repeatable, reviewed configuration baseline; disable debug and
  directory listing in production.
- Return generic error pages; log details server side only.
- Remove default accounts, sample apps, and unused features.
- Keep an inventory and patch cadence for all components.
- Send security headers (see the security-headers entry).
""",
    refs=[
        "https://owasp.org/Top10/A05_2021-Security_Misconfiguration/",
        "https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html",
    ],
)

add(
    category="sensitive-data",
    slug="sensitive-data-exposure",
    title="Cryptographic Failures and Sensitive Data Exposure",
    owasp="A02:2021 - Cryptographic Failures",
    risk="High",
    summary="Sensitive data is transmitted or stored without adequate protection, or with weak or misused cryptography.",
    arises="""\
This appears when data in transit is not encrypted (plain HTTP), data at rest is
unencrypted or weakly hashed, weak algorithms or hard-coded keys are used, or
secrets are logged.

Vulnerable pattern: serving a login form over HTTP, or storing card or token
data in plaintext in the database.
""",
    poc="""\
On a plain-HTTP login, anyone on the network path can read credentials in
transit. The problem is the missing or misused cryptography; enforcing TLS and
proper storage (below) removes the exposure.
""",
    detect="""\
BlueTeam detection:

- Alert on sensitive endpoints reachable over plain HTTP.
- Scan logs and repositories for secrets and for sensitive data written in
  clear text.
- Inventory where regulated data is stored and confirm encryption.
""",
    remediate="""\
- Enforce TLS everywhere, redirect HTTP to HTTPS, and send HSTS.
- Encrypt sensitive data at rest with vetted algorithms (AES-GCM) and manage
  keys in a dedicated key store or KMS; never hard-code keys.
- Hash passwords with bcrypt, scrypt, or Argon2id (see broken authentication).
- Minimize what you collect and retain; mask data in logs and UIs.
- Keep secrets out of source control; use a secrets manager.
""",
    refs=[
        "https://owasp.org/Top10/A02_2021-Cryptographic_Failures/",
        "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
    ],
)

add(
    category="security-headers",
    slug="security-headers",
    title="Missing Security Headers",
    owasp="A05:2021 - Security Misconfiguration",
    risk="Medium",
    summary="Absent HTTP security headers remove browser-side defenses against XSS, framing, protocol downgrade, and information leaks.",
    arises="""\
This appears when responses omit headers the browser would otherwise use to
enforce protections. Headers are defense in depth, not a substitute for fixing
the underlying bugs, but their absence widens impact.
""",
    poc="""\
Without `Content-Security-Policy`, an XSS payload runs freely; without
`frame-ancestors` or `X-Frame-Options`, the page can be framed for clickjacking;
without HSTS, a downgrade to HTTP is possible. Each missing header removes one
layer.
""",
    detect="""\
BlueTeam detection:

- Scan responses for the presence and correctness of security headers in CI and
  in production monitoring.
- Collect CSP violation reports to find both attacks and policy gaps.
""",
    remediate="""\
Set a reviewed baseline on every response:

- `Content-Security-Policy` with a strict, nonce-based policy.
- `Strict-Transport-Security` (HSTS) with a long max-age.
- `X-Content-Type-Options: nosniff`.
- `Content-Security-Policy: frame-ancestors 'self'` and `X-Frame-Options`.
- `Referrer-Policy: no-referrer` or `strict-origin-when-cross-origin`.
- A restrictive `Permissions-Policy`.

Set cookies `Secure`, `HttpOnly`, and `SameSite`.
""",
    refs=[
        "https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html",
        "https://owasp.org/www-project-secure-headers/",
    ],
)

# ---------------------------------------------------------------------------
# Top web security tools (reference)
# ---------------------------------------------------------------------------
# Well-known, publicly documented tools used by security engineers and
# BlueTeam defenders. Descriptions are factual reference material. Use any of
# these only against systems you own or are explicitly authorized to test.

TOOLS = [
    dict(
        name="Burp Suite",
        group="Proxies and testing platforms",
        url="https://portswigger.net/burp",
        desc="An integrated web application security testing platform from PortSwigger, built around an intercepting proxy. It lets a tester view and modify the HTTP/S traffic between a browser and an application, then replay and manipulate requests with Repeater, automate them with Intruder, and run an automated scanner (Professional edition). It is the de facto standard for manual web testing.",
        blue="Defenders use it to reproduce reported issues precisely, to validate that a fix actually blocks a crafted request, and to understand exactly what an attacker sees.",
    ),
    dict(
        name="OWASP ZAP",
        group="Proxies and testing platforms",
        url="https://www.zaproxy.org/",
        desc="The Zed Attack Proxy is a free, open-source web application scanner and intercepting proxy. It offers passive scanning of traffic, an active scanner, a spider, and a scripting engine, and it runs headless for automation. It is the leading open-source alternative to a commercial proxy.",
        blue="Its headless mode and API make it a common choice for automated security regression testing inside CI pipelines, so a build fails when a known class of issue reappears.",
    ),
    dict(
        name="Nmap",
        group="Discovery and mapping",
        url="https://nmap.org/",
        desc="The network mapper is the standard tool for host discovery and port scanning. Its Scripting Engine (NSE) adds service and version detection and a large library of checks for common exposures. For web work it reveals which hosts, ports, and services make up the attack surface.",
        blue="BlueTeam uses it to inventory exposed services, confirm that firewall rules match intent, and detect services that should not be reachable.",
    ),
    dict(
        name="Nuclei",
        group="Discovery and mapping",
        url="https://github.com/projectdiscovery/nuclei",
        desc="A fast, template-based vulnerability scanner from ProjectDiscovery. Checks are written as YAML templates, and a large community template set covers known CVEs, default credentials, exposures, and misconfigurations. It is built to scan many targets quickly and consistently.",
        blue="It is one of the best continuous-monitoring tools for defenders: run the template set on a schedule across your own assets to catch newly disclosed issues early.",
    ),
    dict(
        name="httpx",
        group="Discovery and mapping",
        url="https://github.com/projectdiscovery/httpx",
        desc="A fast, multi-purpose HTTP toolkit from ProjectDiscovery that probes lists of hosts to find live web servers and reports status codes, titles, technologies, TLS data, and redirects. It is the usual first pass to turn a list of hosts into a list of real web endpoints.",
        blue="Useful for attack-surface management: quickly enumerate which of your domains and subdomains actually serve web content and how they respond.",
    ),
    dict(
        name="Katana",
        group="Discovery and mapping",
        url="https://github.com/projectdiscovery/katana",
        desc="A modern crawling and spidering framework from ProjectDiscovery that maps an application's endpoints, including those reached only through client-side JavaScript. It produces a thorough list of URLs and parameters for further review.",
        blue="Helps defenders and developers see the full set of exposed endpoints an application presents, including forgotten or undocumented ones.",
    ),
    dict(
        name="OWASP Amass",
        group="Attack surface and subdomains",
        url="https://github.com/owasp-amass/amass",
        desc="An OWASP project for in-depth attack-surface mapping and external asset discovery. It combines many passive data sources with active resolution to enumerate subdomains and related infrastructure, building a picture of an organization's internet-facing footprint.",
        blue="A core attack-surface-management tool: find subdomains and assets you forgot you owned before someone else does.",
    ),
    dict(
        name="Subfinder",
        group="Attack surface and subdomains",
        url="https://github.com/projectdiscovery/subfinder",
        desc="A passive subdomain enumeration tool from ProjectDiscovery that queries public sources (certificate transparency logs, DNS datasets, search APIs) to list subdomains quickly and quietly, without touching the target directly.",
        blue="Run it against your own domains regularly to keep an inventory of subdomains and spot unexpected or stale ones.",
    ),
    dict(
        name="ffuf",
        group="Content and parameter discovery",
        url="https://github.com/ffuf/ffuf",
        desc="Fuzz Faster U Fool is a fast web fuzzer written in Go. By substituting a wordlist into a marked position in a request, it discovers hidden directories and files, virtual hosts, and valid parameter names and values. Speed and flexible filtering make it a favorite for content discovery.",
        blue="Defenders use it to find forgotten or unlinked endpoints (backups, admin panels, debug routes) on their own sites so they can be removed or protected.",
    ),
    dict(
        name="Gobuster",
        group="Content and parameter discovery",
        url="https://github.com/OJ/gobuster",
        desc="A Go tool that brute-forces URIs (directories and files), DNS subdomains, and virtual hosts against a target using wordlists. It is simple, fast, and widely used for content discovery.",
        blue="Good for confirming what is actually reachable under a domain and catching sensitive paths that should not be exposed.",
    ),
    dict(
        name="Feroxbuster",
        group="Content and parameter discovery",
        url="https://github.com/epi052/feroxbuster",
        desc="A fast, recursive content-discovery tool written in Rust. It automatically recurses into directories it finds, making it effective at mapping deep directory structures.",
        blue="Helps surface nested exposed content on your own applications that a single-level scan would miss.",
    ),
    dict(
        name="Wfuzz",
        group="Content and parameter discovery",
        url="https://github.com/xmendez/wfuzz",
        desc="A flexible web application fuzzer that replaces markers in a request with wordlist entries to brute-force parameters, headers, directories, and form values, with rich filtering of responses. It is a long-standing, scriptable fuzzing tool.",
        blue="Useful for testing that your own input handling and rate limiting behave correctly under many varied inputs.",
    ),
    dict(
        name="Nikto",
        group="Scanners",
        url="https://cirt.net/Nikto2",
        desc="An open-source web server scanner that checks for thousands of potentially dangerous files, outdated server components, and common misconfigurations. It is noisy and quick, intended as a broad first look rather than a precise tool.",
        blue="A fast baseline scan of your own servers to catch obvious misconfigurations and leftover files.",
    ),
    dict(
        name="WPScan",
        group="Scanners",
        url="https://wpscan.com/",
        desc="A security scanner focused on WordPress. It enumerates installed plugins, themes, and users, and flags versions with known vulnerabilities using a maintained database. WordPress plugins are a frequent source of issues, so a dedicated scanner is valuable.",
        blue="Run it on your own WordPress sites to find vulnerable or outdated plugins and themes before they are exploited.",
    ),
    dict(
        name="sqlmap",
        group="Vulnerability-specific tools",
        url="https://sqlmap.org/",
        desc="An open-source tool that automates the detection and, in authorized testing, the exploitation of SQL injection flaws across many database back ends. It is the reference tool for confirming whether a parameter is injectable. See this repository's SQL injection entry for how the flaw arises and how to prevent it.",
        blue="Defenders and QA use it in authorized tests to confirm that parameterized queries have actually closed an injection point.",
    ),
    dict(
        name="Wappalyzer",
        group="Vulnerability-specific tools",
        url="https://www.wappalyzer.com/",
        desc="A technology fingerprinting tool, available as a browser extension and CLI, that identifies the frameworks, CMS, libraries, analytics, and servers a site uses. Knowing the stack guides which known issues and version checks are relevant.",
        blue="Helps you confirm what technologies your public sites actually expose and whether any reveal unnecessary version detail.",
    ),
    dict(
        name="testssl.sh",
        group="TLS and transport",
        url="https://testssl.sh/",
        desc="A command-line tool that checks a server's TLS/SSL configuration: supported protocol versions, cipher suites, certificate details, and a wide set of known transport weaknesses. It runs from a single script with no installation.",
        blue="A go-to for defenders to verify TLS hardening, catch weak ciphers or expiring certificates, and confirm HSTS and protocol settings.",
    ),
    dict(
        name="THC-Hydra",
        group="Credential and authentication testing",
        url="https://github.com/vanhauser-thc/thc-hydra",
        desc="A fast network login tool that tests credentials across many protocols, including web login forms. In authorized testing it measures how an authentication endpoint stands up to online guessing. See the broken authentication entry for defenses.",
        blue="Used in sanctioned tests to verify that rate limiting, lockout, and multi-factor authentication actually blunt online guessing on your own login endpoints.",
    ),
    dict(
        name="Hashcat",
        group="Credential and authentication testing",
        url="https://hashcat.net/hashcat/",
        desc="An advanced, GPU-accelerated password-recovery tool that works offline against captured password hashes. Security teams use it to measure how resistant their stored hashes and password policy are to cracking. See the password storage guidance in the broken authentication entry.",
        blue="A standard blue-team exercise: crack a sample of your own password hashes to prove the hashing algorithm and policy are strong enough.",
    ),
    dict(
        name="Metasploit Framework",
        group="Exploitation frameworks",
        url="https://www.metasploit.com/",
        desc="An open-source penetration-testing framework from Rapid7 that provides a large, maintained library of modules for discovery, exploitation, and post-exploitation, with consistent tooling around them. It is the best known framework for authorized offensive security testing and training.",
        blue="Defenders use it in controlled labs and purple-team exercises to validate detections, test whether a patch holds, and tune alerting against realistic activity.",
    ),
]


def tool_slug(name):
    # Match GitHub's heading-anchor rule: lowercase, drop punctuation except
    # hyphens, convert spaces to hyphens.
    s = name.lower()
    out = []
    for ch in s:
        if ch.isalnum() or ch == "-":
            out.append(ch)
        elif ch == " ":
            out.append("-")
        # all other punctuation (dots, etc.) is dropped
    slug = "".join(out)
    while "--" in slug:
        slug = slug.replace("--", "-")
    return slug.strip("-")


def tools_markdown():
    groups = {}
    for t in TOOLS:
        groups.setdefault(t["group"], []).append(t)

    order = [
        "Proxies and testing platforms",
        "Discovery and mapping",
        "Attack surface and subdomains",
        "Content and parameter discovery",
        "Scanners",
        "Vulnerability-specific tools",
        "TLS and transport",
        "Credential and authentication testing",
        "Exploitation frameworks",
    ]

    out = []
    out.append("# Top 20 Web Security Tools")
    out.append("")
    out.append("A curated reference of widely used, publicly documented tools for "
               "web security work, with a short, accurate description of each and "
               "its relevance to defenders. They are grouped by purpose.")
    out.append("")
    out.append("> Use any of these tools only against systems you own or are "
               "explicitly authorized in writing to test. Unauthorized testing is "
               "illegal in most jurisdictions. This page describes what each tool "
               "is for; it is not a step-by-step attack guide.")
    out.append("")
    out.append("## Index")
    out.append("")
    n = 1
    for g in order:
        for t in groups.get(g, []):
            out.append(f"{n}. [{t['name']}](#{tool_slug(t['name'])}) - {t['group']}")
            n += 1
    out.append("")
    out.append("---")
    out.append("")
    for g in order:
        if g not in groups:
            continue
        out.append(f"## {g}")
        out.append("")
        for t in groups[g]:
            out.append(f"### {t['name']}")
            out.append("")
            out.append(t["desc"])
            out.append("")
            out.append(f"Defensive use: {t['blue']}")
            out.append("")
            out.append(f"Site: {t['url']}")
            out.append("")
    out.append("---")
    out.append("")
    out.append("Looking for the vulnerabilities these tools test for? See the "
               "[vulnerability catalog](../catalog.md).")
    out.append("")
    return "\n".join(out)


def readme_index_block(cats):
    """A complete, clickable index of every vulnerability, grouped by category,
    for pasting into README.md."""
    CAT_TITLES = {
        "injection": "Injection",
        "xss": "Cross-Site Scripting (XSS)",
        "broken-access-control": "Broken Access Control",
        "authentication": "Authentication and Sessions",
        "csrf": "Cross-Site Request Forgery",
        "ssrf": "Server-Side Request Forgery",
        "xxe": "XML External Entities",
        "deserialization": "Insecure Deserialization",
        "file-upload": "File Upload",
        "path-traversal": "Path Traversal",
        "open-redirect": "Open Redirect",
        "cors": "CORS",
        "clickjacking": "Clickjacking",
        "security-misconfiguration": "Security Misconfiguration",
        "sensitive-data": "Cryptographic Failures",
        "security-headers": "Security Headers",
    }
    cat_order = list(CAT_TITLES.keys())
    lines = []
    for cat in cat_order:
        if cat not in cats:
            continue
        lines.append(f"<summary><b>{CAT_TITLES[cat]}</b></summary>")
        lines.append("")
        for v in sorted(cats[cat], key=lambda x: RISK_ORDER.get(x["risk"], 9)):
            link = f"vulnerabilities/{v['category']}/{v['slug']}/README.md"
            lines.append(f"- [{v['title']}]({link}) - {v['risk']}")
        lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------

RISK_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}


def vuln_markdown(v):
    refs = "\n".join("- " + r for r in v["refs"])
    return f"""# {v['title']}

> Category: {v['owasp']}
> Risk: {v['risk']}

{v['summary']}

This page is written for defenders. It explains the flaw, shows how it looks in
code, gives an educational proof-of-concept at the level used by public training
material (OWASP, PortSwigger, DVWA), and then focuses on detection and
remediation. It is not an attack tool and is not aimed at any live system.

## How it arises

{v['arises']}

## Proof of concept (educational)

{v['poc']}

## Detection (BlueTeam)

{v['detect']}

## Remediation

{v['remediate']}

## References

{refs}
"""


def rel_path(v):
    return VULN_ROOT / v["category"] / v["slug"] / "README.md"


def write_all():
    if ROOT.exists():
        # keep .git if present, clear the rest of content we manage
        pass
    ROOT.mkdir(parents=True, exist_ok=True)
    VULN_ROOT.mkdir(parents=True, exist_ok=True)

    for v in V:
        p = rel_path(v)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(vuln_markdown(v), encoding="utf-8")

    # index grouped by category
    cats = {}
    for v in V:
        cats.setdefault(v["category"], []).append(v)

    # catalog.md
    lines = ["# WebMap Vulnerability Catalog", "",
             f"Total documented: {len(V)} vulnerabilities across {len(cats)} categories.",
             ""]
    for cat in sorted(cats):
        pretty = cat.replace("-", " ").title()
        lines.append(f"## {pretty}")
        lines.append("")
        lines.append("| Vulnerability | OWASP | Risk |")
        lines.append("| --- | --- | --- |")
        for v in sorted(cats[cat], key=lambda x: RISK_ORDER.get(x["risk"], 9)):
            link = f"vulnerabilities/{v['category']}/{v['slug']}/README.md"
            lines.append(f"| [{v['title']}]({link}) | {v['owasp']} | {v['risk']} |")
        lines.append("")
    (ROOT / "catalog.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    # tools page
    tools_dir = ROOT / "tools"
    tools_dir.mkdir(parents=True, exist_ok=True)
    (tools_dir / "README.md").write_text(tools_markdown(), encoding="utf-8")

    return cats


if __name__ == "__main__":
    cats = write_all()
    print(f"Wrote {len(V)} vulnerabilities across {len(cats)} categories")
    for c in sorted(cats):
        print(f"  {c}: {len(cats[c])}")
    print(f"Wrote tools/README.md with {len(TOOLS)} tools")
    if "--print-index" in sys.argv:
        print("\n===README-INDEX-BLOCK===")
        print(readme_index_block(cats))
