# Server-Side Template Injection (SSTI)

> Category: A03:2021 - Injection
> Risk: Critical

User input is rendered as part of a server side template, so template expressions execute and can lead to remote code execution.

This page is written for defenders. It explains the flaw, shows how it looks in
code, gives an educational proof-of-concept at the level used by public training
material (OWASP, PortSwigger, DVWA), and then focuses on detection and
remediation. It is not an attack tool and is not aimed at any live system.

## How it arises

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


## Proof of concept (educational)

A probe payload for a Jinja2 backend:

```
{{ 7*7 }}
```

If the response contains `49`, the input is being evaluated as a template. Each
engine (Jinja2, Twig, Freemarker, ERB) has its own object-access path that can
reach dangerous callables from the rendering context. The `{{7*7}}` probe is
the standard OWASP and PortSwigger identification test; it confirms the class of
flaw without supplying a weaponized chain here.


## Detection (BlueTeam)

BlueTeam detection:

- Flag template metacharacters (`{{`, `}}`, `${`, `<%`, `#{`) arriving in user
  input and reaching a renderer.
- Monitor the web process for unexpected child processes, as a successful SSTI
  often ends in code execution (see command injection detection).
- Review any code path that feeds user input into `render_template_string`,
  `eval`-like template calls, or dynamic template names.


## Remediation

- Never build template source from user input. Pass user data as context
  variables to a static, pre-defined template:

```python
return render_template("greeting.html", name=name)  # name is data, not code
```

- If users must supply templates, use a sandboxed engine and a strict allow
  list of variables and filters, and assume the sandbox can be escaped.
- Keep logic out of templates; templates should render data only.


## References

- https://portswigger.net/web-security/server-side-template-injection
- https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/18-Testing_for_Server-side_Template_Injection
