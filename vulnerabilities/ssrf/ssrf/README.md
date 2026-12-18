# Server-Side Request Forgery (SSRF)

> Category: A10:2021 - Server-Side Request Forgery
> Risk: High

The server fetches a URL supplied by the user, letting the attacker reach internal services, cloud metadata, or other hosts the server can see.

This page is written for defenders. It explains the flaw, shows how it looks in
code, gives an educational proof-of-concept at the level used by public training
material (OWASP, PortSwigger, DVWA), and then focuses on detection and
remediation. It is not an attack tool and is not aimed at any live system.

## How it arises

SSRF appears when the application takes a URL or host from the user and makes a
request to it without restriction.

Vulnerable pattern:

```python
# url comes from the request; the server fetches whatever is asked
resp = requests.get(request.args["url"])
return resp.text
```


## Proof of concept (educational)

Supplying an internal address, for example the cloud metadata endpoint:

```
?url=http://169.254.169.254/latest/meta-data/
```

makes the server read internal resources the attacker cannot reach directly.
This is the canonical SSRF-to-metadata example used across cloud security
guidance; the allow-list and IMDSv2 mitigations below close it.


## Detection (BlueTeam)

BlueTeam detection:

- Monitor outbound connections from application servers; alert on requests to
  link-local (169.254.0.0/16), loopback, and private ranges.
- Log the destinations of any server side fetch feature and review for internal
  targets.
- On cloud, require IMDSv2 and alert on metadata access patterns.


## Remediation

- Validate the destination against a strict allow list of hosts and schemes;
  deny private, loopback, and link-local ranges, and re-check after DNS
  resolution to avoid rebinding.
- Do not follow redirects into disallowed ranges.
- Isolate the fetch function at the network layer (egress firewall, no route to
  the metadata service).
- On AWS, enforce IMDSv2. Strip response bodies from being reflected back where
  possible.


## References

- https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/
- https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html
