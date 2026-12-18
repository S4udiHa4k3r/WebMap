# Broken Access Control and Privilege Escalation

> Category: A01:2021 - Broken Access Control
> Risk: High

Authorization is enforced inconsistently, letting a user reach functions or data above their role, such as admin-only actions.

This page is written for defenders. It explains the flaw, shows how it looks in
code, gives an educational proof-of-concept at the level used by public training
material (OWASP, PortSwigger, DVWA), and then focuses on detection and
remediation. It is not an attack tool and is not aimed at any live system.

## How it arises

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


## Proof of concept (educational)

A non-admin calls the endpoint directly:

```
POST /admin/delete-user
Content-Type: application/json

{ "id": 42 }
```

and the action succeeds because the only control was the hidden button. This
is function-level authorization missing on the server, the core lesson of
A01:2021.


## Detection (BlueTeam)

BlueTeam detection:

- Log and alert on access to privileged endpoints by principals without the
  required role.
- Monitor for role or permission changes and for access to admin paths from new
  accounts.
- Review audit logs for forced browsing (requests to admin paths from users who
  were never shown them).


## Remediation

- Enforce every access decision on the server, in a central policy layer, and
  deny by default.
- Make the UI reflect permissions, but never rely on hiding controls.
- Apply role and attribute checks to every function and API route, including
  non-GET methods.
- Write tests that call privileged endpoints as a low-privilege user and expect
  403.


## References

- https://owasp.org/Top10/A01_2021-Broken_Access_Control/
- https://cheatsheetseries.owasp.org/cheatsheets/Access_Control_Cheat_Sheet.html
