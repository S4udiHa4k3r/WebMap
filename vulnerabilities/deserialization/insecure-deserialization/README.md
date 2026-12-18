# Insecure Deserialization

> Category: A08:2021 - Software and Data Integrity Failures
> Risk: Critical

Deserializing untrusted data with a format that can instantiate arbitrary objects can lead to remote code execution or logic abuse.

This page is written for defenders. It explains the flaw, shows how it looks in
code, gives an educational proof-of-concept at the level used by public training
material (OWASP, PortSwigger, DVWA), and then focuses on detection and
remediation. It is not an attack tool and is not aimed at any live system.

## How it arises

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


## Proof of concept (educational)

The principle: a serialized payload that, when reconstructed, triggers a chain
of existing classes (a gadget chain) ending in a dangerous call. Rather than
supply a working chain, note the identifying sign for defenders: the
application accepts and deserializes opaque binary or serialized blobs from the
client. Removing that trust (below) is the fix.


## Detection (BlueTeam)

BlueTeam detection:

- Identify every place the application deserializes client data; treat these as
  high-risk and monitor closely.
- Alert on the web process spawning children shortly after processing a
  serialized blob (see command injection detection).
- Watch for serialized-format magic bytes (Java `ac ed 00 05`, PHP `O:`) in
  request bodies and cookies.


## Remediation

- Do not deserialize untrusted data with formats that can instantiate arbitrary
  objects. Use a data-only format (JSON) with a schema and map to known types.
- If native serialization is unavoidable, sign the data and verify the
  signature before deserializing, and restrict allowed classes (look-ahead or
  allow-list deserialization).
- Keep libraries current and remove unused gadget-rich dependencies.


## References

- https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html
- https://owasp.org/Top10/A08_2021-Software_and_Data_Integrity_Failures/
