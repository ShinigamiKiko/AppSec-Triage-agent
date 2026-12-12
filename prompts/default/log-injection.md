---
id: log-injection
version: "1.4"
applies_to: ["CWE-117"]
extends: base
---
## Log record integrity

At the flagged logging call, assess unsafe backend logging separately from whether the deployed collector or UI permits record forgery. Keep each reported argument separate; a safe or unsafe parser error alongside the flagged value does not decide the flagged value.

0. Check whether the exact handler or middleware can run in the assessed application. An active registration or a grounded call chain can establish that it runs. A function declaration, a scanner dataflow ending inside the function, or a nearby registered handler does not establish registration. A commented-out registration plus verified absence of other production registrations or callers is evidence for an inactive path: do not confirm it, even if the body would log raw input if invoked. When the evidence is incomplete, use unknown and ask for the exact registration or caller; when inactivity is established, follow the false-positive evidence gate. Treat an inactive path differently from an active path with unknown production impact.
1. Identify the exact value written. Follow its origin, types, validation and any decoding through to the call. A parsed integer rendered as a decimal or a value mapped to a fixed enum can settle the character constraint. A string field in a typed struct can still contain record delimiters.
2. Identify the writer and formatter. A field-oriented API may feed either a JSON encoder or a custom text formatter. Cite the configured handler or a directly invoked encoder and the call that uses it. A format placeholder in a plain-text message does not encode record delimiters.
3. For confirmed at code level, cite the client-controlled value and its direct, unencoded use at the exact plain-text log operation, with evidence that the reachable backend path lacks a relevant constraint or escaping. A raw HTTP header or the name of an identifier is not itself a safe value constraint or a reason to close. When only deployed ingress or collection is unknown, leave exploitability and impact unset as appropriate; do not claim record forgery. For false_positive, cite the enforced value constraint or field encoding and its use on this path, or positive evidence the code is inactive. For unknown, name the backend route, constraint, formatter or transform that could still change the code-level verdict.

Read the last two expressions together. When a standard JSON serializer encodes a string field in compact mode, embedded line breaks are escaped inside that field. A fixed newline appended by the writer then terminates exactly one record. Verify that the writer receives the serialized result, with no raw input appended later and no custom or multiline formatting. A writer that appends the same fixed newline to an unencoded external string has a different result.

An application-defined formatter can do either. Its call site and a symbol pointing back to that call site do not reveal its implementation. Use the import to name the module in the blocking question. For example, for a Python import from audit_codec, ask for audit_codec.py or its package implementation and name the imported function.

A raw transport constraint applies only if the value reaches this writer under that constraint. Check decoding and later assignments. A downstream consumer matters to the impact assessment and to claims specifically about that consumer. A plain stdout destination, a logger name, or an unspecified SIEM settles neither the format nor the integrity of a record.
