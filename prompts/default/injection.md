---
id: injection
version: "3.3"
applies_to: ["CWE-89", "CWE-78", "CWE-79", "CWE-77", "CWE-90", "CWE-91", "CWE-611", "CWE-643", "CWE-917"]
extends: base
includes: [_sanitizers]
---
## Injection

Identify the interpreter and the exact argument it consumes. Trace the value into that argument through the last assignment. A value loaded from application storage may carry earlier user input. If the origin matters and its writer is missing, ask for that writer.

- **SQL.** Determine whether the executed statement receives the flagged value separately from its query text. Cite the placeholder and the binding for that argument. Preparing an already interpolated string still lets the value change the SQL text. A bound WHERE value does not establish how a dynamic column name or ordering expression was chosen. For identifiers, inspect the mapping to fixed query fragments.
- **Operating-system commands.** Trace the value that reaches the actual command argument. Follow branch conditions, overwrites, collection indices and wrapper return values. For overloaded process APIs distinguish the command, environment and working directory. Identify the executable, shell invocation and argument positions. For a closure, cite both the decisive assignment or protection and the exact sink line. For confirmation, cite the controlling input, the value reaching the operation and how it changes command execution.
- **HTML and templates.** Identify the output context and the value rendered there. Verify the encoder used by the active template or writer, including raw-output flags. Auto-escaping HTML text does not establish safety inside a script, a URL, or template source.
- **Link destinations.** Inspect the exact expression that supplies the flagged href. HTML attribute escaping can preserve the attribute boundary while allowing the value to choose the URL scheme. A different link on the same line or a route helper in a neighbouring expression cannot establish where this link goes. If only a template variable is visible, request the single assignment or builder that supplies it; a template expression alone establishes neither unsafe input nor a safe URL.
- **XML, LDAP and expressions.** Determine whether the value becomes syntax or remains data. For external-entity findings, inspect the parser and resolver configuration used by this call. For filters and expressions, inspect the binding or encoder for that grammar.

A visible source and sink can settle a local case directly. If a wrapper is decisive and only its call site is visible, request its implementation by name. Base the verdict on the specific claim the scanner made.

When a constant determines a branch or a collection element, evaluate the expression and identify the selected assignment before classifying the sink. For multiple arguments, say which expression the scanner marked and whether it can affect the command. A protected value can still pass through a dangerous API.
