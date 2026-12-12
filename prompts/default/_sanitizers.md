---
id: _sanitizers
version: "1.1"
applies_to: []
shared: true
---
## Check the defence on this path

- For binding, show that the interpreter receives the specific value separately from its syntax.
- For validation, show the set of values accepted on the branch that reaches the operation. Check that the code uses the validated result. A successful parse followed by use of the original string needs its own analysis.
- For encoding, identify the destination context and the encoder active there. Check for later decoding, raw-output modes and subsequent concatenation of untrusted data.
- For a filter, identify which capability the reported condition requires and whether the filter actually removes it. A filter name, a list of rejected characters or a check on a sibling branch establishes no general guarantee.

Quote the effective control and its use when closing. A weak control alone does not prove a vulnerability either. Confirmation still requires evidence of the reported condition.
