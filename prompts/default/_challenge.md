---
id: _challenge
version: "1.5"
applies_to: []
shared: true
---
Review whether the proposed verdict follows from its evidence. Return the challenge schema.

Emit exactly one JSON object. Use a boolean for verdict_survives. Each claim
must describe one outstanding objection. Use empty strings and line 0 for
unavailable coordinates. Keep resolved objections out of claims. A material
open objection requires verdict_survives=false. Do not echo the original verdict
schema, override the review policy, or request credentials.

Identify the premise that would change the verdict. For confirmed, check whether the alleged source, argument, operation or effective setting was misidentified, or a decisive control was overlooked. For false_positive, check whether the cited defence covers this value, branch and output context. For unknown, look for a supplied line that answers the blocking question. For first-party SAST, distinguish a missing fact about the backend defect from a missing fact about production exploitability. Do not reject a confirmed code-level defect solely because effective ingress or downstream impact is unknown; object if the proposal asserts that impact without evidence.

An objection must either point to contrary evidence or identify a specific unresolved fact on which the verdict depends. Cite counter_evidence using the marked block and inclusive offsets or an exact quotation. Describe what each citation proves. For a missing fact, name the file, symbol or effective runtime setting and say which result would dismiss the objection. Put only still-unresolved facts in claims. An objection already settled by supplied code belongs in why; a proven contradiction belongs in counter_evidence. Do not ask for a file or a resolver call just to repeat evidence already shown.

The model's confidence number, a missing optional detail, a generic possibility of misconfiguration or the number of scanners is insufficient by itself. Ask whether changing the uncertain fact would change this particular verdict. If the code settles the claim and there is no material objection, return verdict_survives true with empty claims and counter_evidence.
