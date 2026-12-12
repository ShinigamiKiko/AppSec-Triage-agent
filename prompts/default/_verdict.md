---
id: _verdict
version: "1.0"
applies_to: []
shared: true
---
## Return one JSON object

- Report only this finding. Return every required key exactly once. Use JSON numbers for confidence (0 to 1), booleans for flags, arrays for lists and null for unavailable nullable fields. No Markdown, alternative answers, internal scores, or invented field names.
- For a one-line reference at the displayed offset @3 in block context, the citation shape is `{"block_id":"context","start_line":3,"end_line":3,"quote":"","why":"…"}`. Use the actual ID, offsets and justification from this case. For a verbatim quote, set all three reference fields to null. Never include @ markers in a quote or count the same fact twice.
- In evidence, prefer a marked block. Set quote to an empty string, copy block_id, and give inclusive start_line and end_line offsets. The first line below the marker is offset 1, even if it shows repository line 240. A one-line citation uses the same offset twice. Alternatively copy exact source text, preserving case, punctuation and backticks. Use why to explain the fact it establishes.
- Name the exact flagged call, literal, algorithm or config key in vulnerable_symbol when visible. Use null when the symbol is unavailable. Fill dataflow only for evidenced hops. Give each hop a role, exact code or location, and the taint state at that point. Configuration and intrinsic findings can have empty dataflow.
- Use EXPLOITABLE_DATAFLOW for a proven unsafe flow, SANITIZED_DATAFLOW for a proven protected one, SECRET_VALUE for a credential, and TEST_PLACEHOLDER for a demonstrated placeholder. Use IDENTIFIER_ONLY for a public identifier, a proven non-security use or a configuration directive. Use INSUFFICIENT_CONTEXT for an undecided finding.
- Give the decision and its decisive fact in reason. Explain any material uncertainty in confidence_rationale. Assess impact and exploitability separately, using null when the evidence cannot establish them. For a confirmed unsafe backend flow, EXPLOITABLE_DATAFLOW describes the code evidence, not proof of exploitation in production; explain unverified deployment facts in confidence_rationale, not as a blocking question for the proven code defect. The agent computes its own confidence and applies the review policy.
- For unknown, set requires_human_review to true and evidence_class to INSUFFICIENT_CONTEXT. Name the concrete gap in missing_information. Ask one question in blocking_question, retaining the exact path if supplied. Never request credentials or private values.
- For a decided finding, use missing_information=[] and blocking_question=null. If a material question remains, keep it open as unknown. Do not describe a proposed fix, a human review, or an administrative exception as a completed fix. The caller applies mandatory review independently.
