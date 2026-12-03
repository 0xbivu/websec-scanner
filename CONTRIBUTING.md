# Contributing

Add passive response checks in `crates/checks/src/lib.rs`. If a rule requires a fact about markup, collect that fact in `crates/crawler/src/lib.rs` and pass it through `PageEvidence`. A check should identify the specific observed evidence, state its applicability and confidence, and give remediation linked to its CWE or OWASP category. Keep rules deterministic over the observed inputs and cover unusual or missing evidence in the check result.

Use a local HTTP fixture or sanitized capture to verify a new rule. Include a negative example when a superficial match could otherwise produce a false positive. Run the format, Clippy, and test commands in the README.
